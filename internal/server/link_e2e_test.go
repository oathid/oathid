package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/connectors/smtptest"
	"github.com/oathid/oathid/internal/telemetry"
	"github.com/oathid/oathid/internal/tenant"
)

var (
	linkInEmail = regexp.MustCompile(`http://localhost:8000/v1/links/(\S+)`)
	codeInEmail = regexp.MustCompile(`Or enter this code: ([0-9]{6})`)
)

// TestMagicLinkEndToEnd is the acceptance criterion "an end-to-end test opens the
// link and completes the sign-in". The SMTP test server of the repository takes the
// place of Mailpit: the worker sends the email through OATHID_SMTP_URL, as to
// Mailpit. The tenant enables the method through the Admin API. A first browser asks
// for the link. A second browser opens the link (the GET), reads the preview, sends
// the confirm, and completes the sign-in through the authorize endpoint. Also:
//
//   - The link works one time only.
//   - An expired link gives 410 flow_expired with client_id and return_to, and the
//     return_to starts a new sign-in.
//   - No log line and no span has the token.
func TestMagicLinkEndToEnd(t *testing.T) {
	srv := smtptest.New(t)
	e := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, SMTPURL: srv.URL(),
		RateLimits: config.RateLimits{Flow: 10000, Window: 60}})
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		_ = tp.Shutdown(context.Background())
	})
	logs := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(telemetry.NewLogHandler(logs, slog.LevelDebug)))
	t.Cleanup(func() { slog.SetDefault(old) })

	// The method from the Admin API.
	adm := map[string]string{"Authorization": "Bearer " + devKey}
	defURL := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/flow-definitions/sign_in"
	resp, body := e.do("GET", defURL, nil, adm)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("read the flow definition: %d %s", resp.StatusCode, body)
	}
	adm["If-Match"] = resp.Header.Get("ETag")
	var def map[string]any
	if st := e.jsonDo("PUT", defURL, map[string]any{"enabled": true, "methods": []string{"passkey", "email_code", "magic_link"},
		"registration_enabled": true}, adm, &def); st != http.StatusOK {
		t.Fatalf("put the flow definition: %d %v", st, def)
	}

	const address = "magic.person@example.com"
	// email returns the token of the link and the code of the next email.
	email := func() (string, string) {
		t.Helper()
		before := len(srv.Messages())
		if _, err := e.app.Worker.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		msgs := srv.Messages()
		if len(msgs) != before+1 || len(msgs[before].To) != 1 || msgs[before].To[0] != address {
			t.Fatalf("SMTP messages %+v", msgs)
		}
		m, err := mail.ReadMessage(strings.NewReader(msgs[before].Data))
		if err != nil {
			t.Fatal(err)
		}
		link, code := linkInEmail.FindStringSubmatch(msgs[before].Data), codeInEmail.FindStringSubmatch(msgs[before].Data)
		if m.Header.Get("Subject") != "Your OathID sign-in link" || link == nil || code == nil {
			t.Fatalf("email: %q", msgs[before].Data)
		}
		return link[1], code[1]
	}

	// The first browser asks for the link.
	verifier, challenge := pkce()
	f, _ := e.startUI(authorizeQuery(challenge, nil))
	st, out := f.submit("identifier", map[string]any{"identifier": address, "method": "magic_link"})
	if st != http.StatusOK {
		t.Fatalf("identifier: %d %v", st, out)
	}
	name, nodes := stepOf(t, out)
	if text := node(nodes, "text", "code_sent", ""); name != "code" || text == nil || text["text"].(map[string]any)["key"] != "info.link_sent" {
		t.Fatalf("code step: %v", out)
	}
	token, _ := email()

	// The second browser opens the link. The GET sends it to the link page of the UI,
	// with the token in the fragment.
	second := e.browser(t)
	resp, _ = second.do("GET", e.pub.URL+"/v1/links/"+token, nil, nil)
	page, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || err != nil || page.Scheme+"://"+page.Host != tenant.DevUIURL || page.Path != "/link" {
		t.Fatalf("GET of the link: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	fragment, err := url.ParseQuery(page.Fragment)
	if err != nil || fragment.Get("token") != token {
		t.Fatalf("fragment %q", page.Fragment)
	}
	// The preview and the confirm have the rate limit of the Flow API (record 0032,
	// item 68). The GET also has it, but a 3xx response has no RateLimit fields.
	link := func(values map[string]any) map[string]any {
		t.Helper()
		in, _ := json.Marshal(values)
		resp, body := second.do("POST", e.pub.URL+"/v1/links", strings.NewReader(string(in)), map[string]string{"Content-Type": "application/json"})
		var out map[string]any
		if err := json.Unmarshal(body, &out); err != nil || resp.StatusCode != http.StatusOK ||
			!strings.Contains(resp.Header.Get("RateLimit-Policy"), PolicyFlow) {
			t.Fatalf("POST /v1/links (confirm %v): %d %v %s", values["confirm"], resp.StatusCode, resp.Header, body)
		}
		return out
	}
	// The preview also gives client_id and return_to of the flow, as the problem
	// flow_expired does. Thus the link page can start a new sign-in after a reload.
	preview := link(map[string]any{"token": fragment.Get("token")})
	if preview["address"] != "ma•••n@example.com" || preview["flow_type"] != "sign_in" ||
		preview["client_id"] != tenant.DevClientID || preview["return_to"] == nil {
		t.Fatalf("preview: %v", preview)
	}
	if confirm := link(map[string]any{"token": fragment.Get("token"), "confirm": true}); confirm["flow_id"] != f.id || confirm["flow_type"] != "sign_in" {
		t.Fatalf("confirm: %v", confirm)
	}

	// The UI of the second browser reads the flow at {ui_url}/sign-in?flow=. The new
	// identity gets the offer of a passkey, then the flow completes.
	var flow map[string]any
	if st := second.jsonDo("GET", e.pub.URL+"/v1/flows/"+f.id, nil, nil, &flow); st != http.StatusOK {
		t.Fatalf("flow after the link: %d %v", st, flow)
	}
	if name, _ := stepOf(t, flow); name != "passkey_enroll" {
		t.Fatalf("flow after the link: %v", flow)
	}
	moved := &uiFlow{e: second, path: f.path, id: f.id, csrf: flow["csrf_token"].(string)}
	if moved.csrf == f.csrf {
		t.Fatal("the flow kept the CSRF token of the first browser")
	}
	if st, flow = moved.submit("passkey_enroll", map[string]any{"action": "skip"}); st != http.StatusOK || flow["state"] != "completed" {
		t.Fatalf("skip: %d %v", st, flow)
	}
	cb := second.callback(redirectOf(t, flow))
	tok := e.exchange(cb.Get("code"), verifier)
	claims := jwtPart(t, tok["id_token"].(string), 1)
	if claims["email"] != address || claims["acr"] != "urn:oathid:aal1" {
		t.Fatalf("ID token claims %v", claims)
	}
	if s := e.session(t, claims["sid"]); len(s.Methods) != 1 || s.Methods[0] != "magic_link" {
		t.Fatalf("session methods %v", s.Methods)
	}
	// The first browser lost the flow.
	if resp, body := e.do("GET", e.pub.URL+"/v1/flows/"+f.id, nil, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("the first browser reads the flow: %d %s", resp.StatusCode, body)
	}

	// The link works one time only. The problem gives the next action.
	var gone map[string]any
	if st := second.jsonDo("POST", e.pub.URL+"/v1/links", map[string]any{"token": token, "confirm": true}, nil, &gone); st != http.StatusGone ||
		gone["code"] != "flow_expired" || gone["client_id"] != tenant.DevClientID || gone["return_to"] != preview["return_to"] {
		t.Fatalf("second use: %d %v", st, gone)
	}

	// An expired link. The return_to of the problem starts a new sign-in.
	third := e.browser(t)
	f, _ = third.startUI(authorizeQuery(challenge, nil))
	if st, out := f.submit("identifier", map[string]any{"identifier": address, "method": "magic_link"}); st != http.StatusOK {
		t.Fatalf("identifier: %d %v", st, out)
	}
	expired, _ := email()
	if _, err := e.s.Pool().Exec(context.Background(), `UPDATE flows SET data = jsonb_set(data, '{code_expires_at}',
		to_jsonb(now() - interval '1 second')) WHERE id = $1`, f.id); err != nil {
		t.Fatal(err)
	}
	gone = nil
	if st := third.jsonDo("POST", e.pub.URL+"/v1/links", map[string]any{"token": expired, "confirm": true}, nil, &gone); st != http.StatusGone ||
		gone["code"] != "flow_expired" || gone["client_id"] != tenant.DevClientID {
		t.Fatalf("expired link: %d %v", st, gone)
	}
	returnTo, _ := gone["return_to"].(string)
	resp, body = e.browser(t).do("GET", e.local(returnTo), nil, nil)
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, tenant.DevUIURL+"/sign-in?flow=flw_") {
		t.Fatalf("return_to %q: %d %q %s", returnTo, resp.StatusCode, loc, body)
	}

	// No log line and no span has a token. The request log has the route pattern.
	secret := func(tok string) string { return tok[strings.Index(tok, ".")+1:] }
	for _, tok := range []string{token, expired} {
		if strings.Contains(logs.String(), secret(tok)) {
			t.Fatalf("a log line has the token: %s", logs.String())
		}
	}
	routes := map[string]bool{}
	for _, l := range strings.Split(logs.String(), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == "http request" {
			routes[m["method"].(string)+" "+m["route"].(string)] = true
		}
	}
	if !routes["GET /v1/links/{token}"] || !routes["POST /v1/links"] {
		t.Fatalf("request log routes %v", routes)
	}
	names := map[string]bool{}
	for _, s := range rec.Ended() {
		names[s.Name()] = true
		values := []string{s.Name()}
		for _, a := range s.Attributes() {
			values = append(values, a.Value.Emit())
		}
		for _, v := range values {
			for _, tok := range []string{token, expired} {
				if strings.Contains(v, secret(tok)) {
					t.Fatalf("the span %q has the token", s.Name())
				}
			}
		}
	}
	if !names["GET /v1/links/{token}"] || !names["POST /v1/links"] {
		t.Fatal("no span with the route pattern of the links")
	}
}
