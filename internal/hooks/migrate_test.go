package hooks

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/oathid/oathid/internal/store"
)

// The password and the identifier of the tests have no part in common with other
// values of the tests.
const (
	testPassword   = "Qz7-Vellum-Orchid-Lantern-91"
	testIdentifier = "legacy.person@example.com"
)

// migrateTenant returns a tenant with a migrate_credential hook at the URL, with the
// failure policy and a timeout of 300 ms.
func migrateTenant(id, url, policy string) *store.Tenant {
	return &store.Tenant{ID: id, Settings: store.TenantSettings{Hooks: store.HookSettings{
		MigrateCredential: &store.HookConfig{URL: url, TimeoutMS: 300, FailurePolicy: policy, Secret: "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"},
	}}}
}

// migrateRequest returns the request of a password sign-in with testIdentifier and
// testPassword.
func migrateRequest() MigrateRequest {
	return MigrateRequest{IdentifierType: "email", IdentifierValue: testIdentifier, Password: testPassword,
		Context: Context{FlowID: "flw_1", FlowType: "sign_in", ClientID: "cli_app", IPAddress: "198.51.100.7", UserAgent: "test"}}
}

// devClient returns a hook client of the dev role: it accepts the http URLs of the
// test servers.
func devClient() *Client {
	c := New(nil, testPolicy)
	c.SetDev(true)
	return c
}

// A migrate_credential call sends the identifier, the password and the context with
// the envelope and a valid signature. The result has Verified only if the response
// gives the verified state to the identifier of the request. The verified state of a
// different identifier has no effect.
func TestMigrateCredentialRequestAndResult(t *testing.T) {
	tn := migrateTenant("ten_migrate_request", "", "fail_closed")
	secret := tn.Settings.Hooks.MigrateCredential.Secret
	var got map[string]any
	var response atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts, _ := strconv.ParseInt(r.Header.Get("webhook-timestamp"), 10, 64)
		if want, _ := Sign(secret, r.Header.Get("webhook-id"), ts, body); r.Header.Get("webhook-signature") != want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		got = nil
		_ = json.Unmarshal(body, &got)
		_, _ = w.Write([]byte(response.Load().(string)))
	}))
	defer srv.Close()
	tn.Settings.Hooks.MigrateCredential.URL = srv.URL
	c := devClient()

	response.Store(`{"action":"migrate","identity":{"traits":{"email":"Legacy.Person@example.com","name":"Ada"},` +
		`"identifiers":[{"type":"email","value":"other@example.com","verified":true},{"type":"email","value":" Legacy.Person@Example.com","verified":false}]}}`)
	res, err := c.MigrateCredential(context.Background(), tn, migrateRequest())
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != MigrateAction || res.Verified || len(res.Identifiers) != 2 ||
		string(res.Traits) != `{"email":"Legacy.Person@example.com","name":"Ada"}` {
		t.Fatalf("result %+v", res)
	}
	want := map[string]any{
		"hook": "migrate_credential", "tenant_id": tn.ID, "password": testPassword,
		"identifier": map[string]any{"type": "email", "value": testIdentifier},
		"context": map[string]any{"flow_id": "flw_1", "flow_type": "sign_in", "client_id": "cli_app",
			"ip_address": "198.51.100.7", "user_agent": "test"},
	}
	for k, v := range want {
		if fmt.Sprint(got[k]) != fmt.Sprint(v) {
			t.Errorf("request member %s: %v, want %v", k, got[k], v)
		}
	}
	if got["request_id"] == nil || got["time"] == nil {
		t.Errorf("request envelope %v", got)
	}

	response.Store(`{"action":"migrate","identity":{"traits":{"email":"legacy.person@example.com"},` +
		`"identifiers":[{"type":"email","value":"legacy.person@example.com","verified":true}]}}`)
	if res, err := c.MigrateCredential(context.Background(), tn, migrateRequest()); err != nil || !res.Verified {
		t.Fatalf("verified: %+v %v", res, err)
	}
	// The members have exact names. A member with a different case is not a member,
	// and a member that is not in the schema of the hook has no effect.
	response.Store(`{"action":"reject","ACTION":"migrate","Identity":{"x":1},"traits":5,"message":7}`)
	if res, err := c.MigrateCredential(context.Background(), tn, migrateRequest()); err != nil || res.Action != RejectAction || res.Traits != nil {
		t.Fatalf("reject: %+v %v", res, err)
	}
	response.Store(`{"action":"not_found"}`)
	if res, err := c.MigrateCredential(context.Background(), tn, migrateRequest()); err != nil || res.Action != NotFoundAction {
		t.Fatalf("not_found: %+v %v", res, err)
	}
	// The value null of the member identity is the same as no member (record 0032,
	// item 40).
	for body, want := range map[string]string{`{"action":"reject","identity":null}`: RejectAction, `{"action":"not_found","identity":null}`: NotFoundAction} {
		response.Store(body)
		if res, err := c.MigrateCredential(context.Background(), tn, migrateRequest()); err != nil || res.Action != want {
			t.Fatalf("%s: %+v %v", body, res, err)
		}
	}
	// A tenant without the hook: not_found, without a call.
	if res, err := c.MigrateCredential(context.Background(), tenantWith(store.HookSettings{}), migrateRequest()); err != nil || res.Action != NotFoundAction {
		t.Fatalf("no hook: %+v %v", res, err)
	}
}

// A phone number of the result agrees with the phone number of the request after the
// removal of the separators (spaces, hyphens, dots and parentheses), as
// identity.NormalizePhone does. A different number is a failure.
func TestMigrateCredentialPhoneIdentifier(t *testing.T) {
	var response atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte(response.Load().(string)))
	}))
	defer srv.Close()
	c := devClient()
	req := migrateRequest()
	req.IdentifierType, req.IdentifierValue = "phone", "+442079460000"
	for _, v := range []string{"+442079460000", "+44 20 7946 0000", "+44 (20) 7946-0000", "+44.20.7946.0000", " +44\u00a020 7946 0000 "} {
		response.Store(`{"action":"migrate","identity":{"traits":{},"identifiers":[{"type":"phone","value":"` + v + `","verified":true}]}}`)
		res, err := c.MigrateCredential(context.Background(), migrateTenant("ten_migrate_phone", srv.URL, "fail_closed"), req)
		if err != nil || res.Action != MigrateAction || !res.Verified {
			t.Fatalf("%q: %+v %v", v, res, err)
		}
	}
	response.Store(`{"action":"migrate","identity":{"traits":{},"identifiers":[{"type":"phone","value":"+442079460001","verified":true}]}}`)
	if _, err := c.MigrateCredential(context.Background(), migrateTenant("ten_migrate_phone_other", srv.URL, "fail_closed"), req); !errors.Is(err, ErrFailed) {
		t.Fatalf("a different number: %v", err)
	}
}

// Each failure of a migrate_credential call gives the failure policy: fail_open gives
// not_found, fail_closed gives ErrFailed. A result with the action migrate without the
// identifier of the request is a failure. A deny is not an action of this hook: it is
// a failure, and it does not stay a deny. The breaker counts each of these failures:
// after breakerThreshold failures, the hook gets no call.
func TestMigrateCredentialFailures(t *testing.T) {
	failures := map[string]string{
		"status 500":          "500",
		"timeout":             "slow",
		"not JSON":            `{"action":`,
		"unknown action":      `{"action":"allow"}`,
		"deny":                `{"action":"deny"}`,
		"null identity":       `{"action":"migrate","identity":null}`,
		"no identity":         `{"action":"migrate"}`,
		"no identifiers":      `{"action":"migrate","identity":{"traits":{"email":"legacy.person@example.com"}}}`,
		"other identifier":    `{"action":"migrate","identity":{"traits":{},"identifiers":[{"type":"email","value":"other@example.com","verified":true}]}}`,
		"identifier as phone": `{"action":"migrate","identity":{"traits":{},"identifiers":[{"type":"phone","value":"legacy.person@example.com","verified":true}]}}`,
		"two times":           `{"action":"migrate","identity":{"traits":{},"identifiers":[{"type":"email","value":"legacy.person@example.com","verified":false},{"type":"email","value":"LEGACY.person@example.com","verified":true}]}}`,
	}
	n := 0
	for name, mode := range failures {
		hits := atomic.Int32{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			switch mode {
			case "500":
				w.WriteHeader(http.StatusInternalServerError)
			case "slow":
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
				}
			default:
				_, _ = w.Write([]byte(mode))
			}
		}))
		for _, policy := range []string{"fail_open", "fail_closed"} {
			n++
			c := devClient()
			tn := migrateTenant(fmt.Sprintf("ten_migrate_failure_%d", n), srv.URL, policy)
			hits.Store(0)
			for i := range breakerThreshold + 2 {
				res, err := c.MigrateCredential(context.Background(), tn, migrateRequest())
				if policy == "fail_open" && (err != nil || res.Action != NotFoundAction) {
					t.Fatalf("%s %s call %d: %+v %v, want not_found", name, policy, i, res, err)
				}
				if policy == "fail_closed" && !errors.Is(err, ErrFailed) {
					t.Fatalf("%s %s call %d: %+v %v, want ErrFailed", name, policy, i, res, err)
				}
			}
			if h := hits.Load(); h != breakerThreshold {
				t.Errorf("%s %s: the hook got %d calls, want %d", name, policy, h, breakerThreshold)
			}
			if g := breakerGauge(t, MigrateCredentialHook, tn.ID); g != breakerOpen {
				t.Errorf("%s %s: breaker state %v, want open", name, policy, g)
			}
		}
		srv.Close()
	}
}

// trustingClient returns the outbound client of the hooks, with the certificate of the
// TLS test server as its root.
func trustingClient(srv *httptest.Server) *http.Client {
	cl := OutboundClient(testPolicy, 10*time.Second)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	cl.Transport.(tracingTransport).next.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return cl
}

// The request contains a password: outside the dev role, OathID sends it only to an
// https URL. An http URL gets no call, and the failure policy applies.
func TestMigrateCredentialHTTPSOnly(t *testing.T) {
	var hits atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"action":"reject"}`))
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()

	c := New(nil, testPolicy)
	c.http = trustingClient(secure)
	for _, policy := range []string{"fail_open", "fail_closed"} {
		res, err := c.MigrateCredential(context.Background(), migrateTenant("ten_migrate_http_"+policy, plain.URL, policy), migrateRequest())
		if policy == "fail_open" && (err != nil || res.Action != NotFoundAction) {
			t.Fatalf("http %s: %+v %v", policy, res, err)
		}
		if policy == "fail_closed" && !errors.Is(err, ErrFailed) {
			t.Fatalf("http %s: %+v %v", policy, res, err)
		}
	}
	if h := hits.Load(); h != 0 {
		t.Fatalf("the http hook got %d calls", h)
	}
	res, err := c.MigrateCredential(context.Background(), migrateTenant("ten_migrate_https", secure.URL, "fail_closed"), migrateRequest())
	if err != nil || res.Action != RejectAction || hits.Load() != 1 {
		t.Fatalf("https: %+v %v, %d calls", res, err, hits.Load())
	}
	// The dev role also accepts an http URL, for local tests.
	c.SetDev(true)
	res, err = c.MigrateCredential(context.Background(), migrateTenant("ten_migrate_dev", plain.URL, "fail_closed"), migrateRequest())
	if err != nil || res.Action != RejectAction || hits.Load() != 2 {
		t.Fatalf("dev role: %+v %v, %d calls", res, err, hits.Load())
	}
}

// lockedBuffer is a buffer for a log handler that the goroutines of a test share.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// No log line, no trace attribute and no error of a migrate_credential call contains
// the password, the identifier or a value of the result. The test makes each kind of
// failure with the log level debug.
func TestMigrateCredentialNoBodyInLogs(t *testing.T) {
	buf := &lockedBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		_ = tp.Shutdown(context.Background())
	})

	const resultValue = "Zb8-Result-Trait-Value"
	var mode atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		switch m := mode.Load().(string); m {
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(testPassword))
		case "slow":
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		default:
			_, _ = w.Write([]byte(m))
		}
	}))
	defer srv.Close()
	c := New(nil, testPolicy)
	c.http = trustingClient(srv)
	var errs []string
	for i, m := range []string{
		"500", "slow", `{"action":"` + testPassword + `"}`, `{"action":"migrate"}`,
		`{"action":"migrate","identity":{"traits":{"name":"` + resultValue + `"},"identifiers":[{"type":"email","value":"` + resultValue + `@example.com","verified":true}]}}`,
		`{"action":"migrate","identity":{"traits":{"name":"` + resultValue + `"},"identifiers":[{"type":"email","value":"` + testIdentifier + `","verified":true}]}}`,
	} {
		mode.Store(m)
		_, err := c.MigrateCredential(context.Background(), migrateTenant(fmt.Sprintf("ten_migrate_logs_%d", i), srv.URL+"/hook", "fail_closed"), migrateRequest())
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	// An http URL outside the dev role.
	_, err := c.MigrateCredential(context.Background(), migrateTenant("ten_migrate_logs_http", "http://127.0.0.1:1/hook", "fail_closed"), migrateRequest())
	if err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) != 6 || !strings.Contains(buf.String(), "hook failed") || len(rec.Ended()) == 0 {
		t.Fatalf("the test did not get the failures: %d errors, logs %s", len(errs), buf.String())
	}
	var spans []string
	for _, s := range rec.Ended() {
		for _, a := range s.Attributes() {
			spans = append(spans, string(a.Key)+"="+a.Value.Emit())
		}
	}
	sources := map[string]string{"logs": buf.String(), "errors": strings.Join(errs, "\n"), "spans": strings.Join(spans, "\n")}
	for name, text := range sources {
		for _, v := range []string{testPassword, testIdentifier, resultValue} {
			if strings.Contains(text, v) {
				t.Errorf("the %s contain a value of the request or of the result: %s", name, text)
			}
		}
	}
}
