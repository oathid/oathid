package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeOathID is the part of the Flow API and the OAuth endpoints that the
// program uses. fakeMailpit holds the messages.
type fakeOathID struct {
	t       *testing.T
	mu      sync.Mutex
	mail    *fakeMailpit
	newUser bool
	steps   []string
	tokens  []url.Values
	auths   []url.Values
}

type fakeMailpit struct {
	mu   sync.Mutex
	msgs map[string]string // ID -> text
}

func (m *fakeMailpit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case r.URL.Path == "/api/v1/search" && r.URL.Query().Get("query") == "to:conformance@example.com":
		var list []map[string]string
		for id := range m.msgs {
			list = append(list, map[string]string{"ID": id})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"messages": list})
	case strings.HasPrefix(r.URL.Path, "/api/v1/message/"):
		_ = json.NewEncoder(w).Encode(map[string]string{"Text": m.msgs[strings.TrimPrefix(r.URL.Path, "/api/v1/message/")]})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeOathID) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	writeFlow := func(step, state string, result map[string]string) {
		out := map[string]any{"state": state, "csrf_token": "csrf-1"}
		if step != "" {
			out["step"] = map[string]string{"name": step}
		}
		if result != nil {
			out["result"] = result
		}
		_ = json.NewEncoder(w).Encode(out)
	}
	switch {
	case r.URL.Path == "/oauth2/authorize":
		_ = r.ParseForm()
		f.auths = append(f.auths, r.Form)
		http.Redirect(w, r, "https://suite.example/callback?code=code-1&state="+r.Form.Get("state"), http.StatusFound)
		return
	case r.URL.Path == "/oauth2/token":
		_ = r.ParseForm()
		f.tokens = append(f.tokens, r.PostForm)
		_, _ = w.Write([]byte(`{}`))
		return
	}
	// The Flow API: the browser binding and the host of the issuer.
	if ck, err := r.Cookie("__Host-oathid_flow"); err != nil || ck.Value != "browser-secret" || r.Host != "oathid.test" {
		http.Error(w, "not bound", http.StatusForbidden)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/flows/flw_1":
		writeFlow("identifier", "active", nil)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/flows/flw_2":
		// A step_up flow of the session of the browser.
		writeFlow("step_up", "active", nil)
	case r.Method == http.MethodPost && (r.URL.Path == "/v1/flows/flw_1/submit" || r.URL.Path == "/v1/flows/flw_2/submit"):
		if r.Header.Get("X-OathID-CSRF") != "csrf-1" {
			http.Error(w, "csrf", http.StatusForbidden)
			return
		}
		var body struct {
			Step   string         `json:"step"`
			Values map[string]any `json:"values"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.steps = append(f.steps, body.Step)
		switch body.Step {
		case "identifier":
			if body.Values["identifier"] != "conformance@example.com" || body.Values["method"] != "email_code" {
				http.Error(w, "bad identifier", http.StatusBadRequest)
				return
			}
			f.mail.mu.Lock()
			f.mail.msgs["m2"] = "Your code is 654321. It expires in 10 minutes."
			f.mail.mu.Unlock()
			writeFlow("code", "active", nil)
		case "step_up":
			if body.Values["method"] != "email_code" {
				http.Error(w, "bad method", http.StatusBadRequest)
				return
			}
			f.mail.mu.Lock()
			f.mail.msgs["m2"] = "Your code is 654321. It expires in 10 minutes."
			f.mail.mu.Unlock()
			writeFlow("code", "active", nil)
		case "code":
			if body.Values["code"] != "654321" {
				http.Error(w, "bad code", http.StatusBadRequest)
				return
			}
			if f.newUser {
				writeFlow("passkey_enroll", "active", nil)
				return
			}
			fallthrough
		case "passkey_enroll":
			http.SetCookie(w, &http.Cookie{Name: "__Host-oathid_session", Value: "session-1", Path: "/", Secure: true, HttpOnly: true})
			writeFlow("", "completed", map[string]string{"type": "redirect", "redirect_to": "https://oathid.test/oauth2/authorize?x=1"})
		}
	default:
		http.NotFound(w, r)
	}
}

func newTestHandler(t *testing.T, newUser bool) (*handler, *fakeOathID) {
	t.Helper()
	mail := &fakeMailpit{msgs: map[string]string{"m1": "Your code is 111111."}}
	mailSrv := httptest.NewServer(mail)
	t.Cleanup(mailSrv.Close)
	up := &fakeOathID{t: t, mail: mail, newUser: newUser}
	upSrv := httptest.NewServer(up)
	t.Cleanup(upSrv.Close)
	h, err := newHandler(upSrv.URL, mailSrv.URL, "conformance@example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	h.pollPeriod, h.codeWait = 10*time.Millisecond, 2*time.Second
	return h, up
}

func TestSignIn(t *testing.T) {
	for _, newUser := range []bool{false, true} {
		h, up := newTestHandler(t, newUser)
		srv := httptest.NewServer(h)

		// The page has the button of the browser task and the flow.
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/sign-in?flow=flw_1", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		page, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), `id="sign-in"`) ||
			!strings.Contains(string(page), `value="flw_1"`) {
			t.Fatalf("page: %d %s", resp.StatusCode, page)
		}

		// The button: the flow with the cookies of the browser, then a redirect to
		// the result with the session cookie.
		req, _ = http.NewRequest(http.MethodPost, srv.URL+"/sign-in", strings.NewReader("flow=flw_1"))
		req.Host = "oathid.test"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "__Host-oathid_flow", Value: "browser-secret"})
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "https://oathid.test/oauth2/authorize?x=1" {
			t.Fatalf("new user %v: sign-in: %d %s %s", newUser, resp.StatusCode, resp.Header.Get("Location"), body)
		}
		if !strings.Contains(resp.Header.Get("Set-Cookie"), "__Host-oathid_session=session-1") {
			t.Errorf("Set-Cookie = %q", resp.Header.Values("Set-Cookie"))
		}
		want := "identifier,code"
		if newUser {
			want += ",passkey_enroll"
		}
		if got := strings.Join(up.steps, ","); got != want {
			t.Errorf("steps = %s, want %s", got, want)
		}
		srv.Close()
	}
}

// TestStepUp: prompt=login and an old max_age send the browser to the step-up page.
// The button confirms the session with an email code.
func TestStepUp(t *testing.T) {
	h, up := newTestHandler(t, false)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/step-up?flow=flw_2")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), `id="sign-in"`) ||
		!strings.Contains(string(page), `action="/step-up"`) || !strings.Contains(string(page), `value="flw_2"`) {
		t.Fatalf("page: %d %s", resp.StatusCode, page)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/step-up", strings.NewReader("flow=flw_2"))
	req.Host = "oathid.test"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "__Host-oathid_flow", Value: "browser-secret"})
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if resp, err = client.Do(req); err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "https://oathid.test/oauth2/authorize?x=1" {
		t.Fatalf("step-up: %d %s %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	if got := strings.Join(up.steps, ","); got != "step_up,code" {
		t.Errorf("steps = %s, want step_up,code", got)
	}
}

func TestSignInRefusals(t *testing.T) {
	h, _ := newTestHandler(t, false)
	srv := httptest.NewServer(h)
	defer srv.Close()
	for name, c := range map[string]struct {
		method, path, body, cookie string
		status                     int
	}{
		"page without a valid flow":   {http.MethodGet, "/sign-in?flow=x", "", "", http.StatusBadRequest},
		"submit without a valid flow": {http.MethodPost, "/sign-in", "flow=../admin", "", http.StatusBadRequest},
		"browser not bound":           {http.MethodPost, "/sign-in", "flow=flw_1", "other", http.StatusBadGateway},
		"other method":                {http.MethodPut, "/sign-in", "", "", http.StatusMethodNotAllowed},
	} {
		req, _ := http.NewRequest(c.method, srv.URL+c.path, strings.NewReader(c.body))
		req.Host = "oathid.test"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if c.cookie != "" {
			req.AddCookie(&http.Cookie{Name: "__Host-oathid_flow", Value: c.cookie})
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.status {
			t.Errorf("%s: status %d, want %d", name, resp.StatusCode, c.status)
		}
	}
}

func s256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestAddPKCE(t *testing.T) {
	h, up := newTestHandler(t, false)
	srv := httptest.NewServer(h)
	defer srv.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	token := func(code string, extra url.Values) url.Values {
		t.Helper()
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}}
		for k, v := range extra {
			form[k] = v
		}
		resp, err := client.Post(srv.URL+"/oauth2/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return up.tokens[len(up.tokens)-1]
	}

	// GET without PKCE: oathid gets a challenge, and the token request of the code
	// gets the verifier of that challenge.
	resp, err := client.Get(srv.URL + "/oauth2/authorize?response_type=code&state=s1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	auth := up.auths[len(up.auths)-1]
	if auth.Get("code_challenge_method") != "S256" || auth.Get("code_challenge") == "" || auth.Get("state") != "s1" {
		t.Fatalf("authorize at oathid = %v", auth)
	}
	got := token("code-1", nil)
	if v := got.Get("code_verifier"); v == "" || s256(v) != auth.Get("code_challenge") {
		t.Fatalf("token at oathid = %v, challenge %s", got, auth.Get("code_challenge"))
	}

	// POST without PKCE: the same, with the challenge in the form body.
	resp, err = client.Post(srv.URL+"/oauth2/authorize", "application/x-www-form-urlencoded", strings.NewReader("response_type=code&state=s2"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	auth = up.auths[len(up.auths)-1]
	if auth.Get("code_challenge") == "" || auth.Get("state") != "s2" {
		t.Fatalf("POST authorize at oathid = %v", auth)
	}
	if v := token("code-1", nil).Get("code_verifier"); s256(v) != auth.Get("code_challenge") {
		t.Fatalf("token after POST: verifier %q", v)
	}

	// A request with its own PKCE does not change.
	resp, err = client.Get(srv.URL + "/oauth2/authorize?response_type=code&code_challenge=own&code_challenge_method=S256")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if auth := up.auths[len(up.auths)-1]; auth.Get("code_challenge") != "own" {
		t.Fatalf("authorize with PKCE at oathid = %v", auth)
	}
	if got := token("code-1", url.Values{"code_verifier": {"client-verifier"}}); got.Get("code_verifier") != "client-verifier" {
		t.Fatalf("token with a verifier = %v", got)
	}
	// A body larger than the limit is refused, not cut.
	resp, err = client.Post(srv.URL+"/oauth2/token", "application/x-www-form-urlencoded",
		strings.NewReader("grant_type=authorization_code&code=code-1&x="+strings.Repeat("a", maxForm)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("a large token request: status %d, want 400", resp.StatusCode)
	}
	// An unknown code gets no verifier.
	if got := token("unknown", nil); got.Has("code_verifier") {
		t.Fatalf("token for an unknown code = %v", got)
	}
}
