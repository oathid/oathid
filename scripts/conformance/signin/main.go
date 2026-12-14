// Command signin is a sign-in UI for the OpenID conformance suite. It is for CI
// only. Do not use it in production.
//
// OathID has no server-rendered sign-in page: a separate UI uses the Flow API.
// The browser of the suite can follow redirects and click a button, but it
// cannot use passkeys or read an email. This program is the UI for the suite.
// It is on the origin of the issuer, as the account-ui image is:
//
//   - GET /sign-in?flow=ID shows a page with one button.
//   - POST /sign-in signs in the test identity with an email code. It uses the
//     Flow API with the cookies of the browser and reads the code from Mailpit.
//     Then it sends a redirect to the result of the flow, with the session
//     cookie.
//   - GET /step-up?flow=ID and POST /step-up do the same for a step_up flow.
//     The authorize endpoint starts it for prompt=login and for a session that
//     is older than max_age. The test identity confirms the session with an
//     email code.
//   - All other paths go to the public listener of oathid.
//
// The basic profile of the suite sends authorization requests without PKCE, but
// OathID requires PKCE S256 for each client. With -add-pkce, the program adds a
// code challenge to an authorization request without one, and the code verifier
// to the token request of that code. The suite is the client, thus this change
// is on the side of the client: OathID gets normal requests.
//
// The program serves TLS with a self-signed certificate for the names of -hosts.
// The suite does not examine the certificate of the server that it tests.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

func main() {
	listen := flag.String("listen", ":443", "the TLS listen address")
	upstream := flag.String("upstream", "http://oathid:8080", "the public listener of oathid")
	mailpit := flag.String("mailpit", "http://mailpit:8025", "the API of Mailpit")
	email := flag.String("email", "conformance@example.com", "the email address of the test identity")
	hosts := flag.String("hosts", "oathid.test", "the host names of the certificate, separated by commas")
	addPKCE := flag.Bool("add-pkce", false, "add PKCE to authorization requests without PKCE")
	flag.Parse()

	h, err := newHandler(*upstream, *mailpit, *email, *addPKCE)
	if err != nil {
		fmt.Fprintln(os.Stderr, "signin:", err)
		os.Exit(2)
	}
	cert, err := selfSigned(strings.Split(*hosts, ","))
	if err != nil {
		fmt.Fprintln(os.Stderr, "signin:", err)
		os.Exit(1)
	}
	srv := &http.Server{
		Addr: *listen, Handler: h, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	slog.Info("signin: listening", "addr", *listen, "upstream", *upstream, "add_pkce", *addPKCE)
	if err := srv.ListenAndServeTLS("", ""); err != nil {
		fmt.Fprintln(os.Stderr, "signin:", err)
		os.Exit(1)
	}
}

// handler serves the sign-in page and sends the other requests to oathid.
type handler struct {
	upstream *url.URL
	mailpit  string
	email    string
	addPKCE  bool
	client   *http.Client
	proxy    *httputil.ReverseProxy

	mu         sync.Mutex
	verifiers  map[string]string // code challenge -> code verifier
	codes      map[string]string // authorization code -> code verifier
	pollPeriod time.Duration
	codeWait   time.Duration
}

func newHandler(upstream, mailpit, email string, addPKCE bool) (*handler, error) {
	u, err := url.Parse(upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("the upstream %q is not an absolute URL", upstream)
	}
	h := &handler{
		upstream: u, mailpit: strings.TrimRight(mailpit, "/"), email: email, addPKCE: addPKCE,
		client: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		verifiers: map[string]string{}, codes: map[string]string{},
		pollPeriod: 200 * time.Millisecond, codeWait: 20 * time.Second,
	}
	h.proxy = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u)
			r.Out.Host = r.In.Host
			r.SetXForwarded()
		},
		ModifyResponse: h.recordCode,
	}
	return h, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case uiPath(r.URL.Path) && r.Method == http.MethodGet:
		h.page(w, r)
	case uiPath(r.URL.Path) && r.Method == http.MethodPost:
		h.signIn(w, r)
	case uiPath(r.URL.Path):
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	default:
		if h.addPKCE {
			if err := h.pkce(r); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		h.proxy.ServeHTTP(w, r)
	}
}

var pageTemplate = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Sign in</title></head>
<body>
<h1>Sign in to OathID</h1>
<p>This page is the conformance test UI. It signs in the test identity with an email code.</p>
<form method="post" action="{{.Action}}">
<input type="hidden" name="flow" value="{{.Flow}}">
<p>Email address: <span id="identifier">{{.Email}}</span></p>
<button type="submit" id="sign-in">Sign in</button>
</form>
</body>
</html>
`))

var flowIDPattern = regexp.MustCompile(`^flw_[0-9A-Za-z]{1,60}$`)

func (h *handler) page(w http.ResponseWriter, r *http.Request) {
	flowID := r.URL.Query().Get("flow")
	if !flowIDPattern.MatchString(flowID) {
		http.Error(w, "the flow parameter is not valid", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = pageTemplate.Execute(w, struct{ Flow, Email, Action string }{flowID, h.email, r.URL.Path})
}

// uiPath tells if path is a path of the UI: the sign-in page or the step-up page.
// The two pages are the same.
func uiPath(path string) bool { return path == "/sign-in" || path == "/step-up" }

// flowResp holds the fields of a flow that the sign-in uses.
type flowResp struct {
	State     string `json:"state"`
	CSRFToken string `json:"csrf_token"`
	Step      *struct {
		Name string `json:"name"`
	} `json:"step"`
	Result *struct {
		Type       string `json:"type"`
		RedirectTo string `json:"redirect_to"`
	} `json:"result"`
}

func (f flowResp) step() string {
	if f.Step == nil {
		return ""
	}
	return f.Step.Name
}

// signIn runs the flow with an email code and sends the browser to the result.
func (h *handler) signIn(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	flowID := r.PostFormValue("flow")
	if !flowIDPattern.MatchString(flowID) {
		http.Error(w, "the flow parameter is not valid", http.StatusBadRequest)
		return
	}
	s := &session{h: h, in: r, out: w, cookies: map[string]string{}}
	for _, c := range r.Cookies() {
		s.cookies[c.Name] = c.Value
	}
	target, err := s.run(r.Context(), flowID)
	if err != nil {
		slog.Error("signin: the sign-in failed", "flow", flowID, "err", err)
		http.Error(w, "the sign-in failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

// session is one sign-in. It keeps the cookies of the browser and the cookies
// that oathid sets, and it copies each Set-Cookie header to the browser.
type session struct {
	h       *handler
	in      *http.Request
	out     http.ResponseWriter
	cookies map[string]string
}

func (s *session) run(ctx context.Context, flowID string) (string, error) {
	path := "/v1/flows/" + flowID
	f, err := s.call(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return "", err
	}
	// A sign_in flow starts at the identifier step. A step_up flow starts at the
	// step_up step, with the session of the browser.
	var first map[string]any
	switch f.step() {
	case "identifier":
		first = map[string]any{"step": "identifier", "values": map[string]any{"identifier": s.h.email, "method": "email_code"}}
	case "step_up":
		first = map[string]any{"step": "step_up", "values": map[string]any{"method": "email_code"}}
	default:
		return "", fmt.Errorf("the flow is at the step %q, not at the identifier step or the step_up step", f.step())
	}
	csrf := f.CSRFToken
	known, err := s.h.messageIDs(ctx)
	if err != nil {
		return "", err
	}
	if f, err = s.call(ctx, http.MethodPost, path+"/submit", csrf, first); err != nil {
		return "", err
	}
	if f.step() != "code" {
		return "", fmt.Errorf("after the step %v, the flow is at the step %q", first["step"], f.step())
	}
	code, err := s.h.waitCode(ctx, known)
	if err != nil {
		return "", err
	}
	f, err = s.call(ctx, http.MethodPost, path+"/submit", csrf, map[string]any{
		"step": "code", "values": map[string]any{"code": code, "action": "submit"},
	})
	if err != nil {
		return "", err
	}
	if f.step() == "passkey_enroll" {
		// A new identity gets the offer of a passkey. The suite cannot make one.
		if f, err = s.call(ctx, http.MethodPost, path+"/submit", csrf, map[string]any{
			"step": "passkey_enroll", "values": map[string]any{"action": "skip"},
		}); err != nil {
			return "", err
		}
	}
	if f.State != "completed" || f.Result == nil || f.Result.Type != "redirect" || f.Result.RedirectTo == "" {
		return "", fmt.Errorf("the flow did not complete with a redirect: state %q, step %q", f.State, f.step())
	}
	return f.Result.RedirectTo, nil
}

// call sends one Flow API request to oathid, with the Host header and the
// cookies of the browser.
func (s *session) call(ctx context.Context, method, path, csrf string, body any) (flowResp, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return flowResp{}, err
		}
		rd = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, s.h.upstream.String()+path, rd)
	if err != nil {
		return flowResp{}, err
	}
	req.Host = s.in.Host
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		req.Header.Set("X-OathID-CSRF", csrf)
	}
	if ip, _, err := net.SplitHostPort(s.in.RemoteAddr); err == nil {
		req.Header.Set("X-Forwarded-For", ip)
	}
	req.Header.Set("X-Forwarded-Proto", "https")
	for name, value := range s.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	resp, err := s.h.client.Do(req)
	if err != nil {
		return flowResp{}, err
	}
	defer resp.Body.Close()
	for _, raw := range resp.Header.Values("Set-Cookie") {
		s.out.Header().Add("Set-Cookie", raw)
	}
	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 {
			delete(s.cookies, c.Name)
		} else {
			s.cookies[c.Name] = c.Value
		}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return flowResp{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return flowResp{}, fmt.Errorf("%s %s: status %d: %s", method, path, resp.StatusCode, b)
	}
	var f flowResp
	if err := json.Unmarshal(b, &f); err != nil {
		return flowResp{}, fmt.Errorf("%s %s: the response is not a flow: %w", method, path, err)
	}
	return f, nil
}

// mailpitMessages is the part of a Mailpit search response that the program
// uses.
type mailpitMessages struct {
	Messages []struct {
		ID string `json:"ID"`
	} `json:"messages"`
}

// messageIDs returns the IDs of the messages in Mailpit for the test identity.
func (h *handler) messageIDs(ctx context.Context) (map[string]bool, error) {
	q := url.Values{"query": {"to:" + h.email}, "limit": {"50"}}
	var m mailpitMessages
	if err := h.getJSON(ctx, h.mailpit+"/api/v1/search?"+q.Encode(), &m); err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, msg := range m.Messages {
		ids[msg.ID] = true
	}
	return ids, nil
}

var codePattern = regexp.MustCompile(`\b[0-9]{6}\b`)

// waitCode waits for a new message for the test identity and returns the first
// 6-digit number of its text.
func (h *handler) waitCode(ctx context.Context, known map[string]bool) (string, error) {
	deadline := time.Now().Add(h.codeWait)
	for time.Now().Before(deadline) {
		ids, err := h.messageIDs(ctx)
		if err != nil {
			return "", err
		}
		for id := range ids {
			if known[id] {
				continue
			}
			var msg struct {
				Text string `json:"Text"`
			}
			if err := h.getJSON(ctx, h.mailpit+"/api/v1/message/"+url.PathEscape(id), &msg); err != nil {
				return "", err
			}
			if code := codePattern.FindString(msg.Text); code != "" {
				return code, nil
			}
			return "", fmt.Errorf("the message %s has no 6-digit code", id)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(h.pollPeriod):
		}
	}
	return "", errors.New("no email with a code arrived in Mailpit")
}

func (h *handler) getJSON(ctx context.Context, u string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", u, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
}

// pkceHeader carries the code challenge that the program added to a POST
// authorization request, for recordCode. oathid ignores the header.
const pkceHeader = "X-Conformance-Code-Challenge"

// pkce adds PKCE for the suite. An authorization request without a code
// challenge gets a new S256 challenge. A token request for a code of such a
// request gets its code verifier. Requests that have PKCE do not change.
func (h *handler) pkce(r *http.Request) error {
	r.Header.Del(pkceHeader)
	switch {
	case r.URL.Path == "/oauth2/authorize" && r.Method == http.MethodGet:
		q := r.URL.Query()
		if h.addChallenge(q) != "" {
			r.URL.RawQuery = q.Encode()
		}
	case r.URL.Path == "/oauth2/authorize" && r.Method == http.MethodPost:
		return rewriteForm(r, func(form url.Values) bool {
			challenge := h.addChallenge(form)
			if challenge != "" {
				r.Header.Set(pkceHeader, challenge)
			}
			return challenge != ""
		})
	case r.URL.Path == "/oauth2/token" && r.Method == http.MethodPost:
		return rewriteForm(r, func(form url.Values) bool {
			if form.Get("grant_type") != "authorization_code" || form.Has("code_verifier") {
				return false
			}
			h.mu.Lock()
			verifier, ok := h.codes[form.Get("code")]
			h.mu.Unlock()
			if ok {
				form.Set("code_verifier", verifier)
			}
			return ok
		})
	}
	return nil
}

// addChallenge adds a new S256 code challenge to the parameters of an
// authorization request without PKCE, and returns it. It returns "" if the
// request has PKCE.
func (h *handler) addChallenge(params url.Values) string {
	if params.Has("code_challenge") || params.Has("code_challenge_method") {
		return ""
	}
	verifier := randomString()
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	h.mu.Lock()
	h.verifiers[challenge] = verifier
	h.mu.Unlock()
	params.Set("code_challenge", challenge)
	params.Set("code_challenge_method", "S256")
	return challenge
}

// maxForm is the largest form body that the PKCE change reads. oathid has the
// same limit.
const maxForm = 64 << 10

// rewriteForm reads a form body, lets change change it, and puts the body back.
// If change returns false, the body does not change. A body larger than maxForm
// gives an error: the program does not send a part of a body.
func rewriteForm(r *http.Request, change func(url.Values) bool) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxForm+1))
	if err != nil {
		return err
	}
	if len(body) > maxForm {
		return errors.New("the form body is too large")
	}
	r.Body.Close()
	if form, err := url.ParseQuery(string(body)); err == nil && change(form) {
		body = []byte(form.Encode())
	}
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

// recordCode keeps the code verifier for the code of an authorization response.
func (h *handler) recordCode(resp *http.Response) error {
	r := resp.Request
	if !h.addPKCE || r == nil || r.URL.Path != "/oauth2/authorize" || resp.StatusCode != http.StatusFound {
		return nil
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		return nil
	}
	code := loc.Query().Get("code")
	if code == "" {
		return nil
	}
	challenge := r.URL.Query().Get("code_challenge")
	if c := r.Header.Get(pkceHeader); c != "" {
		challenge = c
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if verifier, ok := h.verifiers[challenge]; ok {
		h.codes[code] = verifier
	}
	return nil
}

func randomString() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// selfSigned makes a TLS certificate for the host names, valid for one day.
func selfSigned(hosts []string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hosts[0]},
		DNSNames:     hosts,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
