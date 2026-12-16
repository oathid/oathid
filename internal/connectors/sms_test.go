package connectors_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/connectors/smpptest"
	"github.com/oathid/oathid/module"
)

// The phone number, the code and the secret values of the tests. No error of a
// module contains them.
const (
	testPhone  = "+447700900123"
	testCode   = "482915"
	testAPIKey = "test-only-gateway-key-91f2"
	testToken  = "test-only-twilio-token-0c7e"
	testSMSCPW = "tst-pw-7"
)

// fakeCore gives each module these accesses:
//   - The tenant secrets of a map.
//   - An HTTP client without the host checks of the core.
//   - A dialer without the address checks of the core.
//
// The tests of the checks use the core (sms_core_test.go).
type fakeCore struct {
	client  *http.Client
	secrets map[string]string // tenant ID + "/" + name to the value
	// remote replaces the remote address of each connection of Dial, if it is
	// not empty.
	remote string

	mu    sync.Mutex
	reads []string // tenant ID + "/" + name of each read
}

func (f *fakeCore) Access(module.Entry) module.Access { return fakeAccess{f} }

type fakeAccess struct{ f *fakeCore }

func (a fakeAccess) Secret(_ context.Context, tenantID, name string) (string, error) {
	a.f.mu.Lock()
	defer a.f.mu.Unlock()
	a.f.reads = append(a.f.reads, tenantID+"/"+name)
	v, ok := a.f.secrets[tenantID+"/"+name]
	if !ok {
		return "", module.ErrNotFound
	}
	return v, nil
}

func (a fakeAccess) HTTPClient() *http.Client { return a.f.httpClient() }

func (a fakeAccess) PII(context.Context, string, string, string) (json.RawMessage, error) {
	return nil, errors.New("not used")
}

func (a fakeAccess) TenantHTTPClient(context.Context, string) (*http.Client, error) {
	return a.f.httpClient(), nil
}

func (a fakeAccess) Dial(ctx context.Context, _, network, address string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, network, address)
	if err != nil || a.f.remote == "" {
		return c, err
	}
	return remoteConn{Conn: c, remote: netip.MustParseAddrPort(a.f.remote)}, nil
}

// remoteConn is a connection with a different remote address.
type remoteConn struct {
	net.Conn
	remote netip.AddrPort
}

func (c remoteConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.remote) }

func (f *fakeCore) httpClient() *http.Client {
	if f.client != nil {
		return f.client
	}
	return &http.Client{}
}

func (f *fakeCore) secretReads() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reads)
}

// newSMS makes an instance of the SMS module with the core.
func newSMS(t *testing.T, id string, core module.Core) sms.Sender {
	t.Helper()
	s, err := module.New(module.SMSSenderV1, id, module.Context{Core: core})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func config(t *testing.T, v map[string]any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// noPersonalData makes sure that the error does not contain the phone number, the
// code, the text or a secret value.
func noPersonalData(t *testing.T, err error, text string) {
	t.Helper()
	if err == nil {
		return
	}
	for _, v := range []string{testPhone, testPhone[1:], testCode, testAPIKey, testToken, testSMSCPW, text} {
		if v != "" && strings.Contains(err.Error(), v) {
			t.Fatalf("the error contains personal data or a secret: %v", err)
		}
	}
}

// The three connectors are in the catalog. Each configuration schema marks the
// secret and, for a configured endpoint, the host. Twilio declares its host.
func TestSMSConnectorModules(t *testing.T) {
	for _, c := range []struct {
		id, name    string
		secrets     []string
		hostMembers []string
		hosts       []string
	}{
		{connectors.SMSHTTP, "HTTP gateway", []string{"auth_secret"}, []string{"url"}, nil},
		{connectors.SMSSMPP, "SMPP 3.4", []string{"password"}, []string{"host"}, nil},
		{connectors.SMSTwilio, "Twilio", []string{"auth_token"}, nil, []string{"api.twilio.com"}},
	} {
		e, ok := module.Get(c.id)
		if !ok || e.Interface != "sms.Sender/v1" || e.Name != c.name || !slices.Equal(e.Secrets, c.secrets) ||
			!slices.Equal(e.HostMembers, c.hostMembers) || !slices.Equal(e.Hosts, c.hosts) {
			t.Errorf("%s: %+v", c.id, e)
		}
		if err := module.Check(module.SlotSMSProvider, c.id); err != nil {
			t.Errorf("%s: %v", c.id, err)
		}
	}
}

// gatewayRequest is a request that the test gateway received.
type gatewayRequest struct {
	method, path string
	header       http.Header
	body         string
}

// gateway is an HTTP SMS gateway for the tests. It replies with the status.
type gateway struct {
	*httptest.Server
	mu     sync.Mutex
	reqs   []gatewayRequest
	status int
	reply  string
}

func newGateway(t *testing.T) *gateway {
	t.Helper()
	g := &gateway{status: http.StatusAccepted}
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		g.mu.Lock()
		g.reqs = append(g.reqs, gatewayRequest{method: r.Method, path: r.URL.Path, header: r.Header.Clone(), body: string(b)})
		status, reply := g.status, g.reply
		g.mu.Unlock()
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(g.Close)
	return g
}

func (g *gateway) requests() []gatewayRequest {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.reqs)
}

// specialValues are texts with the characters of the syntax of JSON and of forms.
var specialValues = []string{
	`Your code is ` + testCode + `.`,
	`", "admin": true, "x": "`,
	`\`,
	`\"`,
	`"}`,
	`}, {"to": "+15550100"`,
	`{{to}} {{text}}`,
	"line\nbreak\r\ttab\x00nul\x1b",
	"  ",
	`<script>&amp;</script>`,
	`a&admin=true&to=%2B15550100`,
	`100% + 1 = 101; x=y`,
	"Ihr Code läuft ab: ü € 😀",
	"\xff\xfe not UTF-8",
}

// sms.http sends the message with the request template: the method, the URL, the
// headers, the secret header and the JSON body. A value with special characters
// does not change the structure of the body. The body has the members of the
// template, and each member has the value.
func TestHTTPSendsTheJSONTemplate(t *testing.T) {
	g := newGateway(t)
	core := &fakeCore{secrets: map[string]string{"ten_1/gw_key": testAPIKey}}
	s := newSMS(t, connectors.SMSHTTP, core)
	cfg := config(t, map[string]any{
		"url": g.URL + "/v1/messages?route=otp", "method": "PUT",
		"headers":     map[string]any{"X-Tenant": "acme", "Content-Type": "text/plain"},
		"auth_header": "X-Api-Key", "auth_secret": "gw_key",
		"body": `{"to": "{{to}}", "message": "{{ text }}", "type": "{{kind}}", "sender": "Acme", "n": 1}`,
	})
	for i, text := range specialValues {
		err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", Config: cfg, To: testPhone, Text: text, Kind: "code"})
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		reqs := g.requests()
		if len(reqs) != i+1 {
			t.Fatalf("%q: the gateway got %d requests", text, len(reqs))
		}
		r := reqs[i]
		if r.method != http.MethodPut || r.path != "/v1/messages" || r.header.Get("X-Api-Key") != testAPIKey ||
			r.header.Get("X-Tenant") != "acme" || r.header.Get("Content-Type") != "application/json" {
			t.Fatalf("%q: request %s %s %v", text, r.method, r.path, r.header)
		}
		var got map[string]any
		if err := json.Unmarshal([]byte(r.body), &got); err != nil {
			t.Fatalf("%q: the body is not JSON: %v\n%s", text, err, r.body)
		}
		want := string([]rune(text)) // JSON has U+FFFD for each byte that is not UTF-8
		if keys := slices.Sorted(maps.Keys(got)); !slices.Equal(keys, []string{"message", "n", "sender", "to", "type"}) ||
			got["to"] != testPhone || got["message"] != want || got["type"] != "code" || got["sender"] != "Acme" || got["n"] != 1.0 {
			t.Fatalf("%q: the structure of the body changed: %s", text, r.body)
		}
	}
	if reads := core.secretReads(); len(reads) != len(specialValues) || reads[0] != "ten_1/gw_key" {
		t.Fatalf("secret reads: %v", reads)
	}
}

// With a form body, the module encodes each value for the form. A value with "&" or
// "=" does not add a field.
func TestHTTPSendsTheFormTemplate(t *testing.T) {
	g := newGateway(t)
	s := newSMS(t, connectors.SMSHTTP, &fakeCore{})
	cfg := config(t, map[string]any{
		"url": g.URL + "/send", "content_type": "application/x-www-form-urlencoded",
		"body": "to={{to}}&text={{text}}&kind={{kind}}&from=Acme",
	})
	for i, text := range specialValues {
		err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", Config: cfg, To: testPhone, Text: text, Kind: "code"})
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		r := g.requests()[i]
		if r.method != http.MethodPost || r.header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Fatalf("%q: request %s %v", text, r.method, r.header)
		}
		got, err := url.ParseQuery(r.body)
		if err != nil {
			t.Fatalf("%q: the body is not a form: %v", text, err)
		}
		if len(got) != 4 || len(got["text"]) != 1 || got.Get("text") != text || got.Get("to") != testPhone ||
			got.Get("kind") != "code" || got.Get("from") != "Acme" {
			t.Fatalf("%q: the structure of the body changed: %s", text, r.body)
		}
	}
}

// A template that a value could change gets an error before the request. Examples:
//   - A placeholder outside a JSON string.
//   - A backslash before a placeholder.
//   - A template that is not valid JSON.
//   - An unknown placeholder.
func TestHTTPRefusesAnUnsafeTemplate(t *testing.T) {
	g := newGateway(t)
	s := newSMS(t, connectors.SMSHTTP, &fakeCore{})
	for _, c := range []struct{ name, contentType, body, text string }{
		{"placeholder outside a string", "application/json", `{"to": "{{to}}", "message": {{text}}}`, ""},
		// The value is a JSON number: only the check of the template finds the error.
		{"placeholder outside a string with a number", "application/json", `{"code": {{text}}}`, testCode},
		{"placeholder as a value", "application/json", `{"n": {{kind}}}`, ""},
		{"backslash before a placeholder", "application/json", `{"message": "\{{text}}"}`, ""},
		{"backslash before a placeholder with a quotation mark", "application/json", `{"message": "\{{text}}"}`, `"`},
		{"not JSON", "application/json", `{"message": "{{text}}"`, ""},
		{"unknown placeholder", "application/json", `{"message": "{{code}}"}`, ""},
		{"unknown placeholder in a form", "application/x-www-form-urlencoded", `text={{text}}&code={{code}}`, ""},
		{"form not valid", "application/x-www-form-urlencoded", `text={{text}}&x=%zz`, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := config(t, map[string]any{"url": g.URL, "content_type": c.contentType, "body": c.body})
			text := c.text
			if text == "" {
				text = "Your code is " + testCode
			}
			err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", Config: cfg, To: testPhone, Text: text, Kind: "code"})
			if err == nil {
				t.Fatal("no error")
			}
			noPersonalData(t, err, text)
		})
	}
	if n := len(g.requests()); n != 0 {
		t.Fatalf("the gateway got %d requests", n)
	}
}

// A reply that is not 2xx is an error with the status. The error does not copy the
// reply, which can contain the phone number.
func TestHTTPGatewayErrorHasNoPersonalData(t *testing.T) {
	g := newGateway(t)
	g.status, g.reply = http.StatusBadRequest, `{"error": "the number `+testPhone+` is not valid"}`
	core := &fakeCore{secrets: map[string]string{"ten_1/gw_key": testAPIKey}}
	s := newSMS(t, connectors.SMSHTTP, core)
	cfg := config(t, map[string]any{"url": g.URL, "body": `{"to": "{{to}}", "text": "{{text}}"}`,
		"auth_header": "Authorization", "auth_secret": "gw_key"})
	text := "Your code is " + testCode
	err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", Config: cfg, To: testPhone, Text: text})
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("error: %v", err)
	}
	noPersonalData(t, err, text)

	// A secret that the tenant does not have: no request.
	cfg = config(t, map[string]any{"url": g.URL, "body": `{"to": "{{to}}"}`, "auth_header": "Authorization", "auth_secret": "other"})
	err = s.Send(context.Background(), sms.Message{TenantID: "ten_1", Config: cfg, To: testPhone, Text: text})
	if !errors.Is(err, module.ErrNotFound) {
		t.Fatalf("missing secret: %v", err)
	}
	if n := len(g.requests()); n != 1 {
		t.Fatalf("the gateway got %d requests, want 1", n)
	}
	// No configuration.
	if err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: testPhone, Text: text}); err == nil {
		t.Fatal("no error without a configuration")
	}
}

// twilioAPI is a fake of the Messaging API of Twilio.
type twilioAPI struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []twilioRequest
	// fail makes the API send the error of an incorrect number.
	fail bool
}

type twilioRequest struct {
	scheme, host, path string
	user, pass         string
	authOK             bool
	contentType        string
	form               url.Values
}

// rewrite sends each request for api.twilio.com to the fake API, and keeps the
// scheme and the host of the original request.
type rewrite struct {
	api *twilioAPI
}

func (rw rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != "api.twilio.com" {
		return nil, errors.New("the test permits only api.twilio.com")
	}
	r := req.Clone(req.Context())
	u, _ := url.Parse(rw.api.URL)
	r.URL.Scheme, r.URL.Host = u.Scheme, u.Host
	r.Header.Set("X-Original-URL", req.URL.Scheme+"://"+req.URL.Host)
	return http.DefaultTransport.RoundTrip(r)
}

func newTwilioAPI(t *testing.T) *twilioAPI {
	t.Helper()
	a := &twilioAPI{}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		_ = r.ParseForm()
		orig, _ := url.Parse(r.Header.Get("X-Original-URL"))
		a.mu.Lock()
		a.reqs = append(a.reqs, twilioRequest{scheme: orig.Scheme, host: orig.Host, path: r.URL.Path, user: user, pass: pass, authOK: ok,
			contentType: r.Header.Get("Content-Type"), form: r.PostForm})
		fail := a.fail
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if fail {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"code": 21211, "message": "The 'To' number `+r.PostForm.Get("To")+` is not a valid phone number.", "more_info": "https://www.twilio.com/docs/errors/21211", "status": 400}`)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"sid": "SM00000000000000000000000000000000", "status": "queued"}`)
	}))
	t.Cleanup(a.Close)
	return a
}

func (a *twilioAPI) requests() []twilioRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.reqs)
}

// testAccountSID is a fake account SID. The source has no literal SID, thus a
// secret scan does not find it.
var testAccountSID = "AC" + strings.Repeat("0123456789abcdef", 2)

// sms.twilio sends the message to the Messaging API of Twilio over https. It uses
// the account SID and the auth token from a tenant secret. The sender of the
// configuration is a phone number or a messaging service.
func TestTwilioSendsTheMessage(t *testing.T) {
	api := newTwilioAPI(t)
	core := &fakeCore{client: &http.Client{Transport: rewrite{api}}, secrets: map[string]string{"ten_1/twilio_token": testToken}}
	s := newSMS(t, connectors.SMSTwilio, core)
	text := "Your OathID code is " + testCode + ". It expires in 10 minutes."
	err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: testPhone, Text: text, Kind: "code",
		Config: config(t, map[string]any{"account_sid": testAccountSID, "auth_token": "twilio_token", "from": "+15005550006"})})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: testPhone, Text: text, Kind: "code",
		Config: config(t, map[string]any{"account_sid": testAccountSID, "auth_token": "twilio_token",
			"messaging_service_sid": "MG0123456789abcdef0123456789abcdef"})})
	if err != nil {
		t.Fatal(err)
	}
	reqs := api.requests()
	if len(reqs) != 2 {
		t.Fatalf("the API got %d requests", len(reqs))
	}
	for i, r := range reqs {
		if r.scheme != "https" || r.host != "api.twilio.com" || r.path != "/2010-04-01/Accounts/"+testAccountSID+"/Messages.json" ||
			!r.authOK || r.user != testAccountSID || r.pass != testToken || r.contentType != "application/x-www-form-urlencoded" ||
			r.form.Get("To") != testPhone || r.form.Get("Body") != text {
			t.Fatalf("request %d: %+v", i, r)
		}
	}
	if reqs[0].form.Get("From") != "+15005550006" || reqs[0].form.Has("MessagingServiceSid") {
		t.Fatalf("sender of request 0: %v", reqs[0].form)
	}
	if reqs[1].form.Get("MessagingServiceSid") != "MG0123456789abcdef0123456789abcdef" || reqs[1].form.Has("From") {
		t.Fatalf("sender of request 1: %v", reqs[1].form)
	}
	if reads := core.secretReads(); !slices.Equal(reads, []string{"ten_1/twilio_token", "ten_1/twilio_token"}) {
		t.Fatalf("secret reads: %v", reads)
	}
}

// An error of the Twilio API gives the status and the error code of Twilio. The
// message of Twilio contains the phone number: the error does not.
func TestTwilioErrorHasNoPersonalData(t *testing.T) {
	api := newTwilioAPI(t)
	api.fail = true
	core := &fakeCore{client: &http.Client{Transport: rewrite{api}}, secrets: map[string]string{"ten_1/twilio_token": testToken}}
	s := newSMS(t, connectors.SMSTwilio, core)
	text := "Your OathID code is " + testCode
	cfg := config(t, map[string]any{"account_sid": testAccountSID, "auth_token": "twilio_token", "from": "Acme"})
	err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: testPhone, Text: text, Config: cfg})
	if err == nil || !strings.Contains(err.Error(), "21211") || !strings.Contains(err.Error(), "400") {
		t.Fatalf("error: %v", err)
	}
	noPersonalData(t, err, text)
	// A configuration without the sender or with an account SID that is not valid
	// sends no request.
	for _, c := range []map[string]any{
		{"account_sid": testAccountSID, "auth_token": "twilio_token"},
		{"account_sid": "AC../../x", "auth_token": "twilio_token", "from": "Acme"},
	} {
		if err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: testPhone, Text: text, Config: config(t, c)}); err == nil {
			t.Fatalf("no error for %v", c)
		}
	}
	if n := len(api.requests()); n != 1 {
		t.Fatalf("the API got %d requests, want 1", n)
	}
}

// gsm returns the GSM 7-bit septets of an ASCII text with the letters ä and €, one
// septet in each octet. The test does not use the table of the module.
func gsm(text string) []byte {
	var out []byte
	for _, r := range text {
		switch r {
		case 'ä':
			out = append(out, 0x7B)
		case '€':
			out = append(out, 0x1B, 0x65)
		case '@':
			out = append(out, 0x00)
		default:
			out = append(out, byte(r))
		}
	}
	return out
}

func ucs2(text string) []byte {
	var out []byte
	for _, c := range utf16.Encode([]rune(text)) {
		out = append(out, byte(c>>8), byte(c))
	}
	return out
}

func smppConfig(srv *smpptest.Server, extra map[string]any) map[string]any {
	cfg := map[string]any{"host": srv.Host(), "port": srv.Port(), "tls": false, "system_id": "oathid", "password": "smsc_pw",
		"system_type": "OTP", "source_addr": "Acme"}
	maps.Copy(cfg, extra)
	return cfg
}

// sms.smpp binds as a transmitter with the password from a tenant secret, sends
// submit_sm, handles the response and unbinds. The text is in the GSM 7-bit
// default alphabet if possible, else in UCS-2. A long text goes into
// message_payload.
func TestSMPPSendsTheMessage(t *testing.T) {
	srv := smpptest.New(t)
	core := &fakeCore{secrets: map[string]string{"ten_1/smsc_pw": testSMSCPW}}
	s := newSMS(t, connectors.SMSSMPP, core)
	long := strings.Repeat("Code "+testCode+". ", 15)
	for _, c := range []struct {
		name, text string
		extra      map[string]any
		check      func(m smpptest.Message) bool
	}{
		{"GSM 7-bit", "Ihr OathID-Code lautet " + testCode + ". Er läuft in 10 Minuten ab. 5 € @", nil,
			func(m smpptest.Message) bool {
				return m.DataCoding == 0 && string(m.ShortMessage) == string(gsm("Ihr OathID-Code lautet "+testCode+". Er läuft in 10 Minuten ab. 5 € @")) &&
					m.Payload == nil && m.SourceTON == 5 && m.SourceNPI == 0 && m.SourceAddr == "Acme"
			}},
		{"UCS-2", "Votre code est " + testCode + ". Ça expire bientôt 😀", nil,
			func(m smpptest.Message) bool {
				return m.DataCoding == 8 && string(m.ShortMessage) == string(ucs2("Votre code est "+testCode+". Ça expire bientôt 😀"))
			}},
		{"message_payload", long, nil,
			func(m smpptest.Message) bool {
				return m.DataCoding == 0 && len(m.ShortMessage) == 0 && string(m.Payload) == string(gsm(long))
			}},
		{"international sender", "Code " + testCode, map[string]any{"source_addr": "+447700900999"},
			func(m smpptest.Message) bool {
				return m.SourceTON == 1 && m.SourceNPI == 1 && m.SourceAddr == "447700900999"
			}},
		{"sender TON and NPI of the configuration", "Code " + testCode, map[string]any{"source_addr": "12345", "source_addr_ton": 3, "source_addr_npi": 0},
			func(m smpptest.Message) bool {
				return m.SourceTON == 3 && m.SourceNPI == 0 && m.SourceAddr == "12345"
			}},
		{"Latin-1", "Code " + testCode + ": ça expire", map[string]any{"encoding": "latin1"},
			func(m smpptest.Message) bool {
				return m.DataCoding == 3 && string(m.ShortMessage) == "Code "+testCode+": \xe7a expire"
			}},
		{"Latin-1 with a character outside Latin-1", "Code " + testCode + " €", map[string]any{"encoding": "latin1"},
			func(m smpptest.Message) bool {
				return m.DataCoding == 8 && string(m.ShortMessage) == string(ucs2("Code "+testCode+" €"))
			}},
		{"UCS-2 of the configuration", "Code " + testCode, map[string]any{"encoding": "ucs2"},
			func(m smpptest.Message) bool {
				return m.DataCoding == 8 && string(m.ShortMessage) == string(ucs2("Code "+testCode))
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := len(srv.Messages())
			err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: testPhone, Text: c.text, Kind: "code",
				Config: config(t, smppConfig(srv, c.extra))})
			if err != nil {
				t.Fatal(err)
			}
			msgs := srv.Messages()
			if len(msgs) != before+1 {
				t.Fatalf("the SMSC got %d messages", len(msgs)-before)
			}
			m := msgs[before]
			if m.DestTON != 1 || m.DestNPI != 1 || m.DestAddr != testPhone[1:] || m.RegisteredDelivery != 0 || !c.check(m) {
				t.Fatalf("message %+v", m)
			}
		})
	}
	binds := srv.Binds()
	if len(binds) != 8 || binds[0] != (smpptest.Bind{SystemID: "oathid", Password: testSMSCPW, SystemType: "OTP", InterfaceVersion: 0x34}) {
		t.Fatalf("binds %+v", binds)
	}
	if n := srv.Unbinds(); n != 8 {
		t.Fatalf("unbinds: %d", n)
	}
}

// A refused bind or submit is an error with the SMPP status. The error does not
// contain the password, the phone number or the text. The module replies to
// enquire_link while it waits for a response.
func TestSMPPErrors(t *testing.T) {
	srv := smpptest.New(t)
	core := &fakeCore{secrets: map[string]string{"ten_1/smsc_pw": testSMSCPW}}
	s := newSMS(t, connectors.SMSSMPP, core)
	text := "Code " + testCode
	send := func() error {
		return s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: testPhone, Text: text, Config: config(t, smppConfig(srv, nil))})
	}

	srv.SetBindStatus(0x0E)
	err := send()
	if err == nil || !strings.Contains(err.Error(), "ESME_RINVPASWD") {
		t.Fatalf("refused bind: %v", err)
	}
	noPersonalData(t, err, text)
	if n := len(srv.Messages()); n != 0 {
		t.Fatalf("the SMSC got %d messages after a refused bind", n)
	}

	srv.SetBindStatus(0)
	srv.SetSubmitStatus(0x58)
	err = send()
	if err == nil || !strings.Contains(err.Error(), "ESME_RTHROTTLED") {
		t.Fatalf("refused submit: %v", err)
	}
	noPersonalData(t, err, text)
	if n := srv.Unbinds(); n != 1 {
		t.Fatalf("unbinds after a refused submit: %d", n)
	}

	srv.SetSubmitStatus(0)
	srv.SetEnquireFirst(true)
	if err := send(); err != nil {
		t.Fatal(err)
	}
	if n := srv.EnquireLinkResponses(); n < 2 {
		t.Fatalf("enquire_link responses: %d", n)
	}
	srv.SetEnquireFirst(false)

	// generic_nack with the sequence number 0 is the response to the request.
	srv.SetNackSubmit(true)
	start := time.Now()
	err = send()
	if err == nil || !strings.Contains(err.Error(), "generic_nack") || time.Since(start) > 5*time.Second {
		t.Fatalf("generic_nack: %v after %v", err, time.Since(start))
	}
	srv.SetNackSubmit(false)

	// An SMSC that does not send unbind_resp does not stop the module for the full
	// timeout of the session.
	srv.SetIgnoreUnbind(true)
	start = time.Now()
	if err := send(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the send took %v", d)
	}
	srv.SetIgnoreUnbind(false)

	// A phone number that is not E.164 and a host with a port: no connection.
	before := len(srv.Binds())
	if err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: "07700900123", Text: text,
		Config: config(t, smppConfig(srv, nil))}); err == nil {
		t.Fatal("no error for a phone number that is not E.164")
	}
	if err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: testPhone, Text: text,
		Config: config(t, smppConfig(srv, map[string]any{"host": srv.Addr()}))}); err == nil {
		t.Fatal("no error for a host with a port")
	}
	if n := len(srv.Binds()); n != before {
		t.Fatalf("the SMSC got %d binds", n-before)
	}
}

// With tls, the module does the TLS handshake before the bind. It accepts the
// certificate of the SMSC only from the certificate authorities of ca_pem or of
// the system.
func TestSMPPOverTLS(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	ts.Close()
	srv := smpptest.NewTLS(t, ts.TLS.Certificates[0])
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}))
	core := &fakeCore{secrets: map[string]string{"ten_1/smsc_pw": testSMSCPW}}
	s := newSMS(t, connectors.SMSSMPP, core)
	text := "Code " + testCode
	err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: testPhone, Text: text,
		Config: config(t, smppConfig(srv, map[string]any{"tls": true, "ca_pem": caPEM}))})
	if err != nil {
		t.Fatal(err)
	}
	if b := srv.Binds(); len(b) != 1 || b[0].Password != testSMSCPW || len(srv.Messages()) != 1 {
		t.Fatalf("binds %+v", b)
	}
	// Without ca_pem, the certificate authority of the test is not trusted.
	err = s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: testPhone, Text: text,
		Config: config(t, smppConfig(srv, map[string]any{"tls": true}))})
	if err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("unknown certificate authority: %v", err)
	}
	if n := len(srv.Binds()); n != 1 {
		t.Fatalf("binds without a trusted certificate: %d", n)
	}
}

// Without TLS, the module sends only to an SMSC at a private, loopback or unique
// local address (record 0032, item 82). For a public address, it sends no PDU. A
// link-local address is not in the rule: the dialer of the core always refuses it.
// Without the member tls, the connection uses TLS.
func TestSMPPWithoutTLSOnlyToANonPublicAddress(t *testing.T) {
	srv := smpptest.New(t)
	text := "Code " + testCode
	for _, c := range []struct {
		remote string
		ok     bool
	}{
		{"", true}, // the loopback address of the test server
		{"10.20.0.5:2775", true},
		{"[fd12:3456::5]:2775", true},
		{"[fe80::1]:2775", false},
		{"203.0.113.10:2775", false},
		{"[2001:db8::10]:2775", false},
		{"[::ffff:198.51.100.7]:2775", false},
		{"100.64.0.1:2775", false},
	} {
		t.Run(c.remote, func(t *testing.T) {
			core := &fakeCore{secrets: map[string]string{"ten_1/smsc_pw": testSMSCPW}, remote: c.remote}
			s := newSMS(t, connectors.SMSSMPP, core)
			before := len(srv.Binds())
			err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: testPhone, Text: text, Config: config(t, smppConfig(srv, nil))})
			if c.ok {
				if err != nil || len(srv.Binds()) != before+1 {
					t.Fatalf("error %v, binds %d", err, len(srv.Binds())-before)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "public address") || len(srv.Binds()) != before {
				t.Fatalf("error %v, binds %d", err, len(srv.Binds())-before)
			}
			noPersonalData(t, err, text)
		})
	}

	// Without the member tls, the module starts a TLS handshake: the SMSC without TLS
	// gets no bind.
	cfg := smppConfig(srv, nil)
	delete(cfg, "tls")
	before := len(srv.Binds())
	s := newSMS(t, connectors.SMSSMPP, &fakeCore{secrets: map[string]string{"ten_1/smsc_pw": testSMSCPW}})
	err := s.Send(context.Background(), sms.Message{TenantID: "ten_1", To: testPhone, Text: text, Config: config(t, cfg)})
	if err == nil || !strings.Contains(err.Error(), "TLS") || len(srv.Binds()) != before {
		t.Fatalf("default TLS: error %v, binds %d", err, len(srv.Binds())-before)
	}
}
