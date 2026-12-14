package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// sentEmail is the payload of an email in the outbox.
type sentEmail struct {
	Subject string `json:"subject"`
	Text    string `json:"text"`
	Code    string `json:"code"`
}

// lastEmail returns the newest email in the outbox.
func (h *harness) lastEmail() sentEmail {
	h.t.Helper()
	es, err := h.s.Q().ListOutbox(context.Background(), h.ten.ID, store.OutboxEmail, 1)
	if err != nil {
		h.t.Fatal(err)
	}
	if len(es) == 0 {
		h.t.Fatal("no email in the outbox")
	}
	var m sentEmail
	if err := json.Unmarshal(es[0].Payload, &m); err != nil {
		h.t.Fatal(err)
	}
	return m
}

// withTenant returns a copy of the harness with a new server. The new server gives
// the requests a copy of the tenant that mod changes. The flows stay in the same
// tenant.
func (h *harness) withTenant(mod func(*store.Tenant)) *harness {
	h.t.Helper()
	ten := *h.ten
	mod(&ten)
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(tenant.WithTenant(req.Context(), &ten)))
		})
	})
	r.Route("/v1", h.eng.Routes)
	srv := httptest.NewServer(r)
	h.t.Cleanup(srv.Close)
	c := *h
	c.srv = srv
	c.ten = &ten
	return &c
}

// startWith starts a flow with the request headers hdr.
func (b *browser) startWith(body map[string]any, hdr map[string]string) result {
	b.h.t.Helper()
	res := b.do("POST", "/v1/flows", body, hdr)
	if res.status == http.StatusCreated {
		b.csrf, _ = res.body["csrf_token"].(string)
	}
	return res
}

// signInWithLocale starts a sign_in flow for a known identity, sends the code and
// returns the locale of the flow and the email.
func signInWithLocale(t *testing.T, h *harness, email string, body map[string]any, hdr map[string]string) (string, sentEmail) {
	t.Helper()
	b := h.browser()
	req := map[string]any{"type": "sign_in", "client_id": "cli_app"}
	for k, v := range body {
		req[k] = v
	}
	res := b.startWith(req, hdr)
	expectStatus(t, res, http.StatusCreated, "")
	loc, _ := res.body["locale"].(string)
	flowID := res.body["id"].(string)
	got := b.do("GET", "/v1/flows/"+flowID, nil, nil)
	expectStatus(t, got, http.StatusOK, "")
	if got.body["locale"] != loc {
		t.Fatalf("GET locale %v, start locale %q", got.body["locale"], loc)
	}
	res = b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "email_code"})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["locale"] != loc {
		t.Fatalf("submit locale %v, start locale %q", res.body["locale"], loc)
	}
	m := h.lastEmail()
	res = b.submit(flowID, "code", map[string]any{"code": m.Code})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["locale"] != loc {
		t.Fatalf("code: %s", res.raw)
	}
	return loc, m
}

func expectEmail(t *testing.T, m sentEmail, subject, text string) {
	t.Helper()
	if m.Subject != subject || !strings.HasPrefix(m.Text, text+m.Code+".") || len(m.Code) != 6 {
		t.Fatalf("email: %+v", m)
	}
}

func TestFlowLocaleField(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("fr@example.com")
	// The locale field wins over the Accept-Language header.
	loc, m := signInWithLocale(t, h, "fr@example.com", map[string]any{"locale": "fr"}, map[string]string{"Accept-Language": "de"})
	if loc != "fr" {
		t.Fatalf("locale %q", loc)
	}
	expectEmail(t, m, "Votre code OathID", "Votre code est ")

	// fr-CA stays fr-CA, and the email uses the fr template.
	loc, m = signInWithLocale(t, h, "fr@example.com", map[string]any{"locale": "fr-ca"}, nil)
	if loc != "fr-CA" {
		t.Fatalf("locale %q", loc)
	}
	expectEmail(t, m, "Votre code OathID", "Votre code est ")
}

func TestFlowLocaleAcceptLanguage(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("de@example.com")
	loc, m := signInWithLocale(t, h, "de@example.com", nil, map[string]string{"Accept-Language": "de-DE,de;q=0.9"})
	if loc != "de-DE" {
		t.Fatalf("locale %q", loc)
	}
	expectEmail(t, m, "Ihr OathID-Code", "Ihr Code lautet ")

	// An unsupported locale field falls through to the header.
	loc, _ = signInWithLocale(t, h, "de@example.com", map[string]any{"locale": "es"}, map[string]string{"Accept-Language": "es;q=1, de;q=0.5"})
	if loc != "de" {
		t.Fatalf("locale %q", loc)
	}
}

func TestFlowLocaleTenantDefault(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("en@example.com")
	// Without hints and without tenant settings, the locale is en.
	loc, m := signInWithLocale(t, h, "en@example.com", nil, nil)
	if loc != "en" {
		t.Fatalf("locale %q", loc)
	}
	expectEmail(t, m, "Your OathID code", "Your code is ")

	// The default locale of the tenant.
	hd := h.withTenant(func(t *store.Tenant) { t.Settings.DefaultLocale = "de" })
	loc, m = signInWithLocale(t, hd, "en@example.com", nil, map[string]string{"Accept-Language": "es"})
	if loc != "de" {
		t.Fatalf("locale %q", loc)
	}
	expectEmail(t, m, "Ihr OathID-Code", "Ihr Code lautet ")

	// The locales of the tenant limit the selection. es has no template, thus the
	// email is in English.
	hs := h.withTenant(func(t *store.Tenant) {
		t.Settings.Locales = []string{"es", "en"}
		t.Settings.DefaultLocale = "es"
	})
	loc, m = signInWithLocale(t, hs, "en@example.com", map[string]any{"locale": "fr"}, map[string]string{"Accept-Language": "de"})
	if loc != "es" {
		t.Fatalf("locale %q", loc)
	}
	expectEmail(t, m, "Your OathID code", "Your code is ")
}

func TestFlowLocaleInvalid(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	for _, v := range []string{"!!", "fr CA", strings.Repeat("a", 36), "de-" + strings.Repeat("x", 33)} {
		res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app", "locale": v})
		expectStatus(t, res, http.StatusBadRequest, "validation_failed")
		errs, _ := res.body["errors"].([]any)
		if len(errs) != 1 || errs[0].(map[string]any)["pointer"] != "/locale" {
			t.Fatalf("%q: %s", v, res.raw)
		}
	}
	// An empty locale is the same as no locale.
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app", "locale": ""})
	expectStatus(t, res, http.StatusCreated, "")
	if res.body["locale"] != "en" {
		t.Fatalf("locale %v", res.body["locale"])
	}
}

func TestStartAuthorizeFlowUILocales(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ui@example.com")
	c, err := h.s.Q().GetClient(context.Background(), h.ten.ID, "cli_app")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		uiLocales, want, subject string
	}{
		{"fr", "fr", "Votre code OathID"},
		{"es fr-CA", "fr-CA", "Votre code OathID"},
		// An unsupported ui_locales falls through to the header.
		{"es", "de", "Ihr OathID-Code"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/oauth2/authorize?client_id=cli_app", nil)
		req.Header.Set("Accept-Language", "de")
		returnTo := "http://localhost:8000/oauth2/authorize?client_id=cli_app&state=s&ui_locales=" + strings.ReplaceAll(tc.uiLocales, " ", "+")
		flowID, err := h.eng.StartAuthorizeFlow(rec, req, h.ten, c, returnTo, nil)
		if err != nil {
			t.Fatal(err)
		}
		var cookie *http.Cookie
		for _, ck := range rec.Result().Cookies() {
			if ck.Name == "oathid_flow" {
				cookie = ck
			}
		}
		if cookie == nil {
			t.Fatal("no flow cookie")
		}
		b := h.browser()
		u, _ := http.NewRequest("GET", h.srv.URL, nil)
		b.c.Jar.SetCookies(u.URL, []*http.Cookie{{Name: cookie.Name, Value: cookie.Value, Path: "/"}})
		got := b.do("GET", "/v1/flows/"+flowID, nil, nil)
		expectStatus(t, got, http.StatusOK, "")
		if got.body["locale"] != tc.want {
			t.Fatalf("ui_locales %q: locale %v", tc.uiLocales, got.body["locale"])
		}
		b.csrf = got.body["csrf_token"].(string)
		expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "ui@example.com", "method": "email_code"}), http.StatusOK, "")
		if m := h.lastEmail(); m.Subject != tc.subject {
			t.Fatalf("ui_locales %q: email %+v", tc.uiLocales, m)
		}
	}
}

func TestLocaleOf(t *testing.T) {
	ten := &store.Tenant{Settings: store.TenantSettings{DefaultLocale: "fr", Locales: []string{"fr", "de"}}}
	r := httptest.NewRequest("GET", "/", nil)
	if got := localeOf(r, ten, i18n.Hints{}); got != "fr" {
		t.Fatalf("no hints: %q", got)
	}
	r.Header.Add("Accept-Language", "en")
	r.Header.Add("Accept-Language", "de;q=0.5")
	if got := localeOf(r, ten, i18n.Hints{}); got != "de" {
		t.Fatalf("two Accept-Language headers: %q", got)
	}
	if got := localeOf(r, ten, i18n.Hints{UILocales: uiLocalesOf("https://id.example.com/authorize?ui_locales=fr-CA%20de")}); got != "fr-CA" {
		t.Fatalf("ui_locales: %q", got)
	}
	if got := uiLocalesOf("://bad"); got != "" {
		t.Fatalf("bad URL: %q", got)
	}
}
