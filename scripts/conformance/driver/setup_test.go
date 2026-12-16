package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSetup(t *testing.T) {
	var tenant map[string]any
	var clients []map[string]any
	var policy map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/admin/") && r.Header.Get("Authorization") != "Bearer oak_test" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/health/ready":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/admin/v1/tenants":
			tenant = body
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"ten_1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/tenants/ten_1/risk-policy":
			w.Header().Set("ETag", `"v0"`)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPut && r.URL.Path == "/admin/v1/tenants/ten_1/risk-policy":
			if r.Header.Get("If-Match") != `"v0"` {
				http.Error(w, "precondition", http.StatusPreconditionFailed)
				return
			}
			policy = body
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && r.URL.Path == "/admin/v1/tenants/ten_1/clients":
			clients = append(clients, body)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": body["id"], "client_secret": "cs_" + body["id"].(string)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a := &admin{base: srv.URL, key: "oak_test", http: srv.Client()}
	if err := a.waitReady(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	cfg, err := setup(context.Background(), a, setupParams{
		Issuer: "https://oathid.test", SuiteURL: "https://localhost.emobix.co.uk:8443", Alias: "oathid",
	})
	if err != nil {
		t.Fatal(err)
	}
	if tenant["domain"] != "oathid.test" || tenant["issuer"] != "https://oathid.test" || tenant["ui_url"] != "https://oathid.test" {
		t.Errorf("tenant = %v", tenant)
	}
	if policy["delay_ms"] != float64(0) {
		t.Errorf("risk policy = %v", policy)
	}
	if len(clients) != 3 {
		t.Fatalf("clients = %v", clients)
	}
	for i, c := range clients {
		method := "client_secret_basic"
		if i == 2 {
			method = "client_secret_post"
		}
		uris, _ := c["redirect_uris"].([]any)
		if c["first_party"] != true || c["token_endpoint_auth_method"] != method || len(uris) != 1 ||
			uris[0] != "https://localhost.emobix.co.uk:8443/test/a/oathid/callback" {
			t.Errorf("client = %v", c)
		}
	}
	b, _ := json.Marshal(cfg)
	text := string(b)
	for _, want := range []string{
		`"discoveryUrl":"https://oathid.test/.well-known/openid-configuration"`,
		`"client":{"client_id":"cli_conformance_1","client_secret":"cs_cli_conformance_1"}`,
		`"client2":{"client_id":"cli_conformance_2","client_secret":"cs_cli_conformance_2"}`,
		`"client_secret_post":{"client_id":"cli_conformance_3","client_secret":"cs_cli_conformance_3"}`,
		`"match":"https://oathid.test/sign-in*"`,
		`"match":"https://oathid.test/step-up*"`,
		`"oidcc-ensure-registered-redirect-uri"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the configuration has no %s:\n%s", want, text)
		}
	}

	if _, err := setup(context.Background(), a, setupParams{Issuer: "http://oathid.test"}); err == nil {
		t.Error("setup with an http issuer: no error")
	}
}
