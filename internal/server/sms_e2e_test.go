package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/telemetry"
)

// lockedBuffer is a buffer for the console of a worker.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// admin sends a request to the Admin API with the dev key. For PATCH and PUT, it
// first reads the resource and sends its ETag in If-Match.
func (e *e2e) admin(method, path string, in any) map[string]any {
	e.t.Helper()
	u := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + path
	hdr := map[string]string{"Authorization": "Bearer " + devKey}
	if method == http.MethodPatch || method == http.MethodPut {
		resp, body := e.do("GET", u, nil, hdr)
		if resp.StatusCode != http.StatusOK {
			e.t.Fatalf("GET %s: %d %s", path, resp.StatusCode, body)
		}
		hdr["If-Match"] = resp.Header.Get("ETag")
	}
	var out map[string]any
	if st := e.jsonDo(method, u, in, hdr, &out); st/100 != 2 {
		e.t.Fatalf("%s %s: %d %v", method, path, st, out)
	}
	return out
}

// TestSMSCodeWithDevConsole is the acceptance test of issue #33: in the dev role, a
// person signs in with an SMS code through the authorize endpoint. The tenant
// selects no SMS module, thus the worker sends the SMS through sms.console, which
// writes it to the console. The test reads the code from the console. The tokens
// have the AMR value sms.
func TestSMSCodeWithDevConsole(t *testing.T) {
	cfg := config.Config{Role: config.RoleAll, SeedDev: true, Dev: true}
	e := newE2EConfig(t, cfg)
	logs := &syncBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(telemetry.NewLogHandler(logs, slog.LevelDebug)))
	t.Cleanup(func() { slog.SetDefault(old) })
	console := &lockedBuffer{}
	// The worker of the dev role, with the console in a buffer.
	worker := events.NewWorker(events.WorkerConfig{
		Store: e.s, MasterKey: e.km.MasterKey(), SMTPURL: cfg.SMTPURL, Console: consoleEmail(cfg), Dev: cfg.Dev, Out: console,
	})

	// The configuration of the tenant through the Admin API: a region, a schema with
	// a phone trait, the method sms_code and an identity with a phone number.
	e.admin("PATCH", "", map[string]any{"settings": map[string]any{"sms_countries": []string{"GB"}}})
	e.admin("POST", "/schemas", map[string]any{"id": "sch_phone", "name": "Phone", "schema": map[string]any{
		"type": "object",
		"properties": map[string]any{
			"email":  map[string]any{"type": "string", "x-oathid": map[string]any{"identifier": "email"}},
			"mobile": map[string]any{"type": "string", "x-oathid": map[string]any{"identifier": "phone"}},
		},
	}})
	def := e.admin("PUT", "/flow-definitions/sign_in", map[string]any{
		"enabled": true, "methods": []string{"passkey", "email_code", "sms_code"}, "schema_id": "sch_phone",
		"registration_enabled": true, "passkey_enrollment": "skip",
	})
	if !slices.Contains(def["methods"].([]any), any("sms_code")) {
		t.Fatalf("flow definition %v", def)
	}
	ident := e.admin("POST", "/identities", map[string]any{"schema_id": "sch_phone", "traits": map[string]any{"mobile": "+44 20 7946 0000"}})

	const phone = "+442079460000"
	var codes []string
	e.code = func() string {
		t.Helper()
		if n, err := worker.RunOnce(context.Background()); err != nil || n != 1 {
			t.Fatalf("worker: n=%d err=%v", n, err)
		}
		out := console.String()
		if !strings.Contains(out, "=== oathid dev SMS ===\nTo: "+phone+"\n\nYour OathID code is ") {
			t.Fatalf("console %q", out)
		}
		code := sixDigits.FindString(out[strings.Index(out, "Your OathID code is "):])
		if code == "" {
			t.Fatalf("the SMS has no code: %q", out)
		}
		codes = append(codes, code)
		return code
	}
	tok := e.signInWith("+44 20 7946 0000", "sms_code")
	if tok["access_token"] == nil || tok["id_token"] == nil {
		t.Fatalf("token %v", tok)
	}
	claims := jwtPart(t, tok["id_token"].(string), 1)
	if claims["sub"] != ident["id"] {
		t.Fatalf("sub %v, want %v", claims["sub"], ident["id"])
	}
	if amr, _ := claims["amr"].([]any); len(amr) != 1 || amr[0] != "sms" {
		t.Fatalf("amr %v", claims["amr"])
	}
	// The SMS went through the console, and the outbox keeps no phone number and no
	// code after the delivery.
	entries, err := e.s.Q().ListOutbox(context.Background(), e.tn.ID, store.OutboxSMS, 10)
	if err != nil || len(entries) != 1 || entries[0].DeliveredAt == nil {
		t.Fatalf("SMS entries %+v %v", entries, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(entries[0].Payload, &payload); err != nil || payload["to"] != nil || payload["code"] != nil || payload["text"] != nil {
		t.Fatalf("payload after the delivery %s %v", entries[0].Payload, err)
	}
	// No log line and no metric contains the phone number, the code or the text of
	// the SMS.
	_, metrics := e.do("GET", e.adm.URL+"/metrics", nil, nil)
	if !strings.Contains(logs.String(), "http request") || !strings.Contains(string(metrics), `oathid_outbox_delivered_total{kind="sms"}`) {
		t.Fatalf("the test did not get the logs or the metrics: %s", metrics)
	}
	for name, text := range map[string]string{"logs": logs.String(), "metrics": string(metrics)} {
		for _, secret := range append([]string{phone, "2079460000", "7946 0000", "Your OathID code"}, codes...) {
			if strings.Contains(text, secret) {
				t.Errorf("the %s contain %q", name, secret)
			}
		}
	}
	// The code proved the phone number.
	idf, err := e.s.Q().FindIdentifier(context.Background(), e.tn.ID, "phone", phone)
	if err != nil || !idf.Verified {
		t.Fatalf("identifier %+v %v", idf, err)
	}
}
