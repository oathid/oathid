package server

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/telemetry"
)

// At the start, the server writes a warning for each tenant with sms.smpp and
// "tls": false (record 0032, item 82). The warning has the tenant ID and the module
// ID, and no value of the configuration. A tenant with TLS gets no warning.
func TestStartLogsSMPPWithoutTLS(t *testing.T) {
	e := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true})
	adm := map[string]string{"Authorization": "Bearer " + devKey}
	base := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID
	setTLS := func(tls bool) {
		t.Helper()
		resp, _ := e.do("GET", base, nil, adm)
		hdr := map[string]string{"Authorization": "Bearer " + devKey, "If-Match": resp.Header.Get("ETag")}
		var out map[string]any
		st := e.jsonDo("PATCH", base, map[string]any{"settings": map[string]any{
			"modules": map[string]any{"sms.provider": "sms.smpp"},
			"module_config": map[string]any{"sms.provider": map[string]any{"host": "smsc-test.example.com", "tls": tls,
				"system_id": "sysid-test", "password": "smsc_pw", "source_addr": "Acme"}},
		}}, hdr, &out)
		if st != 200 {
			t.Fatalf("patch the tenant: %d %v", st, out)
		}
	}
	logs := func() string {
		t.Helper()
		buf := &syncBuffer{}
		old := slog.Default()
		slog.SetDefault(slog.New(telemetry.NewLogHandler(buf, slog.LevelDebug)))
		defer slog.SetDefault(old)
		e.app.logTenantWarnings(context.Background())
		return buf.String()
	}

	setTLS(true)
	if l := logs(); strings.Contains(l, "SMPP") {
		t.Fatalf("a warning for a tenant with TLS:\n%s", l)
	}
	setTLS(false)
	l := logs()
	if !strings.Contains(l, "the SMPP connector of the tenant sends the password without encryption") ||
		!strings.Contains(l, `"tenant":"`+e.tn.ID+`"`) || !strings.Contains(l, `"module":"sms.smpp"`) {
		t.Fatalf("no warning:\n%s", l)
	}
	for _, v := range []string{"smsc-test.example.com", "sysid-test", "smsc_pw"} {
		if strings.Contains(l, v) {
			t.Fatalf("the warning has a value of the configuration:\n%s", l)
		}
	}
}
