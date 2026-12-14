package admin_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// TestPasswordMinLengthSetting makes sure that the tenant setting password_min_length
// has the default 15 and accepts the values from 8 to 64.
func TestPasswordMinLengthSetting(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("pwlen")
	r := h.do("GET", "/tenants/"+tid, h.owner, nil)
	h.expect(r, 200, "")
	if r.m(t)["settings"].(map[string]any)["password_min_length"] != float64(15) {
		t.Fatalf("default: %s", r.body)
	}
	for _, v := range []int{7, 65, -1} {
		h.expect(h.do("PATCH", "/tenants/"+tid, h.owner, map[string]any{
			"settings": map[string]any{"password_min_length": v},
		}, "If-Match", `"v1"`), 400, "validation_failed")
	}
	r = h.do("PATCH", "/tenants/"+tid, h.owner, map[string]any{
		"settings": map[string]any{"password_min_length": 8},
	}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if r.m(t)["settings"].(map[string]any)["password_min_length"] != float64(8) {
		t.Fatalf("after the change: %s", r.body)
	}
	tn, err := h.s.Q().GetTenant(context.Background(), tid)
	if err != nil || tn.Settings.MinPasswordLength() != 8 {
		t.Fatalf("stored: %+v %v", tn, err)
	}
}

// TestPasswordMethod makes sure that the sign_in and the registration flows accept the
// method password, and that the other flow types refuse it.
func TestPasswordMethod(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("pwmethod")
	base := "/tenants/" + tid + "/flow-definitions/"
	for _, ft := range []string{"sign_in", "registration"} {
		r := h.do("PUT", base+ft, h.owner, map[string]any{"enabled": true, "methods": []string{"email_code", "password"}}, "If-Match", `"v0"`)
		h.expect(r, 200, "")
		if got := r.m(t)["methods"].([]any); len(got) != 2 || got[1] != "password" {
			t.Fatalf("%s: %s", ft, r.body)
		}
	}
	for _, ft := range []string{"verification", "recovery", "settings"} {
		h.expect(h.do("PUT", base+ft, h.owner, map[string]any{"enabled": true, "methods": []string{"password"}}, "If-Match", `"v0"`),
			400, "validation_failed")
	}
}

// TestPasswordCredentialList makes sure that the credential list shows a password
// without its hash.
func TestPasswordCredentialList(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tid := h.tenant("pwcred")
	base := "/tenants/" + tid + "/identities"
	r := h.do("POST", base, h.owner, map[string]any{"traits": map[string]any{"email": "pw@example.com"}})
	h.expect(r, 201, "")
	iid := r.m(t)["id"].(string)
	data, _ := json.Marshal(store.PasswordData{Hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"})
	c := &store.Credential{TenantID: tid, ID: id.New(id.Credential), IdentityID: iid, Type: store.CredentialPassword, Data: data}
	if err := h.s.Q().CreateCredential(ctx, c); err != nil {
		t.Fatal(err)
	}
	r = h.do("GET", base+"/"+iid+"/credentials", h.owner, nil)
	h.expect(r, 200, "")
	var list struct {
		Data []map[string]any `json:"data"`
	}
	r.decode(t, &list)
	if len(list.Data) != 1 || list.Data[0]["type"] != "password" || list.Data[0]["id"] != c.ID {
		t.Fatalf("credentials: %s", r.body)
	}
	if strings.Contains(string(r.body), "argon2id") || strings.Contains(string(r.body), "c2FsdHNhbHRzYWx0c2FsdA") {
		t.Fatalf("the list shows the hash: %s", r.body)
	}
	// The export of the identity also has no hash.
	r = h.do("GET", base+"/"+iid+"/export", h.owner, nil)
	h.expect(r, 200, "")
	if !strings.Contains(string(r.body), c.ID) || strings.Contains(string(r.body), "argon2id") {
		t.Fatalf("the export shows the hash: %s", r.body)
	}
}
