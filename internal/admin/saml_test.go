package admin_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/connectors/samltest"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// A SAML connection gets its own key pair. A read gives the member saml and
// saml_metadata_url, and never the private key (record 0032, items 19 and 47).
func TestSAMLConnection(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("consaml")
	base := "/tenants/" + tid + "/connections"
	idp := samltest.New(t)
	md := idp.MetadataXML()

	r := h.do("POST", base, h.owner, map[string]any{"type": "saml", "name": "Enterprise", "enabled": true,
		"saml": map[string]any{"idp_metadata_xml": md}})
	h.expect(r, 201, "")
	c := r.m(t)
	cid := c["id"].(string)
	sd, _ := c["saml"].(map[string]any)
	if c["type"] != "saml" || c["preset"] != nil || c["client_secret_set"] != false || c["client_id"] != nil ||
		c["trust_email_verified"] != false || c["apple"] != nil || sd == nil || sd["entity_id"] != idp.EntityID() ||
		sd["idp_metadata_xml"] != md || sd["idp_metadata_url"] != nil ||
		c["saml_metadata_url"] != "https://consaml.example.com/v1/connections/"+cid+"/saml/metadata" ||
		c["callback_url"] != "https://consaml.example.com/v1/connections/"+cid+"/callback" {
		t.Fatalf("connection %v", c)
	}
	if strings.Contains(string(r.body), "PRIVATE") || strings.Contains(string(r.body), "saml_certificate") {
		t.Fatalf("the read contains the key: %s", r.body)
	}

	// The master key encrypts the private key, bound to the tenant, the connection
	// and its name. The certificate holds the public key of the private key.
	ctx := context.Background()
	stored, err := h.s.Q().GetConnection(ctx, tid, cid)
	if err != nil {
		t.Fatal(err)
	}
	der, err := h.km.MasterKey().Open(stored.PrivateKeyEnc, connectors.SecretAAD(tid, cid, connectors.SecretSAMLKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.km.MasterKey().Open(stored.PrivateKeyEnc, connectors.SecretAAD(tid, cid, connectors.SecretPrivateKey)); err == nil {
		t.Fatal("the key decrypts with a different name")
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(stored.Config.SAMLCertificate)
	if err != nil {
		t.Fatal(err)
	}
	if !k.(*rsa.PrivateKey).PublicKey.Equal(cert.PublicKey) {
		t.Fatal("the certificate does not hold the public key of the private key")
	}

	// An update keeps the key pair. A change from the document to its URL keeps the
	// entity ID.
	r = h.do("PATCH", base+"/"+cid, h.owner, map[string]any{"name": "Renamed", "mapping": map[string]string{"email": "mail"},
		"saml": map[string]any{"idp_metadata_xml": nil, "idp_metadata_url": "https://idp.example.com/metadata"}}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	c = r.m(t)
	sd = c["saml"].(map[string]any)
	if c["name"] != "Renamed" || sd["entity_id"] != idp.EntityID() || sd["idp_metadata_url"] != "https://idp.example.com/metadata" ||
		sd["idp_metadata_xml"] != nil {
		t.Fatalf("updated connection %v", c)
	}
	after, err := h.s.Q().GetConnection(ctx, tid, cid)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after.PrivateKeyEnc, stored.PrivateKeyEnc) || !bytes.Equal(after.Config.SAMLCertificate, stored.Config.SAMLCertificate) {
		t.Fatal("the update changed the key pair")
	}

	// A metadata URL needs the entity ID.
	r = h.do("POST", base, h.owner, map[string]any{"type": "saml", "name": "URL", "enabled": true,
		"saml": map[string]any{"idp_metadata_url": "https://idp.example.com/metadata", "entity_id": "https://idp.example.com/entity"}})
	h.expect(r, 201, "")
	if sd := r.m(t)["saml"].(map[string]any); sd["entity_id"] != "https://idp.example.com/entity" {
		t.Fatalf("saml member %v", sd)
	}
}

func TestSAMLConnectionValidation(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("consamlval")
	base := "/tenants/" + tid + "/connections"
	idp := samltest.New(t)
	md := idp.MetadataXML()
	saml := func(member map[string]any, other map[string]any) map[string]any {
		m := map[string]any{"type": "saml", "name": "Enterprise", "enabled": true}
		if member != nil {
			m["saml"] = member
		}
		for k, v := range other {
			m[k] = v
		}
		return m
	}
	for _, tc := range []struct {
		name          string
		body          map[string]any
		pointer, code string
	}{
		{"no saml member", saml(nil, nil), "/saml", "required"},
		{"no metadata", saml(map[string]any{"entity_id": "x"}, nil), "/saml", "required"},
		{"URL and document", saml(map[string]any{"idp_metadata_url": "https://idp.example.com/m", "idp_metadata_xml": md}, nil), "/saml", "invalid"},
		{"http URL", saml(map[string]any{"idp_metadata_url": "http://idp.example.com/m", "entity_id": "x"}, nil), "/saml/idp_metadata_url", "invalid_url"},
		{"URL without entity ID", saml(map[string]any{"idp_metadata_url": "https://idp.example.com/m"}, nil), "/saml/entity_id", "required"},
		{"document that is not metadata", saml(map[string]any{"idp_metadata_xml": "<x/>"}, nil), "/saml/idp_metadata_xml", "invalid"},
		{"document of a different entity", saml(map[string]any{"idp_metadata_xml": md, "entity_id": "https://other.example.com"}, nil),
			"/saml/idp_metadata_xml", "invalid"},
		{"http single sign-on service", saml(map[string]any{"idp_metadata_xml": strings.ReplaceAll(md, `Location="https://`, `Location="http://`)}, nil),
			"/saml/idp_metadata_xml", "invalid"},
		{"large document", saml(map[string]any{"idp_metadata_xml": md + strings.Repeat(" ", 256<<10)}, nil), "/saml/idp_metadata_xml", "too_long"},
		{"long entity ID", saml(map[string]any{"idp_metadata_url": "https://idp.example.com/m", "entity_id": strings.Repeat("e", 1025)}, nil),
			"/saml/entity_id", "too_long"},
		{"client ID", saml(map[string]any{"idp_metadata_xml": md}, map[string]any{"client_id": "c"}), "/client_id", "not_permitted"},
		{"client secret", saml(map[string]any{"idp_metadata_xml": md}, map[string]any{"client_secret": "s"}), "/client_secret", "not_permitted"},
		{"scopes", saml(map[string]any{"idp_metadata_xml": md}, map[string]any{"scopes": []string{"openid"}}), "/scopes", "not_permitted"},
		{"apple", saml(map[string]any{"idp_metadata_xml": md}, map[string]any{"apple": map[string]any{"team_id": "T"}}), "/apple", "not_permitted"},
		{"preset", saml(map[string]any{"idp_metadata_xml": md}, map[string]any{"preset": "google"}), "/type", "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectFieldError(t, h, h.do("POST", base, h.owner, tc.body), tc.pointer, tc.code)
		})
	}
	r := h.do("POST", base, h.owner, saml(map[string]any{"idp_metadata_xml": md}, nil))
	h.expect(r, 201, "")
	path := base + "/" + r.m(t)["id"].(string)
	expectFieldError(t, h, h.do("PATCH", path, h.owner, map[string]any{"client_secret": "s"}, "If-Match", `"v1"`),
		"/client_secret", "not_permitted")
	expectFieldError(t, h, h.do("PATCH", path, h.owner, map[string]any{"saml": nil}, "If-Match", `"v1"`), "/saml", "required")
	// The document of a different identity provider does not agree with the stored
	// entity ID.
	expectFieldError(t, h, h.do("PATCH", path, h.owner, map[string]any{"saml": map[string]any{"idp_metadata_xml": samltest.New(t).MetadataXML()}},
		"If-Match", `"v1"`), "/saml/idp_metadata_xml", "invalid")
}

// A SAML connection with accounts keeps its identity provider: the NameID of an
// account is unique only at one identity provider.
func TestSAMLConnectionWithAccountsKeepsItsProvider(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("consamlprov")
	base := "/tenants/" + tid + "/connections"
	ctx := context.Background()
	r := h.do("POST", base, h.owner, map[string]any{"type": "saml", "name": "URL", "enabled": true,
		"saml": map[string]any{"idp_metadata_url": "https://idp.example.com/metadata", "entity_id": "https://idp.example.com/entity"}})
	h.expect(r, 201, "")
	cid := r.m(t)["id"].(string)
	path := base + "/" + cid
	// Without accounts, the entity ID can change.
	h.expect(h.do("PATCH", path, h.owner, map[string]any{"saml": map[string]any{"entity_id": "https://idp.example.com/entity2"}},
		"If-Match", `"v1"`), 200, "")
	ident := &store.Identity{TenantID: tid, ID: id.New(id.Identity), SchemaID: store.DefaultSchemaID, State: "active",
		Traits: json.RawMessage(`{"email":"saml@example.com"}`)}
	if err := h.s.Q().CreateIdentity(ctx, ident); err != nil {
		t.Fatal(err)
	}
	cred := &store.Credential{TenantID: tid, ID: id.New(id.Credential), IdentityID: ident.ID, Type: store.CredentialConnection,
		Data: json.RawMessage(`{"connection_id":"` + cid + `"}`)}
	if err := h.s.Q().CreateCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	if err := h.s.Q().CreateConnectionAccount(ctx, tid, cid, "name-id-1", cred.ID); err != nil {
		t.Fatal(err)
	}
	expectFieldError(t, h, h.do("PATCH", path, h.owner, map[string]any{"saml": map[string]any{"entity_id": "https://idp.other.example.com"}},
		"If-Match", `"v2"`), "/saml/entity_id", "not_permitted")
	// A new metadata URL of the same identity provider is permitted, for example
	// after a change of its certificate.
	h.expect(h.do("PATCH", path, h.owner, map[string]any{"saml": map[string]any{"idp_metadata_url": "https://idp.example.com/metadata2"}},
		"If-Match", `"v2"`), 200, "")
}
