package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestThemeDarkSet makes sure that GET /v1/theme returns the member tokens_dark of
// a theme of the Admin API, with the cache headers, and a new ETag after an update
// (issue 13).
func TestThemeDarkSet(t *testing.T) {
	e := newE2E(t)
	auth := map[string]string{"Authorization": "Bearer " + devKey}
	themes := e.adm.URL + "/admin/v1/tenants/" + e.tn.ID + "/themes"

	// The tenant theme without a dark set: the document has no tokens_dark.
	var th map[string]any
	if st := e.jsonDo("POST", themes, map[string]any{"name": "Brand", "tokens": map[string]any{"color-primary": "#0b5fff"}},
		auth, &th); st != http.StatusCreated {
		t.Fatalf("create theme: %d %v", st, th)
	}
	id := th["id"].(string)
	get := func(hdr map[string]string) (*http.Response, map[string]any) {
		t.Helper()
		resp, b := e.do("GET", e.pub.URL+"/v1/theme", nil, hdr)
		var doc map[string]any
		if resp.StatusCode == http.StatusOK {
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatalf("theme: %s", b)
			}
		}
		return resp, doc
	}
	resp, doc := get(nil)
	if doc["id"] != id || resp.Header.Get("ETag") != `"`+id+`-v1"` {
		t.Fatalf("theme %v %v", doc, resp.Header)
	}
	if _, ok := doc["tokens_dark"]; ok {
		t.Fatalf("theme without a dark set has tokens_dark: %v", doc)
	}

	// An update adds the dark set: the document has it, with a new ETag.
	hdr := map[string]string{"Authorization": "Bearer " + devKey, "If-Match": `"v1"`}
	if st := e.jsonDo("PATCH", themes+"/"+id, map[string]any{"tokens_dark": map[string]any{"color-primary": "#bfdbfe"}}, hdr, &th); st != http.StatusOK {
		t.Fatalf("update theme: %d %v", st, th)
	}
	resp, doc = get(map[string]string{"If-None-Match": `"` + id + `-v1"`})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") != `"`+id+`-v2"` ||
		resp.Header.Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("theme after the update: %d %v", resp.StatusCode, resp.Header)
	}
	if dark, _ := doc["tokens_dark"].(map[string]any); dark["color-primary"] != "#bfdbfe" {
		t.Fatalf("tokens_dark %v", doc)
	}
	if resp, _ := get(map[string]string{"If-None-Match": `"` + id + `-v2"`}); resp.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match with the new ETag: %d", resp.StatusCode)
	}

	// A refused update does not change the theme or its ETag.
	hdr["If-Match"] = `"v2"`
	if st := e.jsonDo("PATCH", themes+"/"+id, map[string]any{"tokens_dark": map[string]any{"color-text": "#444444"}}, hdr, nil); st != http.StatusBadRequest {
		t.Fatalf("update with low contrast: %d", st)
	}
	if resp, _ := get(nil); resp.Header.Get("ETag") != `"`+id+`-v2"` {
		t.Fatalf("ETag after a refused update: %v", resp.Header)
	}
}
