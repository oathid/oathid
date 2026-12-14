package admin_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/store"
)

func fieldErrors(t *testing.T, r resp) []httpx.FieldError {
	t.Helper()
	var p httpx.Problem
	r.decode(t, &p)
	if p.Code != "validation_failed" {
		t.Fatalf("code %q, want validation_failed: %s", p.Code, r.body)
	}
	return p.Errors
}

// TestThemeDarkSetAndContrast examines the member tokens_dark (issue 13) and the
// contrast check of the colors (record 0023, sdk-node issue 3).
func TestThemeDarkSetAndContrast(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("thm")
	base := "/tenants/" + tid + "/themes"

	// A theme without tokens_dark stays valid. The response has no tokens_dark.
	r := h.do("POST", base, h.owner, map[string]any{"name": "Light", "tokens": map[string]any{"color-primary": "#0b5fff"}})
	h.expect(r, 201, "")
	light := r.m(t)
	if _, ok := light["tokens_dark"]; ok {
		t.Fatalf("theme without a dark set: %s", r.body)
	}
	lightID := light["id"].(string)
	r = h.do("PATCH", base+"/"+lightID, h.owner, map[string]any{"name": "Light 2"}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if _, ok := r.m(t)["tokens_dark"]; ok {
		t.Fatalf("patched theme without a dark set: %s", r.body)
	}

	// A theme with tokens_dark: the Admin API keeps the dark set and returns it.
	dark := map[string]any{"color-primary": "#93c5fd", "color-background": "#000000"}
	r = h.do("POST", base, h.owner, map[string]any{"name": "Dark", "client_id": nil, "tokens": map[string]any{}, "tokens_dark": dark})
	h.expect(r, 201, "")
	th := r.m(t)
	thid := th["id"].(string)
	if got := th["tokens_dark"].(map[string]any); got["color-primary"] != "#93c5fd" || got["color-background"] != "#000000" {
		t.Fatalf("theme with a dark set: %s", r.body)
	}
	r = h.do("GET", base+"/"+thid, h.owner, nil)
	h.expect(r, 200, "")
	if r.m(t)["tokens_dark"].(map[string]any)["color-primary"] != "#93c5fd" {
		t.Fatalf("read theme: %s", r.body)
	}

	// One light pair and one dark pair with too little contrast: two field errors.
	r = h.do("POST", base, h.owner, map[string]any{"name": "Low",
		"tokens":      map[string]any{"color-success": "#777777", "color-success-surface": "#ffffff"},
		"tokens_dark": map[string]any{"color-border": "#4b5563"}})
	h.expect(r, 400, "validation_failed")
	errs := fieldErrors(t, r)
	if len(errs) != 2 {
		t.Fatalf("errors %+v, want 2", errs)
	}
	if e := errs[0]; e.Pointer != "/tokens/color-success" || e.Code != "contrast_too_low" || e.Scheme != "light" ||
		len(e.Pair) != 2 || e.Pair[0] != "color-success" || e.Pair[1] != "color-success-surface" || e.Ratio != 4.47 ||
		e.Required != 4.5 {
		t.Fatalf("light error %+v", e)
	}
	// #4b5563 on the dark surface #1f2937 is 1.94:1.
	if e := errs[1]; e.Pointer != "/tokens_dark/color-border" || e.Code != "contrast_too_low" || e.Scheme != "dark" ||
		len(e.Pair) != 2 || e.Pair[0] != "color-border" || e.Pair[1] != "color-surface" || e.Ratio != 1.94 ||
		e.Required != 3 {
		t.Fatalf("dark error %+v", e)
	}

	// A color token that is not #rgb or #rrggbb gets color_format.
	r = h.do("POST", base, h.owner, map[string]any{"name": "Bad", "tokens": map[string]any{"color-text": "rgb(0, 0, 0)"}})
	h.expect(r, 400, "validation_failed")
	if errs := fieldErrors(t, r); len(errs) != 1 || errs[0].Pointer != "/tokens/color-text" || errs[0].Code != "color_format" {
		t.Fatalf("errors %+v", errs)
	}

	// An update also runs the check. The theme does not change.
	r = h.do("PATCH", base+"/"+thid, h.owner, map[string]any{"tokens_dark": map[string]any{"color-text": "#333333"}}, "If-Match", `"v1"`)
	h.expect(r, 400, "validation_failed")
	if errs := fieldErrors(t, r); len(errs) == 0 || errs[0].Pointer != "/tokens_dark/color-text" || errs[0].Scheme != "dark" {
		t.Fatalf("errors %+v", errs)
	}
	r = h.do("PATCH", base+"/"+lightID, h.owner, map[string]any{"tokens": map[string]any{"color-text": "#cccccc"}}, "If-Match", `"v2"`)
	h.expect(r, 400, "validation_failed")
	r = h.do("GET", base+"/"+thid, h.owner, nil)
	if r.header.Get("ETag") != `"v1"` {
		t.Fatalf("the refused update changed the theme: %s %v", r.body, r.header)
	}

	// A valid update changes the dark set, and null removes it (JSON Merge Patch).
	r = h.do("PATCH", base+"/"+thid, h.owner, map[string]any{"tokens_dark": map[string]any{"color-background": nil, "color-text": "#ffffff"}},
		"If-Match", `"v1"`)
	h.expect(r, 200, "")
	got := r.m(t)["tokens_dark"].(map[string]any)
	if _, ok := got["color-background"]; ok || got["color-text"] != "#ffffff" || got["color-primary"] != "#93c5fd" {
		t.Fatalf("patched dark set %v", got)
	}
	r = h.do("PATCH", base+"/"+thid, h.owner, map[string]any{"tokens_dark": nil}, "If-Match", `"v2"`)
	h.expect(r, 200, "")
	if _, ok := r.m(t)["tokens_dark"]; ok {
		t.Fatalf("the dark set is not removed: %s", r.body)
	}

	// An empty dark set is the same as no dark set. A color with spaces gets
	// color_format.
	r = h.do("POST", base, h.owner, map[string]any{"name": "Empty", "tokens_dark": map[string]any{}})
	h.expect(r, 201, "")
	if _, ok := r.m(t)["tokens_dark"]; ok {
		t.Fatalf("theme with an empty dark set: %s", r.body)
	}
	r = h.do("POST", base, h.owner, map[string]any{"name": "Space", "tokens_dark": map[string]any{"color-text": " #ffffff"}})
	h.expect(r, 400, "validation_failed")
	if errs := fieldErrors(t, r); len(errs) != 1 || errs[0].Pointer != "/tokens_dark/color-text" || errs[0].Code != "color_format" {
		t.Fatalf("errors %+v", errs)
	}

	// A theme of release 0.1 with low contrast keeps its colors. Its next update must
	// correct them.
	old := &store.Theme{TenantID: tid, ID: "thm_old", Name: "Old", Document: json.RawMessage(`{"tokens":{"color-text":"#cccccc"}}`)}
	if err := h.s.Q().CreateTheme(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	h.expect(h.do("GET", base+"/thm_old", h.owner, nil), 200, "")
	r = h.do("PATCH", base+"/thm_old", h.owner, map[string]any{"name": "Old 2"}, "If-Match", `"v1"`)
	h.expect(r, 400, "validation_failed")
	if errs := fieldErrors(t, r); len(errs) != 2 || errs[0].Pointer != "/tokens/color-text" {
		t.Fatalf("errors %+v", errs)
	}
	h.expect(h.do("PATCH", base+"/thm_old", h.owner, map[string]any{"name": "Old 2", "tokens": map[string]any{"color-text": "#111111"}},
		"If-Match", `"v1"`), 200, "")

	// tokens_dark must be an object of strings.
	h.expect(h.do("POST", base, h.owner, map[string]any{"name": "Type", "tokens_dark": "dark"}), 400, "validation_failed")
	h.expect(h.do("POST", base, h.owner, map[string]any{"name": "Type", "tokens_dark": map[string]any{"color-text": 5}}), 400, "validation_failed")
}
