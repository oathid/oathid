package theme

import (
	"math"
	"testing"

	"github.com/oathid/oathid/internal/httpx"
)

func mustHex(t *testing.T, s string) RGB {
	t.Helper()
	c, ok := ParseHex(s)
	if !ok {
		t.Fatalf("ParseHex(%q) failed", s)
	}
	return c
}

func TestRatioKnownValues(t *testing.T) {
	for _, tc := range []struct {
		fg, bg string
		want   float64 // the exact ratio, to four decimals
	}{
		{"#777777", "#ffffff", 4.4781}, // WebAIM shows 4.47:1
		{"#767676", "#ffffff", 4.5422}, // the lightest gray that passes on white
		{"#000000", "#ffffff", 21},
		{"#ffffff", "#000", 21},
		{"#0b5fff", "#0b5fff", 1},
	} {
		got := Ratio(mustHex(t, tc.fg), mustHex(t, tc.bg))
		if math.Abs(got-tc.want) > 0.00005 {
			t.Errorf("Ratio(%s, %s) = %.6f, want %.4f", tc.fg, tc.bg, got, tc.want)
		}
	}
	if got := truncate(Ratio(mustHex(t, "#777777"), mustHex(t, "#ffffff"))); got != 4.47 {
		t.Errorf("truncated ratio %v, want 4.47", got)
	}
}

func TestParseHex(t *testing.T) {
	for in, want := range map[string]RGB{
		"#fff":    {255, 255, 255},
		"#FFF":    {255, 255, 255},
		"#0b5fff": {0x0b, 0x5f, 0xff},
		"#123":    {0x11, 0x22, 0x33},
	} {
		if got, ok := ParseHex(in); !ok || got != want {
			t.Errorf("ParseHex(%q) = %v %v, want %v", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "#", "fff", " #0b5fff", "#0b5fff\n", "#ff", "#ffff", "#fffff", "#ffffffff", "#ggg", "#+12345", "#12 345",
		"rgb(0, 0, 0)", "red", "var(--x)", "#é1"} {
		if _, ok := ParseHex(in); ok {
			t.Errorf("ParseHex(%q) succeeded", in)
		}
	}
}

// TestDefaultsPass makes sure that the built-in colors of the UIs pass each pair.
// Check does not examine a pair of two default values.
func TestDefaultsPass(t *testing.T) {
	for scheme, defaults := range map[string]map[string]string{SchemeLight: LightDefaults, SchemeDark: DarkDefaults} {
		if len(defaults) != 13 {
			t.Errorf("%s: %d default colors, want 13", scheme, len(defaults))
		}
		for name, v := range defaults {
			if _, ok := ParseHex(v); !ok {
				t.Errorf("%s: the default %s=%q is not a color", scheme, name, v)
			}
		}
		for _, p := range Pairs {
			fg, okF := defaults[p.Foreground]
			bg, okB := defaults[p.Background]
			if !okF || !okB {
				t.Fatalf("%s: the pair %s on %s has no default", scheme, p.Foreground, p.Background)
			}
			if r := Ratio(mustHex(t, fg), mustHex(t, bg)); r < p.Required {
				t.Errorf("%s: %s on %s is %.2f, want %.1f", scheme, p.Foreground, p.Background, r, p.Required)
			}
		}
	}
	for name := range LightDefaults {
		if _, ok := DarkDefaults[name]; !ok {
			t.Errorf("%s has no dark default", name)
		}
	}
	if errs := Check(nil, nil); len(errs) != 0 {
		t.Fatalf("errors without tokens: %+v", errs)
	}
	if errs := Check(LightDefaults, DarkDefaults); len(errs) != 0 {
		t.Fatalf("errors of the defaults: %+v", errs)
	}
}

func byPointer(errs []httpx.FieldError) map[string][]httpx.FieldError {
	out := map[string][]httpx.FieldError{}
	for _, e := range errs {
		out[e.Pointer] = append(out[e.Pointer], e)
	}
	return out
}

func TestCheck(t *testing.T) {
	// One light pair and one dark pair fail. A missing token has its default value.
	errs := Check(
		map[string]string{"color-success": "#777777", "color-success-surface": "#ffffff", "radius": "4px"},
		map[string]string{"color-border": "#4b5563"},
	)
	if len(errs) != 2 {
		t.Fatalf("errors %+v, want 2", errs)
	}
	light, dark := errs[0], errs[1]
	if light.Pointer != "/tokens/color-success" || light.Code != CodeContrastTooLow || light.Scheme != SchemeLight ||
		light.Pair[0] != "color-success" || light.Pair[1] != "color-success-surface" || light.Ratio != 4.47 ||
		light.Required != 4.5 || light.Detail == "" {
		t.Fatalf("light error %+v", light)
	}
	wantDark := truncate(Ratio(mustHex(t, "#4b5563"), mustHex(t, DarkDefaults["color-surface"])))
	if dark.Pointer != "/tokens_dark/color-border" || dark.Scheme != SchemeDark || dark.Pair[0] != "color-border" ||
		dark.Pair[1] != "color-surface" || dark.Ratio != wantDark || dark.Required != 3 {
		t.Fatalf("dark error %+v, want ratio %v", dark, wantDark)
	}

	// Without a dark set, the dark scheme is not examined. A dark text color on the
	// light surface passes.
	if errs := Check(map[string]string{"color-text": "#000000"}, nil); len(errs) != 0 {
		t.Fatalf("errors without a dark set: %+v", errs)
	}

	// The pointer goes to the token of the theme: here the background, because the
	// foregrounds have their dark default values.
	errs = Check(nil, map[string]string{"color-surface": "#ffffff"})
	got := byPointer(errs)
	if len(got) != 1 || len(got["/tokens_dark/color-surface"]) != 6 {
		t.Fatalf("errors of a white dark surface: %+v", errs)
	}

	// The keys of the UI: "color.primary" and "colorPrimary" are "color-primary".
	for _, key := range []string{"color.primary", "colorPrimary", "color_primary", "Color Primary", "color\u00a0primary"} {
		errs := Check(map[string]string{key: "#ffff00"}, nil)
		if len(errs) == 0 || errs[0].Pointer != "/tokens/"+key || errs[0].Pair[0] != "color-primary" {
			t.Fatalf("%s: errors %+v", key, errs)
		}
	}
	// The UI does not apply these keys to color-primary, thus the check skips them.
	for _, key := range []string{"--color-primary", "color-primary-", "COLORPrimary"} {
		if errs := Check(map[string]string{key: "#ffff00"}, nil); len(errs) != 0 {
			t.Fatalf("%s: errors %+v", key, errs)
		}
	}
	// A key with "/" is escaped in the pointer.
	errs = Check(map[string]string{"color/text": "#ffffff"}, nil)
	if len(errs) == 0 || errs[0].Pointer != "/tokens/color~1text" {
		t.Fatalf("escaped pointer: %+v", errs)
	}
	// Two keys of one token: the check examines each value.
	errs = Check(map[string]string{"color-text": "#111827", "color.text": "#eeeeee"}, nil)
	if got := byPointer(errs); len(got) != 1 || len(got["/tokens/color.text"]) != 2 {
		t.Fatalf("two keys of one token: %+v", errs)
	}
}

func TestCheckColorFormat(t *testing.T) {
	errs := Check(map[string]string{
		"color-text":          "rgb(0, 0, 0)",
		"color-border-subtle": "red",
		"color-accent":        "red", // not a color token of the UIs
		"font-family":         "system-ui",
	}, map[string]string{"color-focus": "#93c5fdff"})
	got := byPointer(errs)
	if len(errs) != 3 || len(got["/tokens/color-text"]) != 1 || len(got["/tokens/color-border-subtle"]) != 1 ||
		len(got["/tokens_dark/color-focus"]) != 1 {
		t.Fatalf("errors %+v", errs)
	}
	for _, e := range errs {
		if e.Code != CodeColorFormat || e.Scheme != "" || e.Pair != nil {
			t.Fatalf("error %+v", e)
		}
	}
}
