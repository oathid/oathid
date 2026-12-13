package main

import "testing"

func TestCheck(t *testing.T) {
	policy := Policy{
		Allowed: []string{"Apache-2.0", "MIT", "BSD-3-Clause"},
		Exceptions: []Exception{
			{Ecosystem: "go", Package: "github.com/muhlemmer/gu", Version: "v0.3.1", License: "Unlicense"},
		},
	}
	tests := []struct {
		name string
		dep  Dependency
		ok   bool
	}{
		{"allowed license", Dependency{"github.com/zitadel/oidc/v3", "v3.55.1", "Apache-2.0"}, true},
		{"exception with the exact version", Dependency{"github.com/muhlemmer/gu", "v0.3.1", "Unlicense"}, true},
		{"package in the excepted module", Dependency{"github.com/muhlemmer/gu/sub", "v0.3.1", "Unlicense"}, true},
		{"newer version of the excepted module", Dependency{"github.com/muhlemmer/gu", "v0.3.2", "Unlicense"}, false},
		{"other module with the same license", Dependency{"github.com/other/thing", "v1.0.0", "Unlicense"}, false},
		{"module with a similar prefix", Dependency{"github.com/muhlemmer/gux", "v0.3.1", "Unlicense"}, false},
		{"OR expression with one allowed choice", Dependency{"example.com/a", "v1.0.0", "MPL-2.0 OR MIT"}, true},
		{"AND expression with one forbidden part", Dependency{"example.com/b", "v1.0.0", "MIT AND MPL-2.0"}, false},
		{"unknown license", Dependency{"example.com/c", "v1.0.0", ""}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			failures := Check(policy, []Dependency{tt.dep})
			if got := len(failures) == 0; got != tt.ok {
				t.Fatalf("Check(%+v) passes = %v, want %v (failures: %v)", tt.dep, got, tt.ok, failures)
			}
		})
	}
}

func TestVersionOf(t *testing.T) {
	mods := []module{{"github.com/muhlemmer/gu", "v0.3.1"}}
	if v := versionOf(mods, "github.com/muhlemmer/gu", ""); v != "v0.3.1" {
		t.Fatalf("version from the modules = %q", v)
	}
	if v := versionOf(nil, "golang.org/x/text", "https://cs.opensource.google/go/x/text/+/v0.44.0:LICENSE"); v != "v0.44.0" {
		t.Fatalf("version from a cs.opensource.google URL = %q", v)
	}
	if v := versionOf(nil, "github.com/a/b", "https://github.com/a/b/blob/v1.2.3/LICENSE"); v != "v1.2.3" {
		t.Fatalf("version from a GitHub URL = %q", v)
	}
}
