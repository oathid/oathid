package oathidcmd

import (
	"bytes"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/oathid/oathid/module"
)

// oathid version lists each module with its interface and its core API version,
// and the warnings of the modules. The first line does not change.
func TestVersionListsModulesAndWarnings(t *testing.T) {
	var out bytes.Buffer
	mods := []module.Entry{
		{ID: "keys.acme", Interface: "keys.Driver/v1", CoreAPI: module.CoreAPIv1_0},
		{ID: "keys.local", Interface: "keys.Driver/v1", CoreAPI: module.CoreAPIv1_0},
	}
	warn := "the module keys.acme implements keys.Driver/v1, which is deprecated: use keys.Driver/v2"
	b := BuildInfo{Version: "0.6.0", Commit: "abc1234", Date: "2026-12-14T00:20:00Z"}
	if err := writeVersion(&out, b, mods, []string{warn}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	first, _, _ := strings.Cut(got, "\n")
	if first != "oathid 0.6.0 (commit abc1234, built 2026-12-14T00:20:00Z)" {
		t.Errorf("first line: %q", first)
	}
	for _, re := range []string{
		`(?m)^core API ` + regexp.QuoteMeta(module.CoreAPI().String()) + `$`,
		`(?m)^  keys\.acme +keys\.Driver/v1 +1\.0$`,
		`(?m)^  keys\.local +keys\.Driver/v1 +1\.0$`,
		`(?m)^warnings:\n  ` + regexp.QuoteMeta(warn) + `$`,
	} {
		if !regexp.MustCompile(re).MatchString(got) {
			t.Errorf("the output does not match %s:\n%s", re, got)
		}
	}
}

// The binary of this repository has the built-in key driver, and no warnings.
func TestVersionOfThisBinary(t *testing.T) {
	var out bytes.Buffer
	if err := run(BuildInfo{Version: "dev", Commit: "none", Date: "unknown"}, []string{"version"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.HasPrefix(got, "oathid dev (commit none, built unknown)\n") {
		t.Errorf("first line:\n%s", got)
	}
	if !regexp.MustCompile(`(?m)^  keys\.local +keys\.Driver/v1 +1\.0$`).MatchString(got) {
		t.Errorf("no keys.local:\n%s", got)
	}
	if strings.Contains(got, "warnings:") {
		t.Errorf("warnings:\n%s", got)
	}
}

// A binary without -ldflags gets the version of the core module, if it has one.
func TestVersionWithoutLdflags(t *testing.T) {
	core := func(version string, replace *debug.Module) *debug.Module {
		return &debug.Module{Path: CorePath, Version: version, Replace: replace}
	}
	for _, tc := range []struct {
		name string
		bi   debug.BuildInfo
		want string
	}{
		{"custom", debug.BuildInfo{Main: debug.Module{Path: "oathid"}, Deps: []*debug.Module{core("v0.6.0", nil)}}, "0.6.0"},
		{"local core", debug.BuildInfo{Main: debug.Module{Path: "oathid"}, Deps: []*debug.Module{core("v0.0.0", &debug.Module{Path: "/src/oathid"})}}, "dev"},
		{"go install", debug.BuildInfo{Main: debug.Module{Path: CorePath, Version: "v1.4.0"}}, "1.4.0"},
		{"go build at a tag", debug.BuildInfo{Main: debug.Module{Path: CorePath, Version: "v1.4.0"}, Settings: []debug.BuildSetting{{Key: "vcs", Value: "git"}, {Key: "vcs.revision", Value: "abc"}}}, "dev"},
		{"go install at a commit", debug.BuildInfo{Main: debug.Module{Path: CorePath, Version: "v1.4.1-0.20261214000000-abcdefabcdef"}}, "1.4.1-0.20261214000000-abcdefabcdef"},
		{"go build after a tag", debug.BuildInfo{Main: debug.Module{Path: CorePath, Version: "v1.4.1-0.20261214000000-abcdefabcdef+dirty"}, Settings: []debug.BuildSetting{{Key: "vcs.modified", Value: "true"}}}, "dev"},
		{"go build without a version", debug.BuildInfo{Main: debug.Module{Path: CorePath, Version: "(devel)"}}, "dev"},
		{"no core", debug.BuildInfo{Main: debug.Module{Path: "example.com/x"}}, "dev"},
	} {
		if got := coreVersion(&tc.bi); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := (BuildInfo{Version: "0.7.0"}).resolve(); got != (BuildInfo{Version: "0.7.0", Commit: "none", Date: "unknown"}) {
		t.Errorf("resolve: %+v", got)
	}
}
