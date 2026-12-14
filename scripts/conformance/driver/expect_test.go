package main

import (
	"strings"
	"testing"
)

const sampleExpected = `# test module, result, condition, cause
oidcc-codereuse-30seconds  warning  EnsureHttpStatusCodeIs4xx  OathID does not revoke the tokens of a used code.
oidcc-server-client-secret-post  failure  CallTokenEndpoint  OathID has no client_secret_post.
oidcc-scope-*  skipped  -  OathID has no address or phone scope.
oidcc-ensure-registered-redirect-uri  review  -  A person must look at the image of the error page.
`

func TestParseExpectations(t *testing.T) {
	exps, err := parseExpectations(strings.NewReader(sampleExpected))
	if err != nil {
		t.Fatal(err)
	}
	if len(exps) != 4 {
		t.Fatalf("%d expectations, want 4", len(exps))
	}
	if e := exps[2]; e.Test != "oidcc-scope-*" || e.Result != "skipped" || e.Condition != "-" ||
		e.Cause != "OathID has no address or phone scope." || e.Line != 4 {
		t.Fatalf("expectation = %+v", e)
	}
	for name, text := range map[string]string{
		"no cause":                  "oidcc-server warning SomeCondition\n",
		"unknown result":            "oidcc-server error SomeCondition cause\n",
		"condition for skipped":     "oidcc-server skipped SomeCondition cause\n",
		"no condition for warnings": "oidcc-server warning - cause\n",
		"bad pattern":               "oidcc-[ warning X cause\n",
	} {
		if _, err := parseExpectations(strings.NewReader(text)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestEvaluate(t *testing.T) {
	passed := module{Test: "oidcc-server", Status: "FINISHED", Result: "PASSED"}
	reuse := module{Test: "oidcc-codereuse-30seconds", Status: "FINISHED", Result: "WARNING",
		Findings: []finding{{Result: "warning", Condition: "EnsureHttpStatusCodeIs4xx", Message: "not revoked"}}}
	post := module{Test: "oidcc-server-client-secret-post", Status: "INTERRUPTED", Result: "FAILED",
		Findings: []finding{{Result: "failure", Condition: "CallTokenEndpoint", Message: "401"}}}
	scope := module{Test: "oidcc-scope-address", Status: "FINISHED", Result: "SKIPPED", Notes: []string{"not supported"}}
	review := module{Test: "oidcc-ensure-registered-redirect-uri", Status: "FINISHED", Result: "REVIEW"}
	all := []module{passed, reuse, post, scope, review}

	tests := []struct {
		name     string
		mods     []module
		problems []string // Parts of the problems, in order.
	}{
		{"all expected", all, nil},
		{"unexpected warning", append(all[:1:1], module{Test: "oidcc-server", Status: "FINISHED", Result: "WARNING",
			Findings: []finding{{Result: "warning", Condition: "CheckX", Message: "m"}}}),
			[]string{"oidcc-server: unexpected warning of CheckX"}},
		{"expected warning on another module", []module{{Test: "oidcc-userinfo-get", Status: "FINISHED", Result: "WARNING",
			Findings: []finding{{Result: "warning", Condition: "EnsureHttpStatusCodeIs4xx", Message: "m"}}}},
			[]string{"oidcc-userinfo-get: unexpected warning"}},
		{"a warning as a failure", []module{{Test: "oidcc-codereuse-30seconds", Status: "FINISHED", Result: "FAILED",
			Findings: []finding{{Result: "failure", Condition: "EnsureHttpStatusCodeIs4xx", Message: "m"}}}},
			[]string{"unexpected failure of EnsureHttpStatusCodeIs4xx", "line 2 of the expected results did not occur"}},
		{"expected warning did not occur", []module{{Test: "oidcc-codereuse-30seconds", Status: "FINISHED", Result: "PASSED"}},
			[]string{"line 2 of the expected results did not occur"}},
		{"unexpected skip", []module{{Test: "oidcc-server", Status: "FINISHED", Result: "SKIPPED"}},
			[]string{"oidcc-server: unexpected result SKIPPED"}},
		{"unexpected review", []module{{Test: "oidcc-server", Status: "FINISHED", Result: "REVIEW"}},
			[]string{"oidcc-server: unexpected result REVIEW"}},
		{"timeout", []module{{Test: "oidcc-server", Status: "TIMEOUT", Result: "UNKNOWN"}},
			[]string{"did not finish (status TIMEOUT)", "unknown result"}},
		{"failed without a failure", []module{{Test: "oidcc-server", Status: "INTERRUPTED", Result: "FAILED"}},
			[]string{"did not finish (status INTERRUPTED)", "FAILED, but the log has no failure"}},
		{"interrupted without a failure", []module{{Test: "oidcc-server", Status: "INTERRUPTED", Result: "PASSED"}},
			[]string{"did not finish (status INTERRUPTED)"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exps, err := parseExpectations(strings.NewReader(sampleExpected))
			if err != nil {
				t.Fatal(err)
			}
			report, problems := evaluate(tt.mods, exps)
			if len(problems) != len(tt.problems) {
				t.Fatalf("problems = %q, want %d problems like %q", problems, len(tt.problems), tt.problems)
			}
			for i, want := range tt.problems {
				if !strings.Contains(problems[i], want) {
					t.Errorf("problem %d = %q, want it to contain %q", i, problems[i], want)
				}
			}
			if len(report) < len(tt.mods) {
				t.Errorf("report = %q", report)
			}
		})
	}

	// The report gives the cause of each expected warning.
	exps, _ := parseExpectations(strings.NewReader(sampleExpected))
	report, _ := evaluate(all, exps)
	if text := strings.Join(report, "\n"); !strings.Contains(text, "cause: OathID does not revoke the tokens of a used code.") ||
		!strings.Contains(text, "cause: A person must look at the image of the error page.") {
		t.Errorf("the report has no causes:\n%s", text)
	}
}

func TestFindings(t *testing.T) {
	fs, notes := findings([]logEntry{
		{Src: "-START-BLOCK-", StartBlock: true, BlockID: "b1", Msg: "Userinfo"},
		{Src: "CheckA", Result: "SUCCESS", BlockID: "b1"},
		{Src: "CheckB", Result: "WARNING", BlockID: "b1", Msg: "w"},
		{Src: "CheckC", Result: "FAILURE", Msg: "f"},
		{Src: "Runner", Result: "SKIPPED", Msg: "not supported"},
	})
	if len(fs) != 2 || fs[0] != (finding{"warning", "CheckB", "w", "Userinfo"}) || fs[1] != (finding{"failure", "CheckC", "f", ""}) {
		t.Fatalf("findings = %+v", fs)
	}
	if len(notes) != 1 || notes[0] != "not supported" {
		t.Fatalf("notes = %q", notes)
	}
}

func TestParsePlan(t *testing.T) {
	p, err := parsePlan("oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]")
	if err != nil || p.Name != "oidcc-basic-certification-test-plan" || len(p.Variant) != 2 ||
		p.Variant["server_metadata"] != "discovery" || p.Variant["client_registration"] != "static_client" {
		t.Fatalf("parsePlan = %+v, %v", p, err)
	}
	if p, err := parsePlan("oidcc-config-certification-test-plan"); err != nil || len(p.Variant) != 0 {
		t.Fatalf("parsePlan without variant = %+v, %v", p, err)
	}
	for _, bad := range []string{"", "Plan", "plan[x]", "plan[a=b"} {
		if _, err := parsePlan(bad); err == nil {
			t.Errorf("parsePlan(%q): no error", bad)
		}
	}
}
