package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/flow"
)

// repoRoot is the root of the repository, from the folder of this package.
const repoRoot = "../.."

func loadTestSpec(t *testing.T) *spec {
	t.Helper()
	s, err := loadSpec(filepath.Join(repoRoot, "api", "openapi", "flow.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestVectorsAreCurrent makes sure that api/vectors is the result of the program.
// CI also runs "go run ./scripts/vectors -check".
func TestVectorsAreCurrent(t *testing.T) {
	files, err := build(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	diffs, err := compare(filepath.Join(repoRoot, "api", "vectors"), files)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range diffs {
		t.Errorf("%s. Run \"go run ./scripts/vectors\" and commit api/vectors.", d)
	}
}

// TestCompareFindsEachDifference makes sure that the check finds a changed file, a
// missing file and a file that the program does not make.
func TestCompareFindsEachDifference(t *testing.T) {
	dir := t.TempDir()
	files := map[string][]byte{"a.json": []byte("{\n  \"x\": 1\n}\n"), "b.json": []byte("[]\n")}
	if err := write(dir, files); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, readme), []byte("# Vectors\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if diffs, err := compare(dir, files); err != nil || len(diffs) != 0 {
		t.Fatalf("after write: %v %v", diffs, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte("{\n  \"x\": 2\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "b.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "old.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diffs, err := compare(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(diffs, "\n")
	for _, want := range []string{"a.json: line 2", "b.json: the file does not exist", "old.json: the program does not make this file"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the check did not report %q:\n%s", want, joined)
		}
	}
	// write removes the stale file and keeps the README.
	if err := write(dir, files); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "old.json")); !os.IsNotExist(err) {
		t.Error("write did not remove old.json")
	}
	if _, err := os.Stat(filepath.Join(dir, readme)); err != nil {
		t.Error("write removed the README")
	}
}

// TestSchemaValidationFails makes sure that the validator refuses a flow that is
// not valid.
func TestSchemaValidationFails(t *testing.T) {
	s := loadTestSpec(t)
	bad := []any{
		map[string]any{"type": "sign_in"},
		map[string]any{"id": "flw_1", "type": "sign_in", "mode": "native", "state": "active", "locale": "en",
			"expires_at": "not a time", "step": nil, "result": nil},
	}
	for i, v := range bad {
		if err := s.validate("Flow", v); err == nil {
			t.Errorf("flow %d: the validator accepted it", i)
		}
	}
}

// TestCompatGuards makes sure that a case fails when its unknown value is known,
// when its ignored member is a property of flow.yaml, and when a valid change is
// not valid.
func TestCompatGuards(t *testing.T) {
	s := loadTestSpec(t)
	for _, c := range []compatCase{
		{id: "known value", base: "sign_in.native.code", ops: []patch{{"replace", "/state", "completed"}}, unknown: []string{"/state"}},
		{id: "known member", base: "sign_in.native.identifier", ops: []patch{{"add", "/step/nodes/0/value", "x"}}, ignored: []string{"/step/nodes/0/value"}},
		{id: "not valid", base: "sign_in.native.identifier", ops: []patch{{"replace", "/state", "paused"}}},
		{id: "no sample", base: "nothing"},
	} {
		if _, _, err := compatFrom(s, []compatCase{c}); err == nil {
			t.Errorf("%s: the case passed", c.id)
		}
	}
}

// TestContractGuards makes sure that the program refuses a contract case in these
// conditions:
//   - The server makes a sample with the ID of the case.
//   - The flow of the case is not valid.
//   - The url of a redirect node is not the start URL of its connection in the flow.
//   - The url of a redirect node of a native flow does not have the query parameter
//     start only, or the url of a browser flow has a query or a fragment.
//   - A native flow with a redirect node has no return_to.
//   - Two redirect nodes of a native flow have different start values.
func TestContractGuards(t *testing.T) {
	s := loadTestSpec(t)
	samples, err := flow.ContractSamples()
	if err != nil {
		t.Fatal(err)
	}
	node := redirectNode("con_01", "google", "Google")
	noURL := redirectNode("con_01", "google", "Google")
	delete(noURL, "url")
	otherFlow := redirectNode("con_01", "google", "Google")
	otherFlow["url"] = contractIssuer + "/v1/flows/flw_other/connections/con_01"
	otherValue := redirectNode("con_01", "google", "Google")
	otherValue["value"] = "con_02"
	browserQuery := nativeRedirectNode("con_01", "google", "Google")
	native := nativeRedirectNode("con_01", "google", "Google")
	nativeOther := nativeRedirectNode("con_01", "google", "Google")
	nativeOther["url"] = nativeOther["url"].(string) + "&x=1"
	nativeTwice := nativeRedirectNode("con_01", "google", "Google")
	nativeTwice["url"] = nativeTwice["url"].(string) + "&start=b"
	emptyQuery := redirectNode("con_01", "google", "Google")
	emptyQuery["url"] = emptyQuery["url"].(string) + "?"
	emptyFragment := redirectNode("con_01", "google", "Google")
	emptyFragment["url"] = emptyFragment["url"].(string) + "#"
	returnTo := patch{"replace", "/return_to", contractReturnTo}
	otherStart := nativeRedirectNode("con_02", "saml", "Example Corp")
	otherStart["url"] = contractIssuer + "/v1/flows/" + contractFlowID + "/connections/con_02?start=b3RoZXI"
	for _, g := range []struct {
		c    contractCase
		want string
	}{
		{contractCase{id: "sign_in.native.code", base: "sign_in.native.code"}, "the server makes a sample"},
		{contractCase{id: "no url", base: "sign_in.browser.identifier", ops: []patch{{"add", "/step/nodes/3", noURL}}}, "not valid against the Flow schema"},
		{contractCase{id: "other flow", base: "sign_in.browser.identifier", ops: []patch{{"add", "/step/nodes/3", otherFlow}}}, "does not end with"},
		{contractCase{id: "other value", base: "sign_in.browser.identifier", ops: []patch{{"add", "/step/nodes/3", otherValue}}}, "does not end with"},
		{contractCase{id: "browser query", base: "sign_in.browser.identifier", ops: []patch{{"add", "/step/nodes/3", browserQuery}}}, "browser flow must have no query"},
		{contractCase{id: "browser empty query", base: "sign_in.browser.identifier", ops: []patch{{"add", "/step/nodes/3", emptyQuery}}}, "browser flow must have no query"},
		{contractCase{id: "browser empty fragment", base: "sign_in.browser.identifier", ops: []patch{{"add", "/step/nodes/3", emptyFragment}}}, "has a fragment"},
		{contractCase{id: "native no start", base: "sign_in.native.identifier", ops: []patch{returnTo, {"add", "/step/nodes/3", node}}}, "query parameter start only"},
		{contractCase{id: "native other parameter", base: "sign_in.native.identifier", ops: []patch{returnTo, {"add", "/step/nodes/3", nativeOther}}}, "query parameter start only"},
		{contractCase{id: "native start twice", base: "sign_in.native.identifier", ops: []patch{returnTo, {"add", "/step/nodes/3", nativeTwice}}}, "query parameter start only"},
		{contractCase{id: "native no return_to", base: "sign_in.native.identifier", ops: []patch{{"add", "/step/nodes/3", native}}}, "must have a return_to"},
		{contractCase{id: "native other start", base: "sign_in.native.identifier", ops: []patch{returnTo, {"add", "/step/nodes/3", native}, {"add", "/step/nodes/4", otherStart}}}, "not the start value of the other redirect nodes"},
		{contractCase{id: "no sample", base: "nothing"}, "no sample nothing"},
	} {
		_, err := contractVectors(s, samples, []contractCase{g.c})
		switch {
		case err == nil:
			t.Errorf("%s: the case passed", g.c.id)
		case !strings.Contains(err.Error(), g.want):
			t.Errorf("%s: the error %q does not contain %q", g.c.id, err, g.want)
		}
	}
	twice := contractCase{id: "twice", base: "sign_in.browser.identifier", ops: []patch{{"add", "/step/nodes/3", node}}}
	if _, err := contractVectors(s, samples, []contractCase{twice}); err != nil {
		t.Fatalf("a valid case failed: %v", err)
	}
	if _, err := contractVectors(s, samples, []contractCase{twice, twice}); err == nil {
		t.Error("two cases with the same ID passed")
	}
	start := contractCase{id: "native", base: "sign_in.native.identifier", ops: []patch{returnTo, {"add", "/step/nodes/3", native}}}
	if _, err := contractVectors(s, samples, []contractCase{start}); err != nil {
		t.Errorf("a valid native case failed: %v", err)
	}
}

// TestRequestGuards makes sure that a request case fails for a body that is not
// valid and for an unknown operation.
func TestRequestGuards(t *testing.T) {
	s := loadTestSpec(t)
	for _, c := range []requestCase{
		{id: "no client", operation: "startFlow", params: map[string]any{"type": "sign_in", "code_verifier": rfc7636Verifier}},
		{id: "no values", operation: "submitFlow", params: flowParams("sign_in"), body: map[string]any{"step": "code"}},
		{id: "body of a read", operation: "getFlow", params: flowParams("sign_in"), body: map[string]any{}},
		{id: "unknown", operation: "nothing", params: flowParams("sign_in")},
		{id: "short verifier", operation: "startFlow", params: map[string]any{"type": "sign_in", "client_id": "cli_sample", "code_verifier": "abc"}},
		// The session rule: a settings or step_up flow sends the access token of its
		// session, and another flow type does not.
		{id: "settings without the session", operation: "submitFlow", params: map[string]any{"flow_type": "settings", "flow_id": reqFlowID,
			"flow_token": reqFlowToken}, body: submit("settings", map[string]any{"action": "done"})},
		{id: "step_up read without the session", operation: "getFlow", params: map[string]any{"flow_type": "step_up", "flow_id": reqFlowID,
			"flow_token": reqFlowToken}},
		{id: "sign_in with a token", operation: "cancelFlow", params: map[string]any{"flow_type": "sign_in", "flow_id": reqFlowID,
			"flow_token": reqFlowToken, "access_token": reqAccessToken}},
		{id: "no flow type", operation: "getFlow", params: map[string]any{"flow_id": reqFlowID, "flow_token": reqFlowToken}},
		{id: "no flow token", operation: "getFlow", params: map[string]any{"flow_type": "settings", "flow_id": reqFlowID, "access_token": reqAccessToken}},
	} {
		if _, _, err := requestsFrom(s, []requestCase{c}); err == nil {
			t.Errorf("%s: the case passed", c.id)
		}
	}
}

// TestWWWAuthenticateGuard makes sure that a case with an expected result that is
// not the result of the parser fails, and that a malformed header gives no step-up
// challenge.
func TestWWWAuthenticateGuard(t *testing.T) {
	bad := wwwCase{id: "wrong", headers: []string{`Bearer error="insufficient_user_authentication", max_age=5`}, want: stepUp{StepUp: true}}
	if _, _, err := wwwFrom([]wwwCase{bad}); err == nil {
		t.Error("a wrong expected result passed")
	}
	for _, h := range []string{
		`Bearer error="insufficient_user_authentication`,
		`="insufficient_user_authentication"`,
	} {
		if got := parseStepUp([]string{h}); got.StepUp {
			t.Errorf("%q gave a step-up challenge", h)
		}
	}
}

// TestPKCEOfRFC7636 makes sure that the challenge function gives the value of RFC
// 7636, appendix B.
func TestPKCEOfRFC7636(t *testing.T) {
	if got := s256(rfc7636Verifier); got != rfc7636Challenge {
		t.Fatalf("got %s, want %s", got, rfc7636Challenge)
	}
}
