package flow

import (
	"encoding/json"
	"sort"
	"testing"
)

// sampleSteps returns the pairs "flow type/step" of the samples.
func sampleSteps(t *testing.T, samples []ContractSample) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, s := range samples {
		var f struct {
			Type string `json:"type"`
			Step *struct {
				Name string `json:"name"`
			} `json:"step"`
		}
		if err := json.Unmarshal(s.Flow, &f); err != nil {
			t.Fatalf("%s: %v", s.ID, err)
		}
		if f.Step != nil {
			out[f.Type+"/"+f.Step.Name] = true
		}
	}
	return out
}

// sampleGaps returns the steps of the registry without a sample: each step of a
// flow type, and each shared step in at least one flow type.
func sampleGaps(have map[string]bool) []string {
	var gaps []string
	for name := range steps {
		found := false
		for pair := range have {
			if len(pair) > len(name) && pair[len(pair)-len(name)-1:] == "/"+name {
				found = true
			}
		}
		if !found {
			gaps = append(gaps, "shared step "+name)
		}
	}
	for kind, k := range flowKinds {
		for name := range k.steps {
			if !have[kind+"/"+name] {
				gaps = append(gaps, "step "+name+" of the flow type "+kind)
			}
		}
		first := stepIdentifier
		if k.firstStep != "" {
			first = k.firstStep
		}
		if !have[kind+"/"+first] {
			gaps = append(gaps, "first step "+first+" of the flow type "+kind)
		}
	}
	sort.Strings(gaps)
	return gaps
}

// TestContractSamplesCoverTheRegistry makes sure that the contract test vectors
// have each step of the state machine. A new step without a sample stops the test.
func TestContractSamplesCoverTheRegistry(t *testing.T) {
	samples, err := ContractSamples()
	if err != nil {
		t.Fatal(err)
	}
	if gaps := sampleGaps(sampleSteps(t, samples)); len(gaps) > 0 {
		t.Fatalf("add a sample to ContractSamples for: %v", gaps)
	}
	// The check finds a gap: without the samples of the settings flow, the
	// shared steps totp_enroll and delete_account have no sample.
	var some []ContractSample
	for _, s := range samples {
		if len(s.ID) < 9 || s.ID[:9] != "settings." {
			some = append(some, s)
		}
	}
	gaps := sampleGaps(sampleSteps(t, some))
	want := map[string]bool{"shared step totp_enroll": false, "shared step delete_account": false, "first step settings of the flow type settings": false}
	for _, g := range gaps {
		if _, ok := want[g]; ok {
			want[g] = true
		}
	}
	for g, found := range want {
		if !found {
			t.Errorf("the check did not find the gap %q", g)
		}
	}
}

// TestContractSamplesAreStable makes sure that two calls give the same samples.
func TestContractSamplesAreStable(t *testing.T) {
	a, err := ContractSamples()
	if err != nil {
		t.Fatal(err)
	}
	b, err := ContractSamples()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(b) {
		t.Fatalf("%d samples, then %d", len(a), len(b))
	}
	for i := range a {
		if a[i].ID != b[i].ID || string(a[i].Flow) != string(b[i].Flow) {
			t.Errorf("the sample %s changed between two calls", a[i].ID)
		}
	}
}
