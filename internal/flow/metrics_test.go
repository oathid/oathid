package flow

import (
	"net/http"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// stepCount reads oathid_flow_steps_total for the labels from the default registry.
func stepCount(t *testing.T, flowType, step, result string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "oathid_flow_steps_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["type"] == flowType && labels["step"] == step && labels["result"] == result {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

func TestFlowStepMetric(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	okBefore := stepCount(t, "sign_in", "identifier", "ok")
	otherBefore := stepCount(t, "sign_in", "other", "error")
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "metric@example.com", "method": "email_code"}), http.StatusOK, "")
	// A step name from the request that is not a step of release 0.1 has the label "other".
	expectStatus(t, b.submit(flowID, "<script>", map[string]any{"x": "y"}), http.StatusConflict, "step_mismatch")
	if got := stepCount(t, "sign_in", "identifier", "ok") - okBefore; got != 1 {
		t.Fatalf("identifier ok: %v", got)
	}
	if got := stepCount(t, "sign_in", "other", "error") - otherBefore; got != 1 {
		t.Fatalf("other error: %v", got)
	}
}
