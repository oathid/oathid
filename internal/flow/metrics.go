package flow

import (
	"context"
	"net/http"

	"github.com/oathid/oathid/internal/telemetry"
)

// stepRecord holds the flow type and the step of one submit, for the metric of
// flow steps.
type stepRecord struct {
	flowType string
	step     string
}

type stepRecordKey struct{}

// knownSteps are the step names of release 0.1. Other values from the request
// become "other", thus the metric has a small set of label values.
var knownSteps = map[string]bool{stepIdentifier: true, stepCode: true, stepPasskeyEnroll: true}

// recordStep sets the flow type and the step of the submit in the context record.
func recordStep(ctx context.Context, flowType, step string) {
	rec, ok := ctx.Value(stepRecordKey{}).(*stepRecord)
	if !ok {
		return
	}
	rec.flowType = flowType
	if knownSteps[step] {
		rec.step = step
	} else {
		rec.step = "other"
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusRecorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// withStepMetric counts each submit in oathid_flow_steps_total by flow type, step
// and result: ok (200), invalid (400), blocked (429) or error (other statuses).
func withStepMetric(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rec := &stepRecord{flowType: "unknown", step: "unknown"}
		sw := &statusRecorder{ResponseWriter: w}
		next(sw, r.WithContext(context.WithValue(r.Context(), stepRecordKey{}, rec)))
		result := "error"
		switch sw.status {
		case http.StatusOK, 0:
			result = "ok"
		case http.StatusBadRequest:
			result = "invalid"
		case http.StatusTooManyRequests:
			result = "blocked"
		}
		telemetry.FlowStep(rec.flowType, rec.step, result)
	}
}
