package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// TestWriteProblemFlowMembers: the problem flow_expired of POST /v1/links has
// client_id and return_to only if the error has the flow. A flow without return_to
// gives return_to null.
func TestWriteProblemFlowMembers(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/v1/links", nil)
	to := "http://localhost:3000/account"
	for _, c := range []struct {
		flow *FlowRef
		want string
	}{
		{nil, ""},
		{&FlowRef{ClientID: "cli_app", ReturnTo: &to}, `"client_id":"cli_app","return_to":"http://localhost:3000/account"`},
		{&FlowRef{ClientID: "cli_app"}, `"client_id":"cli_app","return_to":null`},
	} {
		w := httptest.NewRecorder()
		WriteProblem(w, r, &Error{Code: ErrFlowExpired, Flow: c.flow})
		body := w.Body.String()
		switch {
		case w.Code != http.StatusGone:
			t.Fatalf("status %d", w.Code)
		case c.want == "" && (strings.Contains(body, "client_id") || strings.Contains(body, "return_to")):
			t.Fatalf("a problem without the flow has flow members: %s", body)
		case c.want != "" && !strings.Contains(body, c.want):
			t.Fatalf("problem %s, want %s", body, c.want)
		}
		var m map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
	}
}

// TestErrorLogsHaveNoPath: the log of an internal error and of a panic has the route
// pattern, not the path. A path can contain the token of a sign-in link.
func TestErrorLogsHaveNoPath(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	const secret = "flw_01KCQ0Z4G8V6M3T9R2B7N5W1XE.c2FtcGxlLWxpbmstdG9rZW4tMDAwMDAwMDAwMDAwMDA"
	r := chi.NewRouter()
	r.Use(Recover)
	r.Get("/v1/links/{token}", func(w http.ResponseWriter, req *http.Request) {
		WriteProblem(w, req, errors.New("database is down"))
	})
	r.Post("/v1/links/{token}", func(http.ResponseWriter, *http.Request) { panic("boom") })
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		buf.Reset()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, "/v1/links/"+secret, nil))
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("%s: status %d", method, w.Code)
		}
		if strings.Contains(buf.String(), "c2FtcGxl") || !strings.Contains(buf.String(), `"route":"/v1/links/{token}"`) {
			t.Fatalf("%s: log %s", method, buf.String())
		}
	}
	// Before the routing, the route is unknown.
	buf.Reset()
	WriteProblem(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v1/links/"+secret, nil), errors.New("no tenant"))
	if strings.Contains(buf.String(), "c2FtcGxl") || !strings.Contains(buf.String(), `"route":"unknown"`) {
		t.Fatalf("log before the routing: %s", buf.String())
	}
}
