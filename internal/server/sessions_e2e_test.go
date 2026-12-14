package server

import (
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/tenant"
)

// TestSelfServiceSessions revokes one session of an identity through
// DELETE /v1/sessions/{session_id} and makes sure that the refresh token of that
// session gets invalid_grant. It also makes sure that the CORS preflight refuses an
// unknown origin.
func TestSelfServiceSessions(t *testing.T) {
	e := newE2E(t)

	// Two sessions of the same identity, from two browsers.
	tokA := e.signIn("ada@example.com")
	jar, _ := cookiejar.New(nil)
	e.client = &http.Client{Jar: jar, CheckRedirect: e.client.CheckRedirect}
	tokB := e.signIn("ada@example.com")
	rtA, _ := tokA["refresh_token"].(string)
	rtB, _ := tokB["refresh_token"].(string)
	atB, _ := tokB["access_token"].(string)
	sidA, _ := jwtPart(t, tokA["access_token"].(string), 1)["sid"].(string)
	sidB, _ := jwtPart(t, atB, 1)["sid"].(string)
	if rtA == "" || rtB == "" || sidA == "" || sidB == "" || sidA == sidB {
		t.Fatalf("tokens: %v / %v", tokA, tokB)
	}
	bearer := map[string]string{"Authorization": "Bearer " + atB}

	var list struct {
		Data []struct {
			ID      string `json:"id"`
			Current bool   `json:"current"`
		} `json:"data"`
	}
	if st := e.jsonDo("GET", e.pub.URL+"/v1/sessions", nil, bearer, &list); st != 200 || len(list.Data) != 2 {
		t.Fatalf("list: %d %+v", st, list)
	}
	for _, s := range list.Data {
		if s.Current != (s.ID == sidB) {
			t.Fatalf("current mark: %+v", list)
		}
	}

	// CORS: the preflight of a DELETE from an unknown origin gets no CORS headers, thus
	// the browser does not send the DELETE. The preflight from a known origin passes.
	resp, _ := e.do("OPTIONS", e.pub.URL+"/v1/sessions/"+sidA, nil, map[string]string{
		"Origin": "https://evil.example", "Access-Control-Request-Method": "DELETE"})
	if resp.Header.Get("Access-Control-Allow-Origin") != "" || resp.Header.Get("Access-Control-Allow-Methods") != "" ||
		resp.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("preflight from an unknown origin: status %d headers %v", resp.StatusCode, resp.Header)
	}
	resp, _ = e.do("OPTIONS", e.pub.URL+"/v1/sessions/"+sidA, nil, map[string]string{
		"Origin": tenant.DevSampleOrigin, "Access-Control-Request-Method": "DELETE"})
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != tenant.DevSampleOrigin ||
		!strings.Contains(resp.Header.Get("Access-Control-Allow-Methods"), "DELETE") {
		t.Fatalf("preflight from the sample app: status %d headers %v", resp.StatusCode, resp.Header)
	}

	// Revoke session A from session B. The refresh token of A then gets
	// invalid_grant. The refresh token of B stays valid.
	if st := e.jsonDo("DELETE", e.pub.URL+"/v1/sessions/"+sidA, nil, bearer, nil); st != http.StatusNoContent {
		t.Fatalf("revoke: %d", st)
	}
	if st, body := e.refresh(rtA); st != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("refresh of the revoked session: %d %v", st, body)
	}
	if st, body := e.refresh(rtB); st != 200 {
		t.Fatalf("refresh of the current session: %d %v", st, body)
	}
	if st := e.jsonDo("GET", e.pub.URL+"/v1/sessions", nil, bearer, &list); st != 200 || len(list.Data) != 1 || list.Data[0].ID != sidB {
		t.Fatalf("list after the revocation: %d %+v", st, list)
	}
}
