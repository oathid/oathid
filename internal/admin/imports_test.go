package admin_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/admin"
	"github.com/oathid/oathid/internal/importer"
)

const importLine = `{"traits":{"email":"ada@example.com"},"identifiers":[{"type":"email","value":"ada@example.com","verified":true}]}`

type importJob struct {
	ID              string           `json:"id"`
	State           string           `json:"state"`
	Total           int              `json:"total"`
	Passed          int              `json:"passed"`
	Failed          int              `json:"failed"`
	Skipped         int              `json:"skipped"`
	Errors          []map[string]any `json:"errors"`
	ErrorsTruncated bool             `json:"errors_truncated"`
	CreatedAt       string           `json:"created_at"`
	CompletedAt     *string          `json:"completed_at"`
}

// stream sends a body from a reader, without a Content-Length.
func (h *harness) stream(path, key string, body io.Reader, headers ...string) resp {
	h.t.Helper()
	req := httptest.NewRequest("POST", "/admin/v1"+path, body)
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Authorization", "Bearer "+key)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	return resp{status: rec.Code, header: rec.Header(), body: rec.Body.Bytes()}
}

func (h *harness) startImport(tid, body string, headers ...string) resp {
	h.t.Helper()
	return h.stream("/tenants/"+tid+"/identity-imports", h.owner, strings.NewReader(body), headers...)
}

// TestIdentityImportJobs starts jobs and reads them.
func TestIdentityImportJobs(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("imports")
	other := h.tenant("imports-other")

	r := h.startImport(tid, importLine+"\n\n"+importLine+"\r\n{}")
	h.expect(r, 202, "")
	var job importJob
	r.decode(t, &job)
	if !strings.HasPrefix(job.ID, "imp_") || job.State != "queued" || job.Total != 3 || job.Errors == nil ||
		job.CompletedAt != nil || job.CreatedAt == "" {
		t.Fatalf("job %s", r.body)
	}
	var got importJob
	r = h.do("GET", "/tenants/"+tid+"/identity-imports/"+job.ID, h.owner, nil)
	h.expect(r, 200, "")
	r.decode(t, &got)
	if got.ID != job.ID || got.Total != 3 || got.State != "queued" {
		t.Fatalf("read %s", r.body)
	}
	// The job of a different tenant does not exist in this tenant.
	h.expect(h.do("GET", "/tenants/"+other+"/identity-imports/"+job.ID, h.owner, nil), 404, "not_found")
	h.expect(h.do("GET", "/tenants/"+tid+"/identity-imports/imp_none", h.owner, nil), 404, "not_found")

	// The list gives the newest job first, in pages.
	ids := []string{job.ID}
	for i := 0; i < 2; i++ {
		r := h.startImport(tid, importLine)
		h.expect(r, 202, "")
		ids = append(ids, r.m(t)["id"].(string))
	}
	var seen []string
	cursor := ""
	for page := 0; page < 3; page++ {
		r := h.do("GET", "/tenants/"+tid+"/identity-imports?limit=2&cursor="+cursor, h.owner, nil)
		h.expect(r, 200, "")
		var p struct {
			Data       []importJob `json:"data"`
			NextCursor *string     `json:"next_cursor"`
		}
		r.decode(t, &p)
		for _, j := range p.Data {
			seen = append(seen, j.ID)
		}
		if p.NextCursor == nil {
			break
		}
		cursor = *p.NextCursor
	}
	if strings.Join(seen, ",") != strings.Join([]string{ids[2], ids[1], ids[0]}, ",") {
		t.Fatalf("list %v, want the newest first of %v", seen, ids)
	}

	// The start writes one audit event with the number of lines.
	p := h.audit("/tenants/"+tid+"/audit-events?action="+importer.ActionStarted, h.owner)
	if len(p.Data) != 3 || p.Data[2].Target.Type != importer.TargetType || str(p.Data[2].Target.ID) != job.ID ||
		p.Data[2].Details["total"] != float64(3) || p.Data[2].Actor.Type != "api_key" {
		t.Fatalf("audit events %+v", p.Data)
	}
}

// TestIdentityImportBody examines the media type and the size of the body.
func TestIdentityImportBody(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("bodies")
	path := "/tenants/" + tid + "/identity-imports"
	jobs := func() int {
		var n int
		if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM identity_imports`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	h.expect(h.do("POST", path, h.owner, importLine, "Content-Type", "text/plain"), 415, "unsupported_media_type")
	// application/json is the body of an import from a source of the tenant. An
	// NDJSON line is not such a body.
	h.expect(h.do("POST", path, h.owner, importLine), 400, "validation_failed")
	h.expect(h.startImport(tid, ""), 400, "invalid_request")
	h.expect(h.startImport(tid, "\n  \n\r\n"), 400, "invalid_request")
	// No Content-Type is accepted.
	h.expect(h.do("POST", path, h.owner, nil, "Authorization", "Bearer "+h.owner), 400, "invalid_request")

	// A Content-Length above the limit stops before the read.
	req := httptest.NewRequest("POST", "/admin/v1"+path, strings.NewReader(importLine))
	req.ContentLength = importer.MaxBody + 1
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Authorization", "Bearer "+h.owner)
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	h.expect(resp{status: rec.Code, body: rec.Body.Bytes()}, 413, "payload_too_large")

	// A stream without a Content-Length stops at the limit. The body has valid lines
	// first, thus the job and its first lines are in the transaction that rolls back.
	big := io.MultiReader(strings.NewReader(strings.Repeat(importLine+"\n", 1000)), &filler{n: importer.MaxBody})
	h.expect(h.stream(path, h.owner, big), 413, "payload_too_large")
	// A body of exactly the limit is accepted. Its last line is too long: the worker
	// records the error of that line.
	exact := io.MultiReader(strings.NewReader(importLine+"\n"), &filler{n: importer.MaxBody - int64(len(importLine)+1)})
	r := h.stream(path, h.owner, exact)
	h.expect(r, 202, "")
	if r.m(t)["total"] != float64(2) {
		t.Fatalf("job %s", r.body)
	}
	if n := jobs(); n != 1 {
		t.Fatalf("%d jobs, want 1", n)
	}
	var lines int
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM identity_import_lines WHERE data IS NULL`).Scan(&lines); err != nil || lines != 1 {
		t.Fatalf("%d lines without data, error %v", lines, err)
	}
}

// filler is a body of n bytes "a", without a line end.
type filler struct{ n int64 }

func (f *filler) Read(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > f.n {
		p = p[:f.n]
	}
	for i := range p {
		p[i] = 'a'
	}
	f.n -= int64(len(p))
	return len(p), nil
}

// TestIdentityImportIdempotency sends a POST two times with one Idempotency-Key. The
// second request gets the first job again, and no second job starts.
func TestIdentityImportIdempotency(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("idem")
	body := importLine + "\n" + strings.Replace(importLine, "ada", "bob", 2) + "\n"
	r1 := h.startImport(tid, body, "Idempotency-Key", "import-1")
	h.expect(r1, 202, "")
	r2 := h.startImport(tid, body, "Idempotency-Key", "import-1")
	h.expect(r2, 202, "")
	if string(r1.body) != string(r2.body) {
		t.Fatalf("the second response is different:\n%s\n%s", r1.body, r2.body)
	}
	var n int
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM identity_imports`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d jobs, error %v", n, err)
	}
	// A different body with the same key.
	h.expect(h.startImport(tid, importLine, "Idempotency-Key", "import-1"), 422, "idempotency_key_reused")
	// A body above the limit with the same key.
	big := &filler{n: importer.MaxBody + 1}
	h.expect(h.stream("/tenants/"+tid+"/identity-imports", h.owner, big, "Idempotency-Key", "import-1"), 413, "payload_too_large")
	// A failed request releases its key: a new request with the key starts a job.
	h.expect(h.startImport(tid, "", "Idempotency-Key", "import-2"), 400, "invalid_request")
	h.expect(h.startImport(tid, body, "Idempotency-Key", "import-2"), 202, "")
	if r := h.startImport(tid, body, "Idempotency-Key", "import-3"); r.status != http.StatusAccepted {
		t.Fatalf("status %d", r.status)
	}
}

// TestIdentityImportLongUpload makes sure that a streamed upload keeps its
// idempotency key when the upload takes more than one minute. A marker that is more
// than one minute old is free for a new claim. Without the updates of the marker, a
// retry with the same key during the upload starts a second job.
func TestIdentityImportLongUpload(t *testing.T) {
	defer admin.SetIdempotencyTouch(10 * time.Millisecond)()
	h := newHarness(t)
	tid := h.tenant("long")
	ctx := context.Background()
	pr, pw := io.Pipe()
	done := make(chan resp, 1)
	go func() {
		done <- h.stream("/tenants/"+tid+"/identity-imports", h.owner, pr, "Idempotency-Key", "slow")
	}()
	if _, err := pw.Write([]byte(importLine + "\n")); err != nil {
		t.Fatal(err)
	}
	// The upload is in progress. Make its marker two minutes old.
	if _, err := h.s.Pool().Exec(ctx, `UPDATE idempotency_keys SET created_at = now() - interval '2 minutes' WHERE key = 'slow'`); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var fresh bool
		if err := h.s.Pool().QueryRow(ctx, `SELECT created_at > now() - interval '1 minute' FROM idempotency_keys WHERE key = 'slow'`).Scan(&fresh); err != nil {
			t.Fatal(err)
		}
		if fresh {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the upload did not update its idempotency key")
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.expect(h.startImport(tid, importLine, "Idempotency-Key", "slow"), 409, "conflict")
	if err := pw.Close(); err != nil {
		t.Fatal(err)
	}
	h.expect(<-done, 202, "")
	var n int
	if err := h.s.Pool().QueryRow(ctx, `SELECT count(*) FROM identity_imports`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d jobs, error %v", n, err)
	}
}

// TestIdentityImportUploadState makes sure that the job of an upload in progress
// stays. The handler updates the job at an interval, thus the cleanup of the worker
// does not remove it. A job that a different process removed during the upload gives
// a problem, not a failure of the handler.
func TestIdentityImportUploadState(t *testing.T) {
	defer admin.SetImportTouch(10 * time.Millisecond)()
	h := newHarness(t)
	tid := h.tenant("uploads")
	ctx := context.Background()
	path := "/tenants/" + tid + "/identity-imports"
	upload := func() (*io.PipeWriter, chan resp) {
		pr, pw := io.Pipe()
		done := make(chan resp, 1)
		go func() { done <- h.stream(path, h.owner, pr) }()
		return pw, done
	}
	waitFor := func(sql string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			var ok bool
			if err := h.s.Pool().QueryRow(ctx, sql).Scan(&ok); err != nil {
				t.Fatal(err)
			}
			if ok {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("no result for %s", sql)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	// A slow upload: no batch of lines for two hours.
	pw, done := upload()
	if _, err := pw.Write([]byte(importLine + "\n")); err != nil {
		t.Fatal(err)
	}
	waitFor(`SELECT count(*) = 1 FROM identity_imports WHERE state = 'receiving'`)
	if _, err := h.s.Pool().Exec(ctx, `UPDATE identity_imports SET updated_at = now() - interval '2 hours'`); err != nil {
		t.Fatal(err)
	}
	waitFor(`SELECT updated_at > now() - interval '1 hour' FROM identity_imports`)
	if _, err := importer.NewWorker(h.s, 0).RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pw.Close(); err != nil {
		t.Fatal(err)
	}
	h.expect(<-done, 202, "")

	// A job that a different process removes during the upload: 500 lines go to the
	// store, then the job goes.
	pw, done = upload()
	if _, err := pw.Write([]byte(strings.Repeat(importLine+"\n", 500))); err != nil {
		t.Fatal(err)
	}
	waitFor(`SELECT count(*) = 500 FROM identity_import_lines l JOIN identity_imports j ON j.id = l.import_id WHERE j.state = 'receiving'`)
	if _, err := h.s.Pool().Exec(ctx, `DELETE FROM identity_imports WHERE state = 'receiving'`); err != nil {
		t.Fatal(err)
	}
	if err := pw.Close(); err != nil {
		t.Fatal(err)
	}
	h.expect(<-done, 404, "not_found")
}
