package importer_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/importer"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
	"github.com/oathid/oathid/internal/tenant"
)

// twoEmails is an identity schema with two identifier traits.
const twoEmails = `{
  "type": "object",
  "properties": {
    "email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
    "work_email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
    "name": {"type": "string", "maxLength": 20}
  },
  "required": ["email"],
  "additionalProperties": false
}`

const bcryptHash = "$2b$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"

// setup makes a store with a tenant. The default identity schema of the tenant is
// schema.
func setup(t *testing.T, schema string) (*store.Store, string) {
	t.Helper()
	ctx := context.Background()
	s := storetest.New(t)
	km := keys.NewManager(s, storetest.MasterKey(t))
	tn := &store.Tenant{Slug: "acme", Name: "Acme", Issuer: "https://acme.example.com", UIURL: "https://acme.example.com"}
	if err := s.Tx(ctx, func(q *store.Q) error { return tenant.Create(ctx, q, km, tn) }); err != nil {
		t.Fatal(err)
	}
	if schema != "" {
		if _, err := s.Pool().Exec(ctx, `UPDATE identity_schemas SET schema = $3 WHERE tenant_id = $1 AND id = $2`,
			tn.ID, store.DefaultSchemaID, schema); err != nil {
			t.Fatal(err)
		}
	}
	return s, tn.ID
}

// start makes a job with the lines of body, as the Admin API does.
func start(t *testing.T, s *store.Store, tid, body string) string {
	t.Helper()
	ctx := context.Background()
	keyID := "key_importer"
	j := &store.IdentityImport{TenantID: tid, ID: id.New(id.IdentityImport), APIKeyID: &keyID}
	err := s.Tx(ctx, func(q *store.Q) error {
		if err := q.CreateIdentityImport(ctx, j); err != nil {
			return err
		}
		total, err := importer.ReadLines(strings.NewReader(body), func(l []store.ImportLine) error {
			return q.AddIdentityImportLines(ctx, tid, j.ID, l)
		})
		if err != nil {
			return err
		}
		return q.SetIdentityImportTotal(ctx, tid, j.ID, total)
	})
	if err != nil {
		t.Fatal(err)
	}
	return j.ID
}

// drain runs rounds of a worker until a round changes no job.
func drain(t *testing.T, s *store.Store) {
	t.Helper()
	w := importer.NewWorker(s, 0)
	for {
		n, err := w.RunOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			return
		}
	}
}

func run(t *testing.T, s *store.Store, tid, jobID string) *store.IdentityImport {
	t.Helper()
	ctx := context.Background()
	drain(t, s)
	j, err := s.Q().GetIdentityImport(ctx, tid, jobID)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func countRows(t *testing.T, s *store.Store, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := s.Pool().QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// lineOf returns an NDJSON line.
func lineOf(traits map[string]any, ids [][2]any, hash string) string {
	m := map[string]any{"traits": traits}
	var list []map[string]any
	for _, d := range ids {
		list = append(list, map[string]any{"type": "email", "value": d[0], "verified": d[1]})
	}
	m["identifiers"] = list
	if hash != "" {
		m["credentials"] = []map[string]any{{"type": "password", "hash": hash}}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// TestWorkerResults imports a file with lines that pass, fail and are skipped. The job
// gives the counts and the line number of each error. The identifiers keep the
// verified state of the line.
func TestWorkerResults(t *testing.T) {
	ctx := context.Background()
	s, tid := setup(t, twoEmails)
	// Two identities exist before the import.
	var existing, other *store.Identity
	err := s.Tx(ctx, func(q *store.Q) error {
		var err error
		if existing, err = identity.Create(ctx, q, tid, identity.CreateParams{Traits: json.RawMessage(
			`{"email":"x1@example.com","work_email":"x2@example.com"}`)}); err != nil {
			return err
		}
		other, err = identity.Create(ctx, q, tid, identity.CreateParams{Traits: json.RawMessage(`{"email":"z1@example.com"}`)})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{
		/* 1 */ lineOf(map[string]any{"email": "Ada@Example.com", "work_email": "ada@work.example.com", "name": "Ada"},
			[][2]any{{"ada@example.com", true}, {"ada@work.example.com", false}}, bcryptHash),
		/* 2 */ lineOf(map[string]any{"email": "bob@example.com"}, [][2]any{{"bob@example.com", false}}, ""),
		/* 3 */ `{"traits": {"email": "broken@example.com"`,
		/* 4 */ lineOf(map[string]any{"email": "carl@example.com"}, [][2]any{{"dora@example.com", true}}, ""),
		/* 5 */ lineOf(map[string]any{"name": "No Email"}, [][2]any{{"none@example.com", true}}, ""),
		/* 6: the same identity as line 1 */ lineOf(map[string]any{"email": "ada@example.com", "work_email": "ada@work.example.com"},
			[][2]any{{"ada@example.com", true}}, bcryptHash),
		/* 7: all identifiers belong to an identity that exists */ lineOf(map[string]any{"email": "x1@example.com", "work_email": "x2@example.com"},
			[][2]any{{"x1@example.com", true}, {"x2@example.com", true}}, ""),
		/* 8: one identifier is new */ lineOf(map[string]any{"email": "x1@example.com", "work_email": "new@example.com"},
			[][2]any{{"new@example.com", true}, {"x1@example.com", true}}, ""),
		/* 9: two identities */ lineOf(map[string]any{"email": "x1@example.com", "work_email": "z1@example.com"},
			[][2]any{{"x1@example.com", true}, {"z1@example.com", true}}, ""),
		/* 10: the identifier of the traits that the line does not list is taken */ lineOf(
			map[string]any{"email": "eve@example.com", "work_email": "x2@example.com"}, [][2]any{{"eve@example.com", true}}, ""),
		/* 11 */ "",
		/* 12: a schema error in a trait */ lineOf(map[string]any{"email": "fay@example.com", "name": strings.Repeat("n", 30)},
			[][2]any{{"fay@example.com", true}}, ""),
		/* 13: a hash with parameters outside the limits */ lineOf(map[string]any{"email": "gil@example.com"},
			[][2]any{{"gil@example.com", true}}, "$2b$20$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"),
		/* 14: a trait that the schema does not have */ lineOf(map[string]any{"email": "hal@example.com", "hal@example.com": "x"},
			[][2]any{{"hal@example.com", true}}, ""),
	}
	jobID := start(t, s, tid, strings.Join(lines, "\n")+"\n")
	if n := countRows(t, s, `SELECT count(*) FROM identity_import_lines WHERE tenant_id = $1 AND import_id = $2`, tid, jobID); n != 13 {
		t.Fatalf("%d lines in the store, want 13", n)
	}
	j := run(t, s, tid, jobID)

	if j.State != store.ImportCompleted || j.CompletedAt == nil || j.Total != 13 || j.Passed != 2 || j.Skipped != 2 || j.Failed != 9 {
		t.Fatalf("job %+v", j)
	}
	want := []store.ImportError{
		{Line: 3, Code: importer.CodeInvalidJSON},
		{Line: 4, Code: importer.CodeNotInTraits, Field: "/identifiers/0/value"},
		{Line: 5, Code: "invalid", Field: "/traits"},
		{Line: 8, Code: importer.CodeIdentifierTaken, Field: "/identifiers/1/value"},
		{Line: 9, Code: importer.CodeIdentifierTaken, Field: "/identifiers/0/value"},
		{Line: 10, Code: importer.CodeIdentifierTaken, Field: "/traits"},
		{Line: 12, Code: "invalid", Field: "/traits/name"},
		{Line: 13, Code: importer.CodeInvalidHash, Field: "/credentials/0/hash"},
		{Line: 14, Code: "invalid", Field: "/traits"},
	}
	if fmt.Sprint(j.Errors) != fmt.Sprint(want) || j.ErrorsTruncated {
		t.Fatalf("errors\n got %+v\nwant %+v", j.Errors, want)
	}
	// The job state has no value of the file.
	b, _ := json.Marshal(j)
	if strings.Contains(string(b), "@") || strings.Contains(string(b), "$2b$") {
		t.Fatalf("the job has a value of the file: %s", b)
	}
	// No line stays in the store.
	if n := countRows(t, s, `SELECT count(*) FROM identity_import_lines`); n != 0 {
		t.Fatalf("%d lines stay", n)
	}

	// Line 1: the identity with its verified states and its password hash.
	idf, err := s.Q().FindIdentifier(ctx, tid, "email", "ada@example.com")
	if err != nil {
		t.Fatal(err)
	}
	ada, err := s.Q().GetIdentity(ctx, tid, idf.IdentityID)
	if err != nil {
		t.Fatal(err)
	}
	verified := map[string]bool{}
	for _, d := range ada.Identifiers {
		verified[d.Value] = d.Verified && d.VerifiedAt != nil
	}
	if len(verified) != 2 || !verified["ada@example.com"] || verified["ada@work.example.com"] {
		t.Fatalf("identifiers %+v", ada.Identifiers)
	}
	var traits map[string]any
	if err := json.Unmarshal(ada.Traits, &traits); err != nil || traits["email"] != "ada@example.com" || traits["name"] != "Ada" {
		t.Fatalf("traits %s %v", ada.Traits, err)
	}
	creds, err := s.Q().ListCredentials(ctx, tid, ada.ID)
	if err != nil || len(creds) != 1 || creds[0].Type != store.CredentialPassword ||
		!strings.Contains(string(creds[0].Data), bcryptHash) {
		t.Fatalf("credentials %+v %v", creds, err)
	}
	// Line 2: no credential.
	idf, err = s.Q().FindIdentifier(ctx, tid, "email", "bob@example.com")
	if err != nil || idf.Verified {
		t.Fatalf("bob %+v %v", idf, err)
	}
	if creds, err := s.Q().ListCredentials(ctx, tid, idf.IdentityID); err != nil || len(creds) != 0 {
		t.Fatalf("credentials of bob %+v %v", creds, err)
	}
	// The identities that existed did not change, and no identity was added for the
	// failed lines.
	if n := countRows(t, s, `SELECT count(*) FROM identities WHERE tenant_id = $1`, tid); n != 4 {
		t.Fatalf("%d identities, want 4", n)
	}
	for _, i := range []*store.Identity{existing, other} {
		got, err := s.Q().GetIdentity(ctx, tid, i.ID)
		if err != nil || got.Version != i.Version || len(got.Identifiers) != len(i.Identifiers) {
			t.Fatalf("identity %s changed: %+v %v", i.ID, got, err)
		}
	}

	// The audit events: identity.created for each new identity with the job ID, and
	// the end of the job with the counts. The actor is the API key of the job.
	events, _, err := s.Q().ListAuditEvents(ctx, tid, store.AuditFilter{}, store.Page{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	created, completed := 0, 0
	for _, e := range events {
		switch e.Action {
		case "identity.created":
			if strings.Contains(string(e.Details), jobID) {
				created++
				if e.ActorType != audit.ActorAPIKey || e.ActorID == nil || *e.ActorID != "key_importer" {
					t.Errorf("actor %s %v", e.ActorType, e.ActorID)
				}
			}
		case importer.ActionCompleted:
			completed++
			var counts map[string]int
			_ = json.Unmarshal(e.Details, &counts)
			if e.TargetID == nil || *e.TargetID != jobID ||
				fmt.Sprint(counts) != "map[failed:9 passed:2 skipped:2 total:13]" {
				t.Errorf("audit event %v %s", e.TargetID, e.Details)
			}
		}
		if strings.Contains(string(e.Details), "@") {
			t.Errorf("audit event %s has a value of the file: %s", e.Action, e.Details)
		}
	}
	if created != 2 || completed != 1 {
		t.Fatalf("%d identity.created, %d %s", created, completed, importer.ActionCompleted)
	}
}

// TestWorkerSecondRun imports the same file two times. The second job skips each line
// that made an identity, and makes no duplicate identities.
func TestWorkerSecondRun(t *testing.T) {
	s, tid := setup(t, "")
	var lines []string
	for i := 0; i < 150; i++ {
		e := fmt.Sprintf("person%d@example.com", i)
		lines = append(lines, lineOf(map[string]any{"email": e}, [][2]any{{e, i%2 == 0}}, bcryptHash))
	}
	lines = append(lines, "not json")
	body := strings.Join(lines, "\n")
	first := run(t, s, tid, start(t, s, tid, body))
	if first.State != store.ImportCompleted || first.Passed != 150 || first.Failed != 1 || first.Skipped != 0 {
		t.Fatalf("first job %+v", first)
	}
	second := run(t, s, tid, start(t, s, tid, body))
	if second.State != store.ImportCompleted || second.Passed != 0 || second.Failed != 1 || second.Skipped != 150 ||
		len(second.Errors) != 1 || second.Errors[0].Line != 151 {
		t.Fatalf("second job %+v", second)
	}
	if n := countRows(t, s, `SELECT count(*) FROM identities WHERE tenant_id = $1`, tid); n != 150 {
		t.Fatalf("%d identities, want 150", n)
	}
	if n := countRows(t, s, `SELECT count(*) FROM credentials WHERE tenant_id = $1`, tid); n != 150 {
		t.Fatalf("%d credentials, want 150", n)
	}
}

// TestWorkerErrorsTruncated makes sure that a job keeps the first 100 errors.
func TestWorkerErrorsTruncated(t *testing.T) {
	s, tid := setup(t, "")
	body := strings.Repeat("{}\n", 105)
	j := run(t, s, tid, start(t, s, tid, body))
	if j.Failed != 105 || len(j.Errors) != store.MaxImportErrors || !j.ErrorsTruncated ||
		j.Errors[99].Line != 100 || j.Errors[0].Code != importer.CodeRequired {
		t.Fatalf("job: failed %d, %d errors, truncated %v", j.Failed, len(j.Errors), j.ErrorsTruncated)
	}
}

// TestWorkersAtTheSameTime runs two workers on one job at the same time. Each line
// makes one identity.
func TestWorkersAtTheSameTime(t *testing.T) {
	s, tid := setup(t, "")
	var lines []string
	for i := 0; i < 450; i++ {
		e := fmt.Sprintf("p%d@example.com", i)
		lines = append(lines, lineOf(map[string]any{"email": e}, [][2]any{{e, true}}, ""))
	}
	jobID := start(t, s, tid, strings.Join(lines, "\n"))
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := importer.NewWorker(s, 0)
			for {
				n, err := w.RunOnce(context.Background())
				if err != nil {
					t.Error(err)
				}
				if n == 0 || err != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
	j := run(t, s, tid, jobID)
	if j.State != store.ImportCompleted || j.Passed != 450 || j.Failed != 0 || j.Skipped != 0 {
		t.Fatalf("job %+v", j)
	}
	if n := countRows(t, s, `SELECT count(*) FROM identities WHERE tenant_id = $1`, tid); n != 450 {
		t.Fatalf("%d identities", n)
	}
}

// TestWorkerFailure makes sure that a job fails after maxAttempts batches with a fault
// that is not in a line (an identity schema that does not compile), and that its lines
// go. A job without the default schema fails immediately.
func TestWorkerFailure(t *testing.T) {
	ctx := context.Background()
	s, tid := setup(t, `{"type": 5}`)
	jobID := start(t, s, tid, lineOf(map[string]any{"email": "a@example.com"}, [][2]any{{"a@example.com", true}}, ""))
	for i := 1; i <= 5; i++ {
		if i > 1 {
			// The job waits after each batch with an error.
			if j := run(t, s, tid, jobID); j.Attempts != i-1 {
				t.Fatalf("attempt %d: the job did not wait: %+v", i, j)
			}
			if _, err := s.Pool().Exec(ctx, `UPDATE identity_imports SET updated_at = now() - interval '1 hour'`); err != nil {
				t.Fatal(err)
			}
		}
		j := run(t, s, tid, jobID)
		if i < 5 && (j.State != store.ImportQueued || j.Attempts != i) {
			t.Fatalf("attempt %d: %+v", i, j)
		}
		if i == 5 && (j.State != store.ImportFailed || j.CompletedAt == nil) {
			t.Fatalf("attempt %d: %+v", i, j)
		}
	}
	if n := countRows(t, s, `SELECT count(*) FROM identity_import_lines`); n != 0 {
		t.Fatalf("%d lines stay", n)
	}
	if n := countRows(t, s, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = $2 AND target_id = $3`,
		tid, importer.ActionFailed, jobID); n != 1 {
		t.Fatalf("%d audit events of the failure", n)
	}

	jobID = start(t, s, tid, "{}\n")
	if _, err := s.Pool().Exec(ctx, `DELETE FROM identity_schemas WHERE tenant_id = $1`, tid); err != nil {
		t.Fatal(err)
	}
	if j := run(t, s, tid, jobID); j.State != store.ImportFailed {
		t.Fatalf("job without a schema: %+v", j)
	}
}

// TestWorkerInvalidData imports a line with a value that the database refuses: the
// character U+0000 in a trait. That line fails, and the job continues.
func TestWorkerInvalidData(t *testing.T) {
	s, tid := setup(t, "")
	lines := []string{
		lineOf(map[string]any{"email": "nul@example.com", "name": "a\u0000b"}, [][2]any{{"nul@example.com", true}}, bcryptHash),
		lineOf(map[string]any{"email": "ok@example.com"}, [][2]any{{"ok@example.com", true}}, bcryptHash),
	}
	j := run(t, s, tid, start(t, s, tid, strings.Join(lines, "\n")))
	if j.State != store.ImportCompleted || j.Passed != 1 || j.Failed != 1 || len(j.Errors) != 1 ||
		j.Errors[0] != (store.ImportError{Line: 1, Code: importer.CodeInvalidData}) {
		t.Fatalf("job %+v", j)
	}
	if n := countRows(t, s, `SELECT count(*) FROM identities WHERE tenant_id = $1`, tid); n != 1 {
		t.Fatalf("%d identities, want 1", n)
	}
}

// TestWorkerRounds makes sure that a large job does not stop a small job: one round
// runs a maximum of 10 batches of each job.
func TestWorkerRounds(t *testing.T) {
	ctx := context.Background()
	s, tid := setup(t, "")
	large := start(t, s, tid, strings.Repeat("{}\n", 1150))
	small := start(t, s, tid, "{}\n")
	if _, err := importer.NewWorker(s, 0).RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	l, err := s.Q().GetIdentityImport(ctx, tid, large)
	if err != nil || l.State != store.ImportRunning || l.Failed != 1000 {
		t.Fatalf("large job after one round: %+v %v", l, err)
	}
	if sm, err := s.Q().GetIdentityImport(ctx, tid, small); err != nil || sm.State != store.ImportCompleted || sm.Failed != 1 {
		t.Fatalf("small job after one round: %+v %v", sm, err)
	}
	if j := run(t, s, tid, large); j.State != store.ImportCompleted || j.Failed != 1150 {
		t.Fatalf("large job %+v", j)
	}
}

// TestWorkerStaleUpload makes sure that the worker removes a job of an upload that
// stopped, with its lines. The Admin API does not show a job in the state receiving.
func TestWorkerStaleUpload(t *testing.T) {
	ctx := context.Background()
	s, tid := setup(t, "")
	mk := func() string {
		j := &store.IdentityImport{TenantID: tid, ID: id.New(id.IdentityImport), State: store.ImportReceiving}
		if err := s.Q().CreateIdentityImport(ctx, j); err != nil {
			t.Fatal(err)
		}
		if err := s.Q().AddIdentityImportLines(ctx, tid, j.ID, []store.ImportLine{{Number: 1, Data: []byte("{}")}}); err != nil {
			t.Fatal(err)
		}
		return j.ID
	}
	stale, active := mk(), mk()
	if _, err := s.Pool().Exec(ctx, `UPDATE identity_imports SET updated_at = now() - interval '2 hours' WHERE id = $1`, stale); err != nil {
		t.Fatal(err)
	}
	for _, jid := range []string{stale, active} {
		if _, err := s.Q().GetIdentityImport(ctx, tid, jid); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("a job in the state receiving: %v, want ErrNotFound", err)
		}
	}
	if l, _, err := s.Q().ListIdentityImports(ctx, tid, store.Page{}); err != nil || len(l) != 0 {
		t.Fatalf("list %+v %v", l, err)
	}
	drain(t, s)
	if n := countRows(t, s, `SELECT count(*) FROM identity_imports WHERE id = $1`, stale); n != 0 {
		t.Fatal("the stale job stays")
	}
	if n := countRows(t, s, `SELECT count(*) FROM identity_import_lines WHERE import_id = $1`, stale); n != 0 {
		t.Fatal("the lines of the stale job stay")
	}
	// The worker does not run the job of an upload in progress.
	if n := countRows(t, s, `SELECT count(*) FROM identity_import_lines WHERE import_id = $1`, active); n != 1 {
		t.Fatal("the worker changed the job of an upload in progress")
	}
	j, err := s.Q().QueueIdentityImport(ctx, tid, active, 1)
	if err != nil || j.State != store.ImportQueued || j.Total != 1 {
		t.Fatalf("queue %+v %v", j, err)
	}
	if _, err := s.Q().QueueIdentityImport(ctx, tid, active, 1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second queue: %v", err)
	}
}

// emailOrPhone is an identity schema with an email trait and a phone trait.
const emailOrPhone = `{
  "type": "object",
  "properties": {
    "email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
    "mobile": {"type": "string", "x-oathid": {"identifier": "phone", "verifiable": true}}
  },
  "additionalProperties": false
}`

// TestWorkerPhoneIdentifiers imports lines with phone identifiers (issue #33). The
// schema marks the trait mobile as a phone identifier. The import, the flow and the
// Admin API use the same normalization: a number that the phone metadata does not
// know fails with invalid_phone.
func TestWorkerPhoneIdentifiers(t *testing.T) {
	ctx := context.Background()
	s, tid := setup(t, emailOrPhone)
	lines := []string{
		/* 1 */ `{"traits":{"mobile":"+44 20 7946 0000"},"identifiers":[{"type":"phone","value":"+44 (20) 7946-0000","verified":true}]}`,
		/* 2 */ `{"traits":{"email":"ada@example.com","mobile":"+33612345678"},"identifiers":[{"type":"email","value":"ada@example.com","verified":true},{"type":"phone","value":"+33 6 12 34 56 78","verified":false}]}`,
		/* 3: a phone number of the line that is not in the traits */ `{"traits":{"mobile":"+12015550123"},"identifiers":[{"type":"phone","value":"+16135550123","verified":true}]}`,
		/* 4: a number that the phone metadata does not know */ `{"traits":{"mobile":"+447700900123"},"identifiers":[{"type":"phone","value":"+447700900123","verified":true}]}`,
	}
	j := run(t, s, tid, start(t, s, tid, strings.Join(lines, "\n")+"\n"))
	if j.State != store.ImportCompleted || j.Passed != 2 || j.Failed != 2 {
		t.Fatalf("job %+v", j)
	}
	want := []store.ImportError{
		{Line: 3, Code: importer.CodeNotInTraits, Field: "/identifiers/0/value"},
		{Line: 4, Code: importer.CodeInvalidPhone, Field: "/identifiers/0/value"},
	}
	if len(j.Errors) != len(want) {
		t.Fatalf("errors %+v", j.Errors)
	}
	for i := range want {
		if j.Errors[i] != want[i] {
			t.Fatalf("error %d: %+v, want %+v", i, j.Errors[i], want[i])
		}
	}
	for phone, verified := range map[string]bool{"+442079460000": true, "+33612345678": false} {
		idf, err := s.Q().FindIdentifier(ctx, tid, "phone", phone)
		if err != nil || idf.Verified != verified {
			t.Fatalf("%s: %+v %v", phone, idf, err)
		}
	}
}
