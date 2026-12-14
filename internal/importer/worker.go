package importer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

// The audit actions of a job. The worker also writes the audit event
// identity.created for each identity, through identity.Insert.
const (
	ActionStarted   = "identity_import.started"
	ActionCompleted = "identity_import.completed"
	ActionFailed    = "identity_import.failed"
	// TargetType is the target type of the audit events of a job.
	TargetType = "identity_import"
)

const (
	// batchSize is the number of lines of one transaction of the worker.
	batchSize = 100
	// maxAttempts is the number of batches that can stop with an error, one after
	// the other, before the job fails. With store.ImportRetryDelay, the job fails
	// approximately 5 minutes after the first error.
	maxAttempts = 5
	// pendingJobs is the maximum number of jobs of one round.
	pendingJobs = 20
	// roundBatches is the maximum number of batches of one job in one round. Thus
	// the jobs of the tenants share the worker.
	roundBatches = 10
	// staleUpload is the time after which the worker removes a job in the state
	// receiving that got no line: its upload stopped.
	staleUpload = time.Hour
)

// Worker runs the identity import jobs. Each batch of lines is one transaction, and
// the row lock of the job stops a second worker. Thus the processes of the worker
// role can run at the same time, and a job continues after a restart.
type Worker struct {
	s        *store.Store
	interval time.Duration
}

// NewWorker makes a worker. The interval is the time between two polls. The default
// is 1 s.
func NewWorker(s *store.Store, interval time.Duration) *Worker {
	if interval <= 0 {
		interval = time.Second
	}
	return &Worker{s: s, interval: interval}
}

// Run runs the jobs until ctx ends. After a round with work, the next round starts
// immediately. Else the worker waits for the interval.
func (w *Worker) Run(ctx context.Context) error {
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		n, err := w.RunOnce(ctx)
		if err != nil && !errors.Is(err, context.Canceled) {
			slog.WarnContext(ctx, "identity import worker", "err", errClass(err))
		}
		if n > 0 && ctx.Err() == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// RunOnce runs one round: a maximum of roundBatches batches of each job in the state
// queued or running. It returns the number of batches that changed a job. A job that
// a different worker holds stays with that worker. RunOnce also removes the jobs of
// the uploads that stopped.
func (w *Worker) RunOnce(ctx context.Context) (int, error) {
	if _, err := w.s.Q().DeleteStaleIdentityImports(ctx, staleUpload); err != nil {
		return 0, err
	}
	refs, err := w.s.Q().PendingIdentityImports(ctx, pendingJobs)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, ref := range refs {
		for range roundBatches {
			if err := ctx.Err(); err != nil {
				return n, err
			}
			done, changed, err := w.batch(ctx, ref)
			if err != nil {
				// The batch rolled back. A subsequent round tries it again.
				w.failure(ctx, ref, err)
				break
			}
			if changed {
				n++
			}
			if done {
				break
			}
		}
	}
	return n, nil
}

const tracerName = "github.com/oathid/oathid/internal/importer"

// actorOf returns the actor of the audit events of a job: the API key that started
// it.
func actorOf(j *store.IdentityImport) audit.Actor {
	if j.APIKeyID == nil {
		return audit.Actor{Type: audit.ActorSystem}
	}
	return audit.Actor{Type: audit.ActorAPIKey, ID: *j.APIKeyID}
}

// batch processes the next lines of a job in one transaction. done tells that the job
// has no more lines, or that a different worker holds it. changed tells that the
// batch changed the job.
func (w *Worker) batch(ctx context.Context, ref store.ImportRef) (done, changed bool, err error) {
	ctx, span := otel.Tracer(tracerName).Start(ctx, "identity_import.batch",
		trace.WithAttributes(attribute.String("oathid.tenant_id", ref.TenantID), attribute.String("oathid.identity_import.id", ref.ID)))
	defer span.End()
	err = w.s.Tx(ctx, func(q *store.Q) error {
		done, changed = false, false
		job, err := q.ClaimIdentityImport(ctx, ref.TenantID, ref.ID)
		if errors.Is(err, store.ErrNotFound) {
			done = true
			return nil
		}
		if err != nil {
			return err
		}
		ctx := audit.WithActor(ctx, actorOf(job))
		next, err := q.NextIdentityImportLines(ctx, job.TenantID, job.ID, batchSize)
		if err != nil {
			return err
		}
		if len(next) == 0 {
			done, changed = true, true
			return finish(ctx, q, job, store.ImportCompleted)
		}
		sch, err := q.GetSchema(ctx, job.TenantID, store.DefaultSchemaID)
		if errors.Is(err, store.ErrNotFound) {
			done, changed = true, true
			return finish(ctx, q, job, store.ImportFailed)
		}
		if err != nil {
			return err
		}
		props := map[string]bool{}
		ps, err := identity.Properties(sch)
		if err != nil {
			return err
		}
		for _, p := range ps {
			props[p.Name] = true
		}
		for _, l := range next {
			if err := processLine(ctx, q, sch, props, job, l); err != nil {
				return err
			}
		}
		if err := q.DeleteIdentityImportLines(ctx, job.TenantID, job.ID, next[len(next)-1].Number); err != nil {
			return err
		}
		job.State, job.Attempts = store.ImportRunning, 0
		changed = true
		return q.UpdateIdentityImport(ctx, job)
	})
	return done, changed, err
}

// finish ends a job with the state completed or failed. It removes the lines that
// stay, and writes the audit event of the end of the job.
func finish(ctx context.Context, q *store.Q, job *store.IdentityImport, state string) error {
	if err := q.DeleteIdentityImportLines(ctx, job.TenantID, job.ID, -1); err != nil {
		return err
	}
	job.State = state
	if err := q.UpdateIdentityImport(ctx, job); err != nil {
		return err
	}
	action := ActionCompleted
	if state == store.ImportFailed {
		action = ActionFailed
	}
	counts := map[string]any{"total": job.Total, "passed": job.Passed, "failed": job.Failed, "skipped": job.Skipped}
	slog.InfoContext(ctx, "identity import "+state, "tenant", job.TenantID, "import", job.ID, "total", job.Total,
		"passed", job.Passed, "failed", job.Failed, "skipped", job.Skipped)
	return audit.Write(ctx, q, job.TenantID, audit.Entry{Action: action, TargetType: TargetType, TargetID: job.ID, Details: counts})
}

// failure counts a batch that stopped with an error. After maxAttempts such batches
// one after the other, the job fails.
func (w *Worker) failure(ctx context.Context, ref store.ImportRef, cause error) {
	slog.WarnContext(ctx, "identity import batch failed", "tenant", ref.TenantID, "import", ref.ID, "err", errClass(cause))
	if ctx.Err() != nil {
		return
	}
	err := w.s.Tx(ctx, func(q *store.Q) error {
		job, err := q.ClaimIdentityImport(ctx, ref.TenantID, ref.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		job.Attempts++
		if job.Attempts >= maxAttempts {
			return finish(audit.WithActor(ctx, actorOf(job)), q, job, store.ImportFailed)
		}
		return q.UpdateIdentityImport(ctx, job)
	})
	if err != nil {
		slog.WarnContext(ctx, "identity import: record the failed batch", "tenant", ref.TenantID, "import", ref.ID, "err", errClass(err))
	}
}

// errClass returns a description of an error without its text: the text of an error
// can contain a value of the file.
func errClass(err error) string {
	var pg *pgconn.PgError
	switch {
	case errors.As(err, &pg):
		return "database error " + pg.Code
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err.Error()
	default:
		return fmt.Sprintf("%T", err)
	}
}

// processLine makes the identity of one line, or records the result skipped or the
// error of the line. It returns an error only for a fault that is not in the line:
// then the batch rolls back.
func processLine(ctx context.Context, q *store.Q, sch *store.IdentitySchema, props map[string]bool,
	job *store.IdentityImport, l store.ImportLine) error {
	fail := func(e *lineError) {
		job.AddError(store.ImportError{Line: l.Number, Code: e.code, Field: e.field})
	}
	p, lerr := parseLine(l.Data)
	if lerr != nil {
		fail(lerr)
		return nil
	}
	ident, err := identity.Prepare(sch, identity.CreateParams{Traits: p.traits})
	if err != nil {
		if lerr := schemaError(err, props); lerr != nil {
			fail(lerr)
			return nil
		}
		return err
	}
	// The identifiers of the line must be identifiers of the traits: the identity
	// schema makes the identifiers from the traits. The line gives the verified state.
	index := map[string]int{}
	for i, d := range ident.Identifiers {
		index[d.Type+"\x00"+d.Value] = i
	}
	now := time.Now().UTC()
	// Each identifier of an imported identity has the source import.
	for i := range ident.Identifiers {
		ident.Identifiers[i].Source = store.IdentifierSourceImport
	}
	for n, li := range p.identifiers {
		i, ok := index[li.typ+"\x00"+li.value]
		if !ok {
			fail(fieldErr(CodeNotInTraits, fmt.Sprintf("/identifiers/%d/value", n)))
			return nil
		}
		if li.verified {
			ident.Identifiers[i].Verified, ident.Identifiers[i].VerifiedAt = true, &now
		}
	}
	// A line whose identifiers all belong to one identity is skipped. An identifier
	// of a different identity gives the line the error identifier_taken.
	owners := map[string]bool{}
	taken := map[int]bool{}
	for i, d := range ident.Identifiers {
		idf, err := q.FindIdentifier(ctx, job.TenantID, d.Type, d.Value)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		owners[idf.IdentityID] = true
		taken[i] = true
	}
	switch {
	case len(taken) == len(ident.Identifiers) && len(owners) == 1:
		job.Skipped++
		return nil
	case len(taken) > 0:
		// The pointer is the first taken identifier in the sequence of the line. The
		// sequence of ident.Identifiers can change from one run to the next.
		field := "/traits"
		for n, li := range p.identifiers {
			if taken[index[li.typ+"\x00"+li.value]] {
				field = fmt.Sprintf("/identifiers/%d/value", n)
				break
			}
		}
		fail(fieldErr(CodeIdentifierTaken, field))
		return nil
	}
	err = q.Savepoint(ctx, func(q *store.Q) error {
		if err := identity.Insert(ctx, q, ident, map[string]any{"identity_import_id": job.ID}); err != nil {
			return err
		}
		if p.hash == "" {
			return nil
		}
		data, err := json.Marshal(store.PasswordData{Hash: p.hash})
		if err != nil {
			return err
		}
		return q.CreateCredential(ctx, &store.Credential{TenantID: job.TenantID, ID: id.New(id.Credential),
			IdentityID: ident.ID, Type: store.CredentialPassword, Data: data})
	})
	var he *httpx.Error
	if errors.As(err, &he) && he.Code == httpx.ErrIdentifierTaken {
		// A different transaction added an identifier after the check.
		fail(fieldErr(CodeIdentifierTaken, "/identifiers"))
		return nil
	}
	// The database refused a value of the line, for example the character U+0000 in a
	// trait (SQLSTATE class 22 or 23). The savepoint rolled back the line, and the
	// batch continues. Thus one line cannot stop the job.
	var pg *pgconn.PgError
	if errors.As(err, &pg) && (strings.HasPrefix(pg.Code, "22") || strings.HasPrefix(pg.Code, "23")) {
		fail(fieldErr(CodeInvalidData, ""))
		return nil
	}
	if err != nil {
		return err
	}
	job.Passed++
	return nil
}
