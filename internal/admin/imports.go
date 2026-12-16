package admin

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"mime"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/oathid/oathid/ext/directory"
	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/importer"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/upstream"
	"github.com/oathid/oathid/module"
)

// The identity import of issue #42 (record 0032, items 20, 43 and 48). The POST reads
// the NDJSON body as a stream and keeps each line in the store. A worker makes the
// identities (package importer). The POST with the JSON body {"source":
// "directory"} reads the accounts of the directory module of the tenant in place of
// the body (issue #38, record 0032, item 71).

type importErrorOut struct {
	Line  int    `json:"line"`
	Code  string `json:"code"`
	Field string `json:"field,omitempty"`
}

type importOut struct {
	ID              string           `json:"id"`
	State           string           `json:"state"`
	Total           int              `json:"total"`
	Passed          int              `json:"passed"`
	Failed          int              `json:"failed"`
	Skipped         int              `json:"skipped"`
	Errors          []importErrorOut `json:"errors"`
	ErrorsTruncated bool             `json:"errors_truncated"`
	CreatedAt       time.Time        `json:"created_at"`
	CompletedAt     *time.Time       `json:"completed_at"`
}

func importView(j *store.IdentityImport) importOut {
	o := importOut{
		ID: j.ID, State: j.State, Total: j.Total, Passed: j.Passed, Failed: j.Failed, Skipped: j.Skipped,
		Errors: []importErrorOut{}, ErrorsTruncated: j.ErrorsTruncated, CreatedAt: utc(j.CreatedAt),
		CompletedAt: utcPtr(j.CompletedAt),
	}
	for _, e := range j.Errors {
		o.Errors = append(o.Errors, importErrorOut(e))
	}
	return o
}

// ndjson is the media type of the body of an import.
const ndjson = "application/x-ndjson"

// importTouch is the interval of the updates of a job during its upload.
var importTouch = 5 * time.Minute

// sourceDirectory is the source of an import that reads the accounts of the
// directory module of the tenant (record 0032, item 71).
const sourceDirectory = "directory"

func (a *API) startIdentityImport(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		switch {
		case err == nil && mt == "application/json":
			a.startDirectoryImport(w, r)
			return
		case err != nil || mt != ndjson:
			fail(w, r, httpx.E(httpx.ErrUnsupportedMediaType, "use "+ndjson+", or application/json for the source "+sourceDirectory))
			return
		}
	}
	if r.ContentLength > importer.MaxBody {
		fail(w, r, tooLarge())
		return
	}
	body := http.MaxBytesReader(w, r.Body, importer.MaxBody)
	a.receiveImport(w, r, nil, func(add func([]store.ImportLine) error) (int, error) {
		total, err := importer.ReadLines(body, add)
		if err != nil {
			return 0, readFailure(err)
		}
		if total == 0 {
			return 0, httpx.E(httpx.ErrInvalidRequest, "the body has no lines")
		}
		return total, nil
	})
}

// receiveImport makes a job, keeps the lines of read in the store, and queues the
// job. read gives each batch of lines to add, and returns the number of lines.
// During the read, the job has the state receiving, and each batch of lines is one
// statement. Thus a slow upload holds no transaction. The Admin API and the worker
// do not see the job until it is queued. If read returns an error, receiveImport
// removes the job and writes the error. details are more details of the audit
// event of the start.
func (a *API) receiveImport(w http.ResponseWriter, r *http.Request, details map[string]any,
	read func(add func([]store.ImportLine) error) (int, error)) {
	ctx := r.Context()
	tid := tenantFrom(ctx).ID
	keyID := apiKeyFrom(ctx).ID
	q := a.d.Store.Q()
	job := &store.IdentityImport{TenantID: tid, ID: id.New(id.IdentityImport), State: store.ImportReceiving, APIKeyID: &keyID}
	if err := q.CreateIdentityImport(ctx, job); err != nil {
		fail(w, r, err)
		return
	}
	jobID := job.ID
	abort := func(err error) {
		if derr := q.DeleteIdentityImport(context.WithoutCancel(ctx), tid, jobID); derr != nil {
			slog.WarnContext(ctx, "remove the identity import of a failed upload", "import", jobID, "err", derr)
		}
		fail(w, r, err)
	}
	// The worker removes a job in the state receiving without a change for one hour.
	// One batch of lines of a slow upload can take more time. Thus the handler
	// updates the job at an interval.
	stop := make(chan struct{})
	var touching sync.WaitGroup
	touching.Add(1)
	go func() {
		defer touching.Done()
		t := time.NewTicker(importTouch)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if err := q.TouchIdentityImport(ctx, tid, jobID); err != nil {
					slog.WarnContext(ctx, "update the identity import of an upload", "import", jobID, "err", err)
				}
			}
		}
	}()
	total, err := read(func(lines []store.ImportLine) error {
		return q.AddIdentityImportLines(ctx, tid, jobID, lines)
	})
	close(stop)
	touching.Wait()
	if err != nil {
		abort(err)
		return
	}
	d := map[string]any{"total": total}
	maps.Copy(d, details)
	var queued *store.IdentityImport
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		var err error
		if queued, err = q.QueueIdentityImport(ctx, tid, jobID, total); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: importer.ActionStarted, TargetType: importer.TargetType,
			TargetID: jobID, Details: d})
	})
	if err != nil {
		abort(err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, importView(queued))
}

// importSource is the JSON body of an import from a source of the tenant.
type importSource struct {
	Source *string `json:"source"`
}

// startDirectoryImport starts an import of the accounts of the directory module of
// the tenant (record 0032, item 71). The handler reads the accounts page by page and
// keeps a line for each account (importer.DirectoryLine). The worker then applies
// the rules of each line, as for an NDJSON body. The identifiers get the source
// import, without the verified state, and the identities get no password.
func (a *API) startDirectoryImport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	raw, err := readObject(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	var src importSource
	if err := decodeInto(raw, &src); err != nil {
		fail(w, r, err)
		return
	}
	switch {
	case src.Source == nil:
		fail(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/source", Code: "required", Detail: "give the source " + sourceDirectory}))
		return
	case *src.Source != sourceDirectory:
		fail(w, r, httpx.Invalid(httpx.FieldError{Pointer: "/source", Code: "invalid_enum", Detail: "the value must be " + sourceDirectory}))
		return
	}
	t := tenantFrom(ctx)
	if a.d.Directories == nil {
		fail(w, r, httpx.E(httpx.ErrConflict, "this process has no directory modules"))
		return
	}
	dir, req, err := a.d.Directories.TenantDirectory(t.ID, t.Settings.Modules, t.Settings.ModuleConfig)
	if errors.Is(err, connectors.ErrNoDirectory) {
		fail(w, r, httpx.E(httpx.ErrConflict, "the tenant has no directory module: select a module for the slot %s in settings.modules", module.SlotDirectory))
		return
	}
	if err != nil {
		fail(w, r, directoryFailure(ctx, t.ID, err))
		return
	}
	sch, err := a.d.Store.Q().GetSchema(ctx, t.ID, store.DefaultSchemaID)
	if errors.Is(err, store.ErrNotFound) {
		fail(w, r, httpx.E(httpx.ErrConflict, "the tenant has no default identity schema"))
		return
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	props, err := identity.Properties(sch)
	if err != nil {
		fail(w, r, err)
		return
	}
	a.receiveImport(w, r, map[string]any{"source": sourceDirectory}, func(add func([]store.ImportLine) error) (int, error) {
		n := 0
		err := dir.Accounts(ctx, req, func(accounts []directory.Account) error {
			lines := make([]store.ImportLine, 0, len(accounts))
			for _, acct := range accounts {
				n++
				lines = append(lines, store.ImportLine{Number: n, Data: importer.DirectoryLine(props, acct.Traits)})
			}
			for _, b := range importer.Batches(lines) {
				if err := add(b); err != nil {
					return storeError{err}
				}
			}
			return nil
		})
		if err != nil {
			return 0, directoryFailure(ctx, t.ID, err)
		}
		if n == 0 {
			// As an NDJSON body without lines: an empty result is often a
			// configuration error.
			return 0, httpx.E(httpx.ErrConflict, "the directory gave no accounts: examine base_dn and user_filter of the directory module")
		}
		return n, nil
	})
}

// storeError is an error of the store during the read of the directory. The
// handler gives it as it is: it is not a failure of the directory.
type storeError struct{ err error }

func (e storeError) Error() string { return e.err.Error() }

func (e storeError) Unwrap() error { return e.err }

// directoryFailure changes an error of the directory module into a problem. The log
// gets the error, and the problem gets no address of the network:
//   - A configuration that is not usable, a host or an address that the deployment
//     does not permit, or a missing tenant secret gives conflict.
//   - A different error, for example a server that does not answer, gives
//     service_unavailable.
//
// An error of the store stays as it is (storeError).
func directoryFailure(ctx context.Context, tenantID string, err error) error {
	var se storeError
	if errors.As(err, &se) {
		return se.err
	}
	var he *httpx.Error
	var pg *pgconn.PgError
	if errors.As(err, &he) || errors.As(err, &pg) || errors.Is(err, context.Canceled) {
		return err
	}
	slog.WarnContext(ctx, "the directory module failed", "tenant", tenantID, "err", err)
	switch {
	case errors.Is(err, directory.ErrConfig):
		return httpx.E(httpx.ErrConflict, "%s", err.Error())
	case errors.Is(err, module.ErrNotPermitted), errors.Is(err, upstream.ErrBlockedAddress):
		return httpx.E(httpx.ErrConflict, "the deployment does not permit the host or the address of the directory server")
	case errors.Is(err, module.ErrNotFound):
		return httpx.E(httpx.ErrConflict, "the tenant secret of the directory module does not exist")
	}
	return httpx.E(httpx.ErrUnavailable, "the directory did not answer correctly: try again later")
}

// tooLarge is the problem of a body that is larger than importer.MaxBody.
func tooLarge() error {
	return httpx.E(httpx.ErrPayloadTooLarge, "the body is larger than 100 MiB: divide the file")
}

// readFailure changes an error of the body into a problem. A body that is larger than
// the limit gives payload_too_large. A different read error gives invalid_request.
func readFailure(err error) error {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return tooLarge()
	}
	var re *importer.ReadError
	if errors.As(err, &re) {
		return httpx.E(httpx.ErrInvalidRequest, "cannot read the body")
	}
	return err
}

func (a *API) listIdentityImports(w http.ResponseWriter, r *http.Request) {
	p, err := page(r)
	if err != nil {
		fail(w, r, err)
		return
	}
	js, next, err := a.d.Store.Q().ListIdentityImports(r.Context(), tenantFrom(r.Context()).ID, p)
	if err != nil {
		fail(w, r, err)
		return
	}
	out := make([]importOut, 0, len(js))
	for _, j := range js {
		out = append(out, importView(j))
	}
	httpx.WriteJSON(w, http.StatusOK, listOf(out, next))
}

func (a *API) getIdentityImport(w http.ResponseWriter, r *http.Request) {
	j, err := a.d.Store.Q().GetIdentityImport(r.Context(), tenantFrom(r.Context()).ID, chi.URLParam(r, "import_id"))
	if err != nil {
		fail(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, importView(j))
}
