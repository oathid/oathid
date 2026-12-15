package admin

import (
	"context"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/importer"
	"github.com/oathid/oathid/internal/store"
)

// The identity import of issue #42 (record 0032, items 20, 43 and 48). The POST reads
// the NDJSON body as a stream and keeps each line in the store. A worker makes the
// identities (package importer).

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

func (a *API) startIdentityImport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if ct := r.Header.Get("Content-Type"); ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err != nil || mt != ndjson {
			fail(w, r, httpx.E(httpx.ErrUnsupportedMediaType, "use "+ndjson))
			return
		}
	}
	if r.ContentLength > importer.MaxBody {
		fail(w, r, tooLarge())
		return
	}
	body := http.MaxBytesReader(w, r.Body, importer.MaxBody)
	tid := tenantFrom(ctx).ID
	keyID := apiKeyFrom(ctx).ID
	q := a.d.Store.Q()
	// During the read, the job has the state receiving, and each batch of lines is one
	// statement. Thus a slow upload holds no transaction. The Admin API and the
	// worker do not see the job until it is queued.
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
		fail(w, r, readFailure(err))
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
	total, err := importer.ReadLines(body, func(lines []store.ImportLine) error {
		return q.AddIdentityImportLines(ctx, tid, jobID, lines)
	})
	close(stop)
	touching.Wait()
	if err != nil {
		abort(err)
		return
	}
	if total == 0 {
		abort(httpx.E(httpx.ErrInvalidRequest, "the body has no lines"))
		return
	}
	var queued *store.IdentityImport
	err = a.d.Store.Tx(ctx, func(q *store.Q) error {
		var err error
		if queued, err = q.QueueIdentityImport(ctx, tid, jobID, total); err != nil {
			return err
		}
		return audit.Write(ctx, q, tid, audit.Entry{Action: importer.ActionStarted, TargetType: importer.TargetType,
			TargetID: jobID, Details: map[string]any{"total": total}})
	})
	if err != nil {
		abort(err)
		return
	}
	job = queued
	httpx.WriteJSON(w, http.StatusAccepted, importView(job))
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
