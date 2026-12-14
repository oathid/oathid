package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// The states of an identity import job. The Admin API does not show the state
// ImportReceiving: the job is not complete until the Admin API read the full body.
const (
	ImportReceiving = "receiving"
	ImportQueued    = "queued"
	ImportRunning   = "running"
	ImportCompleted = "completed"
	ImportFailed    = "failed"
)

// MaxImportErrors is the maximum number of line errors that a job keeps.
const MaxImportErrors = 100

// ImportError is the error of one line of an identity import. It contains no value
// from the file.
type ImportError struct {
	Line  int    `json:"line"`
	Code  string `json:"code"`
	Field string `json:"field,omitempty"`
}

// IdentityImport is an identity import job.
type IdentityImport struct {
	TenantID string
	ID       string
	State    string
	// APIKeyID is the API key that started the job.
	APIKeyID        *string
	Total           int
	Passed          int
	Failed          int
	Skipped         int
	Errors          []ImportError
	ErrorsTruncated bool
	// Attempts counts the batches that stopped with an error after the last batch
	// that passed.
	Attempts    int
	CreatedAt   time.Time
	UpdatedAt   time.Time
	CompletedAt *time.Time
}

// AddError records the error of a line. After MaxImportErrors errors, it sets
// ErrorsTruncated.
func (j *IdentityImport) AddError(e ImportError) {
	j.Failed++
	if len(j.Errors) >= MaxImportErrors {
		j.ErrorsTruncated = true
		return
	}
	j.Errors = append(j.Errors, e)
}

// ImportLine is one line of the body of an identity import. Data is nil for a line
// that is longer than the maximum.
type ImportLine struct {
	Number int
	Data   []byte
}

const importCols = `tenant_id, id, state, api_key_id, total, passed, failed, skipped, errors, errors_truncated, attempts,
	created_at, updated_at, completed_at`

func scanImport(row pgx.Row) (*IdentityImport, error) {
	var j IdentityImport
	var errs []byte
	if err := row.Scan(&j.TenantID, &j.ID, &j.State, &j.APIKeyID, &j.Total, &j.Passed, &j.Failed, &j.Skipped, &errs,
		&j.ErrorsTruncated, &j.Attempts, &j.CreatedAt, &j.UpdatedAt, &j.CompletedAt); err != nil {
		return nil, mapErr(err)
	}
	if err := json.Unmarshal(errs, &j.Errors); err != nil {
		return nil, err
	}
	if j.Errors == nil {
		j.Errors = []ImportError{}
	}
	return &j, nil
}

// CreateIdentityImport inserts a job in the state of j, or in the state queued if j
// has no state.
func (q *Q) CreateIdentityImport(ctx context.Context, j *IdentityImport) error {
	state := j.State
	if state == "" {
		state = ImportQueued
	}
	got, err := scanImport(q.db.QueryRow(ctx, `INSERT INTO identity_imports (tenant_id, id, state, api_key_id, total)
		VALUES ($1, $2, $3, $4, $5) RETURNING `+importCols, j.TenantID, j.ID, state, j.APIKeyID, j.Total))
	if err != nil {
		return err
	}
	*j = *got
	return nil
}

// AddIdentityImportLines inserts lines of a job, and sets updated_at of the job. One
// statement does the two changes.
func (q *Q) AddIdentityImportLines(ctx context.Context, tenantID, importID string, lines []ImportLine) error {
	if len(lines) == 0 {
		return nil
	}
	nums := make([]int32, len(lines))
	data := make([][]byte, len(lines))
	for i, l := range lines {
		nums[i], data[i] = int32(l.Number), l.Data
	}
	_, err := q.db.Exec(ctx, `WITH job AS (UPDATE identity_imports SET updated_at = now() WHERE tenant_id = $1 AND id = $2)
		INSERT INTO identity_import_lines (tenant_id, import_id, line, data)
		SELECT $1, $2, l.line, l.data FROM unnest($3::integer[], $4::bytea[]) AS l (line, data)`,
		tenantID, importID, nums, data)
	return mapErr(err)
}

// SetIdentityImportTotal writes the number of lines of a job.
func (q *Q) SetIdentityImportTotal(ctx context.Context, tenantID, importID string, total int) error {
	return one(q.db.Exec(ctx, `UPDATE identity_imports SET total = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2`,
		tenantID, importID, total))
}

// QueueIdentityImport writes the number of lines of a job in the state receiving, and
// gives it the state queued. It returns ErrNotFound if the job is not in the state
// receiving.
func (q *Q) QueueIdentityImport(ctx context.Context, tenantID, importID string, total int) (*IdentityImport, error) {
	return scanImport(q.db.QueryRow(ctx, `UPDATE identity_imports SET state = 'queued', total = $3, updated_at = now()
		WHERE tenant_id = $1 AND id = $2 AND state = 'receiving' RETURNING `+importCols, tenantID, importID, total))
}

// DeleteIdentityImport removes a job and its lines.
func (q *Q) DeleteIdentityImport(ctx context.Context, tenantID, importID string) error {
	_, err := q.db.Exec(ctx, `DELETE FROM identity_imports WHERE tenant_id = $1 AND id = $2`, tenantID, importID)
	return err
}

// TouchIdentityImport sets updated_at of a job in the state receiving to the current
// time.
func (q *Q) TouchIdentityImport(ctx context.Context, tenantID, importID string) error {
	_, err := q.db.Exec(ctx, `UPDATE identity_imports SET updated_at = now() WHERE tenant_id = $1 AND id = $2
		AND state = 'receiving'`, tenantID, importID)
	return err
}

// DeleteStaleIdentityImports removes the jobs in the state receiving without a change
// for the duration age, and their lines: their upload stopped. The time comes from
// the database, thus the clock of the process has no effect. It returns the number of
// jobs.
func (q *Q) DeleteStaleIdentityImports(ctx context.Context, age time.Duration) (int64, error) {
	tag, err := q.db.Exec(ctx, `DELETE FROM identity_imports WHERE state = 'receiving'
		AND updated_at < now() - make_interval(secs => $1)`, age.Seconds())
	return tag.RowsAffected(), err
}

// GetIdentityImport reads a job. A job in the state receiving gives ErrNotFound.
func (q *Q) GetIdentityImport(ctx context.Context, tenantID, id string) (*IdentityImport, error) {
	return scanImport(q.db.QueryRow(ctx, `SELECT `+importCols+` FROM identity_imports WHERE tenant_id = $1 AND id = $2
		AND state <> 'receiving'`, tenantID, id))
}

// ListIdentityImports lists the jobs of a tenant, the newest first, without the jobs
// in the state receiving.
func (q *Q) ListIdentityImports(ctx context.Context, tenantID string, p Page) ([]*IdentityImport, string, error) {
	p = p.Norm()
	rows, err := q.db.Query(ctx, `SELECT `+importCols+` FROM identity_imports WHERE tenant_id = $1 AND ($2 = '' OR id < $2)
		AND state <> 'receiving' ORDER BY id DESC LIMIT $3`, tenantID, p.Cursor, p.Limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []*IdentityImport
	for rows.Next() {
		j, err := scanImport(rows)
		if err != nil {
			return nil, "", err
		}
		out = append(out, j)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > p.Limit {
		out = out[:p.Limit]
		next = out[len(out)-1].ID
	}
	return out, next, nil
}

// ImportRef identifies a job.
type ImportRef struct {
	TenantID string
	ID       string
}

// ImportRetryDelay is the time before the next attempt of a job after a batch that
// stopped with an error, for each attempt: 30 s after the first error, 60 s after the
// second error, and so on.
const ImportRetryDelay = 30 * time.Second

// PendingIdentityImports lists the jobs in the state queued or running, the oldest
// first. A job with a batch that stopped with an error waits ImportRetryDelay for
// each attempt.
func (q *Q) PendingIdentityImports(ctx context.Context, limit int) ([]ImportRef, error) {
	rows, err := q.db.Query(ctx, `SELECT tenant_id, id FROM identity_imports WHERE state IN ('queued', 'running')
		AND (attempts = 0 OR updated_at < now() - attempts * make_interval(secs => $2)) ORDER BY created_at LIMIT $1`,
		limit, ImportRetryDelay.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ImportRef
	for rows.Next() {
		var r ImportRef
		if err := rows.Scan(&r.TenantID, &r.ID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ClaimIdentityImport reads a job in the state queued or running and locks its row
// until the end of the transaction. If a different transaction holds the lock, or if
// the job ended, it returns ErrNotFound. Thus two workers never process the
// same job at the same time.
func (q *Q) ClaimIdentityImport(ctx context.Context, tenantID, id string) (*IdentityImport, error) {
	return scanImport(q.db.QueryRow(ctx, `SELECT `+importCols+` FROM identity_imports WHERE tenant_id = $1 AND id = $2
		AND state IN ('queued', 'running') FOR UPDATE SKIP LOCKED`, tenantID, id))
}

// NextIdentityImportLines reads the first lines of a job, a maximum of limit lines.
func (q *Q) NextIdentityImportLines(ctx context.Context, tenantID, importID string, limit int) ([]ImportLine, error) {
	rows, err := q.db.Query(ctx, `SELECT line, data FROM identity_import_lines WHERE tenant_id = $1 AND import_id = $2
		ORDER BY line LIMIT $3`, tenantID, importID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ImportLine
	for rows.Next() {
		var l ImportLine
		if err := rows.Scan(&l.Number, &l.Data); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// DeleteIdentityImportLines removes the lines of a job up to the line number last.
// A negative last removes all lines.
func (q *Q) DeleteIdentityImportLines(ctx context.Context, tenantID, importID string, last int) error {
	_, err := q.db.Exec(ctx, `DELETE FROM identity_import_lines WHERE tenant_id = $1 AND import_id = $2
		AND ($3 < 0 OR line <= $3)`, tenantID, importID, last)
	return err
}

// UpdateIdentityImport writes the state, the counts, the errors and the attempts of
// a job. The state completed or failed also sets completed_at.
func (q *Q) UpdateIdentityImport(ctx context.Context, j *IdentityImport) error {
	errs := j.Errors
	if errs == nil {
		errs = []ImportError{}
	}
	b, err := json.Marshal(errs)
	if err != nil {
		return err
	}
	got, err := scanImport(q.db.QueryRow(ctx, `UPDATE identity_imports SET state = $3, passed = $4, failed = $5,
		skipped = $6, errors = $7, errors_truncated = $8, attempts = $9, updated_at = now(),
		completed_at = CASE WHEN $3 IN ('completed', 'failed') THEN now() ELSE NULL END
		WHERE tenant_id = $1 AND id = $2 RETURNING `+importCols, j.TenantID, j.ID, j.State, j.Passed, j.Failed,
		j.Skipped, b, j.ErrorsTruncated, j.Attempts))
	if err != nil {
		return err
	}
	*j = *got
	return nil
}

// ErrNoTransaction tells that a savepoint needs a transaction.
var ErrNoTransaction = errors.New("store: a savepoint needs a transaction")

// Savepoint runs fn in a savepoint of the transaction of q. If fn returns an error,
// only the changes of fn roll back, and the transaction continues. q must run in a
// transaction (Store.Tx).
func (q *Q) Savepoint(ctx context.Context, fn func(q *Q) error) error {
	tx, ok := q.db.(pgx.Tx)
	if !ok {
		return ErrNoTransaction
	}
	return pgx.BeginFunc(ctx, tx, func(sp pgx.Tx) error { return fn(&Q{db: sp}) })
}
