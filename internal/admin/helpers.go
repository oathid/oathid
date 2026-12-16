package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/store"
)

// ---- Errors

// mapErr changes store errors into problems.
func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return httpx.E(httpx.ErrNotFound, "the resource does not exist")
	case errors.Is(err, store.ErrDuplicate):
		return httpx.E(httpx.ErrConflict, "a resource with the same unique value exists")
	case errors.Is(err, store.ErrVersion):
		return httpx.E(httpx.ErrPreconditionFailed, "the resource changed")
	}
	var he *store.HostError
	if errors.As(err, &he) {
		return httpx.Invalid(httpx.FieldError{Pointer: "/" + he.Field, Code: he.Code, Detail: he.Detail})
	}
	return err
}

func fail(w http.ResponseWriter, r *http.Request, err error) {
	httpx.WriteProblem(w, r, mapErrFor(r.Context(), err))
}

// mapErrFor does mapErr. For a host error with the code taken, the detail names the
// tenant that holds the host, but only if the key of the request has the role owner:
// only the owner can change a domain or an issuer, and the owner can list all
// tenants. For each other role, the detail does not name a tenant.
func mapErrFor(ctx context.Context, err error) error {
	var he *store.HostError
	if errors.As(err, &he) && he.Holder != "" {
		if k := apiKeyFrom(ctx); k != nil && k.Role == RoleOwner {
			return httpx.Invalid(httpx.FieldError{Pointer: "/" + he.Field, Code: he.Code,
				Detail: he.Detail + ". The ID of that tenant is " + he.Holder})
		}
	}
	return mapErr(err)
}

// fieldErrs collects the field errors of a validation.
type fieldErrs []httpx.FieldError

func (e *fieldErrs) add(pointer, code, detail string) {
	*e = append(*e, httpx.FieldError{Pointer: pointer, Code: code, Detail: detail})
}

func (e fieldErrs) err() error {
	if len(e) == 0 {
		return nil
	}
	return httpx.Invalid(e...)
}

// ---- ETags

func etag(version int) string { return `"v` + strconv.Itoa(version) + `"` }

func writeTagged(w http.ResponseWriter, status, version int, body any) {
	w.Header().Set("ETag", etag(version))
	httpx.WriteJSON(w, status, body)
}

// ifMatch returns the If-Match header, or the precondition_required error.
func ifMatch(r *http.Request) (string, error) {
	v := strings.TrimSpace(r.Header.Get("If-Match"))
	if v == "" {
		return "", httpx.E(httpx.ErrPreconditionRequired, "send the ETag of the resource in the If-Match header")
	}
	return v, nil
}

// checkMatch returns precondition_failed if no ETag of the header is the ETag of
// the version.
func checkMatch(header string, version int) error {
	want := etag(version)
	for _, p := range strings.Split(header, ",") {
		if strings.TrimSpace(p) == want {
			return nil
		}
	}
	return httpx.E(httpx.ErrPreconditionFailed, "the resource changed: read it again")
}

// ---- Lists

type listBody struct {
	Data       any     `json:"data"`
	NextCursor *string `json:"next_cursor"`
}

func listOf[T any](items []T, next string) listBody {
	if items == nil {
		items = []T{}
	}
	b := listBody{Data: items}
	if next != "" {
		b.NextCursor = &next
	}
	return b
}

const maxCursorLen = 200

// page reads the limit and the cursor of a list request.
func page(r *http.Request) (store.Page, error) {
	q := r.URL.Query()
	p := store.Page{Limit: 50, Cursor: q.Get("cursor")}
	if len(p.Cursor) > maxCursorLen {
		return p, httpx.Invalid(httpx.FieldError{Pointer: "/cursor", Code: "invalid", Detail: "the query parameter cursor is not valid"})
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			return p, httpx.Invalid(httpx.FieldError{Pointer: "/limit", Code: "out_of_range",
				Detail: "the query parameter limit must be an integer from 1 to 200"})
		}
		p.Limit = n
	}
	return p, nil
}

// ---- Bodies

// readObject reads a JSON object body.
func readObject(r *http.Request) (json.RawMessage, error) {
	var raw json.RawMessage
	if err := httpx.DecodeJSON(r, &raw); err != nil {
		return nil, err
	}
	if t := bytes.TrimSpace(raw); len(t) == 0 || t[0] != '{' {
		return nil, httpx.Invalid(httpx.FieldError{Pointer: "", Code: "invalid_type", Detail: "the body must be a JSON object"})
	}
	return raw, nil
}

// decodeInto decodes raw into v. A value of an incorrect type gives a
// validation_failed error with the pointer of the field.
func decodeInto(raw json.RawMessage, v any) error {
	if err := json.Unmarshal(raw, v); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) {
			ptr := ""
			if te.Field != "" {
				ptr = "/" + strings.ReplaceAll(te.Field, ".", "/")
			}
			return httpx.Invalid(httpx.FieldError{Pointer: ptr, Code: "invalid_type", Detail: "the value has an incorrect JSON type"})
		}
		return httpx.E(httpx.ErrInvalidRequest, "the body is not valid JSON")
	}
	return nil
}

// mergePatch applies a JSON Merge Patch (RFC 7396) to the target document.
func mergePatch(target any, patch json.RawMessage) (json.RawMessage, error) {
	tb, err := json.Marshal(target)
	if err != nil {
		return nil, err
	}
	var t, p any
	if err := unmarshalNumber(tb, &t); err != nil {
		return nil, err
	}
	if err := unmarshalNumber(patch, &p); err != nil {
		return nil, httpx.E(httpx.ErrInvalidRequest, "the body is not valid JSON")
	}
	return json.Marshal(merge(t, p))
}

func unmarshalNumber(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}

func merge(target, patch any) any {
	pm, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	tm, ok := target.(map[string]any)
	if !ok {
		tm = map[string]any{}
	}
	for k, v := range pm {
		if v == nil {
			delete(tm, k)
			continue
		}
		tm[k] = merge(tm[k], v)
	}
	return tm
}

// ---- Values

// absURL tells if s is an absolute URL without a fragment. If web is true, the
// scheme must be http or https.
func absURL(s string, web bool) bool {
	u, err := url.Parse(s)
	if err != nil || !u.IsAbs() || u.Fragment != "" || strings.Contains(s, "#") {
		return false
	}
	if web || u.Scheme == "http" || u.Scheme == "https" {
		return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
	}
	return true
}

// isOrigin tells if s is an origin: scheme, host and optional port.
func isOrigin(s string) bool {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	return (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == "" && u.User == nil && !strings.Contains(s, "#")
}

func nz(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func utc(t time.Time) time.Time { return t.UTC() }

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// ---- Idempotency

// maxIdempotencyKey is the maximum length of an Idempotency-Key header.
const maxIdempotencyKey = 255

// idempotencyTouch is the interval of the updates of the marker of a streamed request.
// A marker that is more than one minute old is free for a new claim
// (store.ClaimIdempotent), and the upload of a large body can take more time.
var idempotencyTouch = 20 * time.Second

// idempotent returns the stored response again for a repeated Idempotency-Key. The
// scope of a key is the API key, the method and the path. A repeated key with a
// different body gets idempotency_key_reused. A repeated key while the first request
// is in progress gets conflict. Only 2xx responses are stored. The stored body is
// encrypted with the master key, because it can hold a secret.
func (a *API) idempotent(next http.Handler) http.Handler { return a.idempotency(next, 0) }

// idempotentStream is idempotent for a body that the handler reads as a stream, with
// a maximum of limit bytes. The middleware does not keep the body in memory. It
// calculates the hash of the body while the handler reads it. Thus the claim of the
// key has no hash, and a repeated key while the first request is in progress gets
// conflict for each body. For a repeated key after the first response, the
// middleware reads the body to calculate its hash. A body that is larger than limit
// gets payload_too_large.
func (a *API) idempotentStream(limit int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler { return a.idempotency(next, limit) }
}

// idempotency is idempotent, or idempotentStream if stream is more than 0.
func (a *API) idempotency(next http.Handler, stream int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if key == "" {
			next.ServeHTTP(w, r)
			return
		}
		if len(key) > maxIdempotencyKey {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "the Idempotency-Key header is too long"))
			return
		}
		// sum is the hash of the body. For a streamed body, the claim has an empty
		// hash, and the stored response gets the hash.
		sum := []byte{}
		if stream == 0 {
			body, err := io.ReadAll(io.LimitReader(r.Body, httpx.MaxBody+1))
			if err != nil {
				httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "cannot read the body"))
				return
			}
			if len(body) > httpx.MaxBody {
				httpx.WriteProblem(w, r, httpx.E(httpx.ErrInvalidRequest, "the body is too large"))
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			s := sha256.Sum256(body)
			sum = s[:]
		}
		scope := apiKeyFrom(r.Context()).ID + " " + r.Method + " " + r.URL.Path
		aad := "idempotency:" + scope + "\x00" + key
		ctx := r.Context()
		q := a.d.Store.Q()

		claimed := false
		var err error
		for attempt := 0; attempt < 2 && !claimed; attempt++ {
			if claimed, err = q.ClaimIdempotent(ctx, scope, key, sum); err != nil {
				httpx.WriteProblem(w, r, err)
				return
			}
			if claimed {
				break
			}
			stored, err := q.GetIdempotent(ctx, scope, key)
			if errors.Is(err, store.ErrNotFound) {
				// The first request released the key: claim it again.
				continue
			}
			if err != nil {
				httpx.WriteProblem(w, r, err)
				return
			}
			if stream > 0 {
				if stored.Status == 0 {
					httpx.WriteProblem(w, r, httpx.E(httpx.ErrConflict, "a request with this idempotency key is in progress"))
					return
				}
				if sum, err = streamHash(w, r.Body, stream); err != nil {
					httpx.WriteProblem(w, r, err)
					return
				}
			}
			if !bytes.Equal(stored.RequestHash, sum) {
				httpx.WriteProblem(w, r, httpx.E(httpx.ErrIdempotencyKeyReused, ""))
				return
			}
			if stored.Status == 0 {
				httpx.WriteProblem(w, r, httpx.E(httpx.ErrConflict, "a request with this idempotency key is in progress"))
				return
			}
			a.replay(w, r, stored, aad)
			return
		}
		if !claimed {
			httpx.WriteProblem(w, r, httpx.E(httpx.ErrConflict, "a request with this idempotency key is in progress"))
			return
		}

		bg := context.WithoutCancel(ctx)
		finished := false
		defer func() {
			if !finished {
				if err := q.ReleaseIdempotent(bg, scope, key); err != nil {
					slog.WarnContext(ctx, "release the idempotency key", "err", err)
				}
			}
		}()
		var hasher hash.Hash
		stop := make(chan struct{})
		var touching sync.WaitGroup
		if stream > 0 {
			hasher = sha256.New()
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.TeeReader(r.Body, hasher), r.Body}
			touching.Add(1)
			go func() {
				defer touching.Done()
				t := time.NewTicker(idempotencyTouch)
				defer t.Stop()
				for {
					select {
					case <-stop:
						return
					case <-t.C:
						if err := q.TouchIdempotent(bg, scope, key); err != nil {
							slog.WarnContext(ctx, "update the idempotency key", "err", err)
						}
					}
				}
			}()
		}
		rec := &recorder{header: http.Header{}}
		next.ServeHTTP(rec, r)
		close(stop)
		touching.Wait()
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		if rec.status >= 200 && rec.status < 300 {
			if hasher != nil {
				// The handler read the full body. The hash includes a rest that it
				// did not read, with the limit.
				_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, stream+1))
				sum = hasher.Sum(nil)
			}
			headers := map[string]string{}
			for _, name := range []string{"Content-Type", "ETag", "Location"} {
				if v := rec.header.Get(name); v != "" {
					headers[name] = v
				}
			}
			hb, _ := json.Marshal(headers)
			if err := q.FinishIdempotent(bg, &store.IdempotentResponse{
				Scope: scope, Key: key, RequestHash: sum, Status: rec.status, Headers: hb,
				Body: a.d.Keys.MasterKey().Seal(rec.body.Bytes(), aad),
			}); err != nil {
				slog.WarnContext(ctx, "store the idempotent response", "err", err)
			} else {
				finished = true
			}
		}
		for name, vs := range rec.header {
			w.Header()[name] = vs
		}
		w.WriteHeader(rec.status)
		_, _ = w.Write(rec.body.Bytes())
	})
}

// streamHash reads a body of a maximum of limit bytes and returns its SHA-256 hash. It
// does not keep the body in memory. A larger body gives payload_too_large.
func streamHash(w http.ResponseWriter, body io.Reader, limit int64) ([]byte, error) {
	h := sha256.New()
	if _, err := io.Copy(h, http.MaxBytesReader(w, io.NopCloser(body), limit)); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, httpx.E(httpx.ErrPayloadTooLarge, "the body is larger than the maximum of the endpoint")
		}
		return nil, httpx.E(httpx.ErrInvalidRequest, "cannot read the body")
	}
	return h.Sum(nil), nil
}

// replay writes a stored response again.
func (a *API) replay(w http.ResponseWriter, r *http.Request, stored *store.IdempotentResponse, aad string) {
	plain, err := a.d.Keys.MasterKey().Open(stored.Body, aad)
	if err != nil {
		httpx.WriteProblem(w, r, err)
		return
	}
	var headers map[string]string
	_ = json.Unmarshal(stored.Headers, &headers)
	for name, v := range headers {
		w.Header().Set(name, v)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(stored.Status)
	_, _ = w.Write(plain)
}

// recorder keeps a response in memory.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(b)
}
