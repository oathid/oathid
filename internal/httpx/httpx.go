package httpx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strings"
)

type ctxKey int

const traceKey ctxKey = 1

// TraceID returns the trace ID of the request context.
func TraceID(ctx context.Context) string {
	v, _ := ctx.Value(traceKey).(string)
	return v
}

// WithTraceID returns a context with the trace ID.
func WithTraceID(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, traceKey, traceID)
}

// Trace accepts the W3C traceparent header, or makes a new trace ID. It returns the
// traceparent header in the response.
func Trace(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		traceID, parent := parseTraceparent(r.Header.Get("traceparent"))
		if traceID == "" {
			traceID = randHex(16)
		}
		_ = parent
		w.Header().Set("traceparent", "00-"+traceID+"-"+randHex(8)+"-01")
		next.ServeHTTP(w, r.WithContext(WithTraceID(r.Context(), traceID)))
	})
}

func parseTraceparent(v string) (traceID, parentID string) {
	parts := strings.Split(strings.TrimSpace(v), "-")
	if len(parts) != 4 || len(parts[1]) != 32 || len(parts[2]) != 16 {
		return "", ""
	}
	if _, err := hex.DecodeString(parts[1]); err != nil || parts[1] == strings.Repeat("0", 32) {
		return "", ""
	}
	return parts[1], parts[2]
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Recover changes a panic into an internal_error problem.
func Recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				slog.ErrorContext(r.Context(), "panic", "value", v, "path", r.URL.Path)
				WriteProblem(w, r, errors.New("panic"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// WriteJSON writes v as JSON with the status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// MaxBody is the maximum size of a JSON request body.
const MaxBody = 1 << 20

// DecodeJSON reads a JSON body into v. It accepts application/json and
// application/merge-patch+json.
func DecodeJSON(r *http.Request, v any) error {
	ct := r.Header.Get("Content-Type")
	if ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil || (mt != "application/json" && mt != "application/merge-patch+json") {
			return E(ErrUnsupportedMediaType, "use application/json")
		}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		return E(ErrInvalidRequest, "cannot read the body")
	}
	if len(body) > MaxBody {
		return E(ErrInvalidRequest, "the body is too large")
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return E(ErrInvalidRequest, "the body is empty")
	}
	if err := json.Unmarshal(body, v); err != nil {
		return E(ErrInvalidRequest, "the body is not valid JSON: %v", err)
	}
	return nil
}

// ClientIP returns the address of the client. If the peer is a proxy on a loopback
// or private address, it reads X-Forwarded-For from the right and returns the first
// address that is not loopback or private: the proxy appends the real address, and a
// client can only add addresses on the left. If all addresses are loopback or
// private, it returns the leftmost address. Else it returns the peer address.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(host)
	if peer == nil {
		return host
	}
	if !internal(peer) {
		return peer.String()
	}
	var hops []net.IP
	for _, v := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(v, ",") {
			if ip := net.ParseIP(strings.TrimSpace(part)); ip != nil {
				hops = append(hops, ip)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		if !internal(hops[i]) {
			return hops[i].String()
		}
	}
	if len(hops) > 0 {
		return hops[0].String()
	}
	return peer.String()
}

func internal(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

// NotFound writes the not_found problem.
func NotFound(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, E(ErrNotFound, ""))
}

// MethodNotAllowed writes the method_not_allowed problem.
func MethodNotAllowed(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, E(ErrMethodNotAllowed, ""))
}
