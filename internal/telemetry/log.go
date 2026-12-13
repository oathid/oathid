package telemetry

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"regexp"

	"go.opentelemetry.io/otel/trace"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/tenant"
)

// NewLogHandler returns the log handler of OathID: JSON lines on w. Each record
// with a context gets trace_id, span_id and tenant_id. The handler redacts personal
// data and secrets in the message and in each string attribute.
func NewLogHandler(w io.Writer, level slog.Leveler) slog.Handler {
	return NewRedactHandler(NewContextHandler(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})))
}

// ---- Context attributes

// contextHandler adds the trace and tenant attributes of the record context.
type contextHandler struct {
	next slog.Handler
}

// NewContextHandler returns a handler that adds trace_id and span_id (from the
// OpenTelemetry span context, else from httpx.TraceID) and tenant_id (from
// tenant.FromContext) to each record that has a context.
func NewContextHandler(next slog.Handler) slog.Handler { return contextHandler{next: next} }

func (h contextHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

func (h contextHandler) Handle(ctx context.Context, r slog.Record) error {
	if ctx == nil {
		return h.next.Handle(ctx, r)
	}
	hasTrace := false
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "trace_id" {
			hasTrace = true
			return false
		}
		return true
	})
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		if !hasTrace {
			r.AddAttrs(slog.String("trace_id", sc.TraceID().String()))
		}
		r.AddAttrs(slog.String("span_id", sc.SpanID().String()))
	} else if tid := httpx.TraceID(ctx); tid != "" && !hasTrace {
		r.AddAttrs(slog.String("trace_id", tid))
	}
	if t := tenant.FromContext(ctx); t != nil {
		r.AddAttrs(slog.String("tenant_id", t.ID))
	}
	return h.next.Handle(ctx, r)
}

func (h contextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return contextHandler{next: h.next.WithAttrs(attrs)}
}

func (h contextHandler) WithGroup(name string) slog.Handler {
	return contextHandler{next: h.next.WithGroup(name)}
}

// ---- Redaction

// Redacted replaces each value that the redaction removes.
const Redacted = "[redacted]"

var (
	reEmail = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`)
	reJWT   = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]*`)
	// The secret prefixes: admin API keys, client secrets and webhook secrets.
	reSecret = regexp.MustCompile(`\b(oak|cs|whsec)_[A-Za-z0-9_\-]*`)
	// A one-time code: a word of exactly 6 digits.
	reCode = regexp.MustCompile(`\b[0-9]{6}\b`)
)

// RedactString replaces email addresses, JWTs, secrets that start with oak_, cs_ or
// whsec_, and 6-digit codes with [redacted]. IDs such as ten_..., flw_... and
// idn_... and trace IDs stay.
func RedactString(s string) string {
	for _, re := range []*regexp.Regexp{reJWT, reEmail, reSecret, reCode} {
		s = re.ReplaceAllString(s, Redacted)
	}
	return s
}

// redactHandler applies RedactString to the message and to each attribute.
type redactHandler struct {
	next slog.Handler
}

// NewRedactHandler returns a handler that redacts the message, each string
// attribute, each error and each string in nested groups before next gets the
// record.
func NewRedactHandler(next slog.Handler) slog.Handler { return redactHandler{next: next} }

func (h redactHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

func (h redactHandler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, RedactString(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(redactAttr(a))
		return true
	})
	return h.next.Handle(ctx, out)
}

func (h redactHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	red := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		red[i] = redactAttr(a)
	}
	return redactHandler{next: h.next.WithAttrs(red)}
}

func (h redactHandler) WithGroup(name string) slog.Handler {
	return redactHandler{next: h.next.WithGroup(name)}
}

func redactAttr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, RedactString(v.String()))
	case slog.KindGroup:
		group := v.Group()
		red := make([]slog.Attr, len(group))
		for i, g := range group {
			red[i] = redactAttr(g)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(red...)}
	case slog.KindAny:
		switch x := v.Any().(type) {
		case error:
			return slog.String(a.Key, RedactString(x.Error()))
		case fmt.Stringer:
			return slog.String(a.Key, RedactString(x.String()))
		case []string:
			red := make([]string, len(x))
			for i, s := range x {
				red[i] = RedactString(s)
			}
			return slog.Any(a.Key, red)
		}
	}
	return slog.Attr{Key: a.Key, Value: v}
}
