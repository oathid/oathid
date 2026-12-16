package hooks

import (
	"net/http"
	"strconv"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/oathid/oathid/internal/outbound"
)

// OutboundClient returns the HTTP client for hooks and webhooks. Its dialer applies
// the outbound rule of the policy (package outbound) after the DNS lookup. It does
// not follow redirects: a redirect is a failure of the call. Each request gets a
// client span and the traceparent header.
func OutboundClient(policy *outbound.Policy, timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = policy.Dialer(0).DialContext
	// A proxy would receive the connection in place of the destination. Then the
	// dialer cannot examine the address of the destination.
	tr.Proxy = nil
	return &http.Client{
		Timeout:   timeout,
		Transport: tracingTransport{next: tr},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

const tracerName = "github.com/oathid/oathid/internal/hooks"

// tracingTransport makes a client span for each outbound request and sends the
// traceparent header of the span. The span has the method, the host and the
// status. It does not have the path or the query of the URL, because a webhook URL
// can contain a secret.
type tracingTransport struct {
	next http.RoundTripper
}

func (t tracingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, span := otel.Tracer(tracerName).Start(req.Context(), "HTTP "+req.Method,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("http.request.method", req.Method),
			attribute.String("server.address", req.URL.Hostname()),
		))
	defer span.End()
	// RoundTrip must not change the request of the caller: use a copy.
	req = req.Clone(ctx)
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))
	if req.Header.Get("traceparent") == "" {
		// No global propagator: send the W3C trace context.
		propagation.TraceContext{}.Inject(ctx, propagation.HeaderCarrier(req.Header))
	}
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		span.SetStatus(codes.Error, "request failed")
		return nil, err
	}
	span.SetAttributes(attribute.Int("http.response.status_code", resp.StatusCode))
	if resp.StatusCode >= 500 {
		span.SetStatus(codes.Error, strconv.Itoa(resp.StatusCode))
	}
	return resp, nil
}
