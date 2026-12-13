package telemetry

import (
	"context"
	"errors"
	"log/slog"
	"os"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// ServiceName is the default service name of the traces. OTEL_SERVICE_NAME
// replaces it.
const ServiceName = "oathid"

// Setup installs the W3C trace context and baggage propagators and an SDK tracer
// provider, thus each span has valid IDs for the logs. If OTEL_EXPORTER_OTLP_ENDPOINT
// or OTEL_EXPORTER_OTLP_TRACES_ENDPOINT is set, it also exports the spans with OTLP
// over HTTP. The exporter reads the standard OTEL_EXPORTER_OTLP_* variables and the
// sampler reads OTEL_TRACES_SAMPLER. Call shutdown at the end of the process: it
// sends the spans that wait in the batch.
func Setup(ctx context.Context, version string) (shutdown func(context.Context) error, err error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		slog.Warn("opentelemetry", "err", err)
	}))

	res, err := resource.New(ctx,
		resource.WithAttributes(
			attribute.String("service.name", ServiceName),
			attribute.String("service.version", version),
		),
		resource.WithTelemetrySDK(),
		resource.WithFromEnv(),
	)
	if err != nil && res == nil {
		return nil, err
	}
	if err != nil {
		// A partial resource is usable. Log the problem and continue.
		slog.WarnContext(ctx, "opentelemetry resource", "err", err)
	}

	opts := []sdktrace.TracerProviderOption{sdktrace.WithResource(res)}
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") != "" {
		exp, err := otlptracehttp.New(ctx)
		if err != nil {
			return nil, errors.Join(errors.New("make the OTLP trace exporter"), err)
		}
		opts = append(opts, sdktrace.WithBatcher(exp))
		slog.InfoContext(ctx, "trace export enabled", "protocol", "otlp/http")
	}
	tp := sdktrace.NewTracerProvider(opts...)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, nil
}
