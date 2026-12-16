// Package telemetry configures OpenTelemetry distributed tracing, metrics, and
// trace-correlated structured logging for the authorization server.
//
// Standards and specifications:
//   - OpenTelemetry Specification: Tracing & Metrics SDK
//     (https://opentelemetry.io/docs/specs/otel/)
//   - W3C Trace Context propagation
//     (https://www.w3.org/TR/trace-context/) via propagation.TraceContext
//   - OpenTelemetry Semantic Conventions v1.24.0
//     (https://opentelemetry.io/docs/specs/semconv/)
//   - Go log/slog structured logging (https://pkg.go.dev/log/slog)
//
// See ARCHITECTURE.md "Layers" for the observability boundary.
package telemetry

import (
	"context"
	"fmt"
	"log/slog"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/stdout/stdoutmetric"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"go.opentelemetry.io/otel/trace"
)

// Instrumentation holds the OpenTelemetry tracer facade and metric instruments
// shared across HTTP handlers and OAuth 2.0 services. Its methods are safe for
// concurrent use.
type Instrumentation struct {
	Tracer         Tracer
	tokenIssued    metric.Int64Counter
	requestLatency metric.Float64Histogram
}

// Tracer starts OpenTelemetry-compatible spans for service-layer operations,
// decoupling internal/oauth2/service from the concrete OpenTelemetry SDK.
type Tracer interface {
	Start(ctx context.Context, name string) (context.Context, Span)
}

// Span is a minimal span facade for service-layer instrumentation, mirroring
// the subset of [trace.Span] used to record status, attributes, and errors.
type Span interface {
	End()
	SetStatus(code codes.Code, description string)
	SetAttributes(attrs ...attribute.KeyValue)
	RecordError(err error)
}

// NopTracer is a [Tracer] implementation that discards all spans without
// allocating SDK state, suitable for unit tests and uninstrumented wiring.
type NopTracer struct{}

// Start implements [Tracer] by returning ctx unchanged and a no-op [Span].
func (NopTracer) Start(ctx context.Context, _ string) (context.Context, Span) {
	return ctx, nopSpan{}
}

type nopSpan struct{}

func (nopSpan) End()                                {}
func (nopSpan) SetStatus(codes.Code, string)        {}
func (nopSpan) SetAttributes(...attribute.KeyValue) {}
func (nopSpan) RecordError(error)                   {}

type otelTracer struct {
	t trace.Tracer
}

func (t otelTracer) Start(ctx context.Context, name string) (context.Context, Span) {
	ctx, span := t.t.Start(ctx, name)
	return ctx, otelSpan{span: span}
}

type otelSpan struct {
	span trace.Span
}

func (s otelSpan) End()                             { s.span.End() }
func (s otelSpan) SetStatus(c codes.Code, d string) { s.span.SetStatus(c, d) }
func (s otelSpan) SetAttributes(attrs ...attribute.KeyValue) {
	s.span.SetAttributes(attrs...)
}
func (s otelSpan) RecordError(err error) { s.span.RecordError(err) }

// Setup initializes OpenTelemetry stdout trace and metric exporters, registers
// global TracerProvider, MeterProvider, and W3C TraceContext propagation
// (https://www.w3.org/TR/trace-context/), and returns the wired
// [*Instrumentation] plus a shutdown function that flushes both providers.
func Setup(ctx context.Context, serviceName string) (*Instrumentation, func(context.Context) error, error) {
	res, err := resource.Merge(
		resource.Default(),
		resource.NewSchemaless(semconv.ServiceName(serviceName)),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("resource: %w", err)
	}

	traceExp, err := stdouttrace.New(stdouttrace.WithPrettyPrint())
	if err != nil {
		return nil, nil, fmt.Errorf("trace exporter: %w", err)
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(traceExp),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})

	metricExp, err := stdoutmetric.New()
	if err != nil {
		return nil, nil, fmt.Errorf("metric exporter: %w", err)
	}
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExp)),
		sdkmetric.WithResource(res),
	)
	otel.SetMeterProvider(mp)

	meter := mp.Meter(serviceName)
	tokenIssued, err := meter.Int64Counter("oauth2.tokens.issued",
		metric.WithDescription("Token issuance count by grant type and result"))
	if err != nil {
		return nil, nil, err
	}
	latency, err := meter.Float64Histogram("oauth2.request.duration_seconds",
		metric.WithDescription("HTTP handler latency"))
	if err != nil {
		return nil, nil, err
	}

	inst := &Instrumentation{
		Tracer:         otelTracer{t: tp.Tracer(serviceName)},
		tokenIssued:    tokenIssued,
		requestLatency: latency,
	}
	shutdown := func(ctx context.Context) error {
		var err1, err2 error
		if e := tp.Shutdown(ctx); e != nil {
			err1 = e
		}
		if e := mp.Shutdown(ctx); e != nil {
			err2 = e
		}
		if err1 != nil {
			return err1
		}
		return err2
	}
	return inst, shutdown, nil
}

// RecordTokenIssued increments the oauth2.tokens.issued counter with
// grant_type and result ("success" or "failure") attributes. Safe for
// concurrent use.
func (i *Instrumentation) RecordTokenIssued(ctx context.Context, grantType string, success bool) {
	result := "success"
	if !success {
		result = "failure"
	}
	i.tokenIssued.Add(ctx, 1,
		metric.WithAttributes(
			attribute.String("grant_type", grantType),
			attribute.String("result", result),
		),
	)
}

// RecordRequestLatency records an HTTP handler duration in seconds on the
// oauth2.request.duration_seconds histogram labeled by route. Safe for
// concurrent use.
func (i *Instrumentation) RecordRequestLatency(ctx context.Context, route string, seconds float64) {
	i.requestLatency.Record(ctx, seconds, metric.WithAttributes(attribute.String("route", route)))
}

// TraceHandler wraps a [slog.Handler] so that every log record emitted with an
// active OpenTelemetry span context automatically includes trace_id and
// span_id attributes for log-to-trace correlation
// (https://opentelemetry.io/docs/specs/otel/logs/).
func TraceHandler(base slog.Handler) slog.Handler {
	return &traceLogHandler{base: base}
}

type traceLogHandler struct {
	base slog.Handler
}

func (h *traceLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.base.Enabled(ctx, level)
}

func (h *traceLogHandler) Handle(ctx context.Context, r slog.Record) error {
	spanCtx := trace.SpanContextFromContext(ctx)
	if spanCtx.IsValid() {
		r.AddAttrs(
			slog.String("trace_id", spanCtx.TraceID().String()),
			slog.String("span_id", spanCtx.SpanID().String()),
		)
	}
	return h.base.Handle(ctx, r)
}

func (h *traceLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &traceLogHandler{base: h.base.WithAttrs(attrs)}
}

func (h *traceLogHandler) WithGroup(name string) slog.Handler {
	return &traceLogHandler{base: h.base.WithGroup(name)}
}
