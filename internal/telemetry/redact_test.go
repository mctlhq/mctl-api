package telemetry

import (
	"context"
	"errors"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// Span attributes are not the only free text on a span: a sentinel is recorded
// through every other route and none may reach the wrapped exporter.
func TestRedactingExporterCoversEveryRoute(t *testing.T) {
	const sentinel = "SENTINEL"
	mem := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(redactingExporter{mem}))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	state, err := trace.ParseTraceState("vendor=" + sentinel)
	if err != nil {
		t.Fatal(err)
	}
	linked := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2}, TraceState: state,
	})
	_, span := tp.Tracer("t").Start(context.Background(), "op", trace.WithLinks(trace.Link{
		SpanContext: linked,
		Attributes: []attribute.KeyValue{
			attribute.String("unlisted.link", sentinel), ToolName("a-tool"),
		},
	}))
	span.AddEvent(sentinel+"-event-name", trace.WithAttributes(attribute.String("unlisted.event", sentinel)))
	span.RecordError(errors.New(sentinel + "-error"))
	span.SetStatus(codes.Error, sentinel+"-status")
	span.End()

	spans := mem.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("exported %d spans", len(spans))
	}
	got := spans[0]
	if len(got.Events) != 0 {
		t.Errorf("events exported: %+v", got.Events)
	}
	if got.Status.Code != codes.Error || got.Status.Description != "" {
		t.Errorf("status = %+v, want the code without a description", got.Status)
	}
	if len(got.Links) != 1 {
		t.Fatalf("exported %d links", len(got.Links))
	}
	link := got.Links[0]
	if link.SpanContext.TraceID() != linked.TraceID() || link.SpanContext.SpanID() != linked.SpanID() {
		t.Errorf("link target changed: %v", link.SpanContext)
	}
	if ts := link.SpanContext.TraceState().String(); ts != "" {
		t.Errorf("link tracestate exported: %q", ts)
	}
	if len(link.Attributes) != 1 || link.Attributes[0] != ToolName("a-tool") {
		t.Errorf("link attributes = %v, want only the listed one", link.Attributes)
	}
}
