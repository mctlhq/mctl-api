package telemetry

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// droppedKeys are attributes that instrumentation libraries (otelhttp) add on
// their own and that must not leave the process: they identify the caller
// (address, user agent) or repeat ids and arbitrary caller text (raw path).
// The route pattern stays available as http.route and the span name.
var droppedKeys = map[attribute.Key]bool{
	"client.address":       true,
	"network.peer.address": true,
	"network.peer.port":    true,
	"user_agent.original":  true,
	"url.path":             true,
}

// redactingExporter removes droppedKeys from every span before export.
type redactingExporter struct{ sdktrace.SpanExporter }

func (e redactingExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	out := make([]sdktrace.ReadOnlySpan, len(spans))
	for i, s := range spans {
		out[i] = redactedSpan{s}
	}
	return e.SpanExporter.ExportSpans(ctx, out)
}

type redactedSpan struct{ sdktrace.ReadOnlySpan }

func (s redactedSpan) Attributes() []attribute.KeyValue {
	in := s.ReadOnlySpan.Attributes()
	out := make([]attribute.KeyValue, 0, len(in))
	for _, a := range in {
		if !droppedKeys[a.Key] {
			out = append(out, a)
		}
	}
	return out
}
