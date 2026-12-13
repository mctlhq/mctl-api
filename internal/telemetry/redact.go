package telemetry

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// exportedKeys are the only span attribute keys that leave the process. It is
// an allowlist because instrumentation libraries (otelhttp) add attributes on
// their own that carry caller data (address, user agent, raw path, Host
// header, unknown method), and an upgrade can add more. An attribute added to
// a span in this module must be listed here (or in AllowedKeys) to be exported.
var exportedKeys = func() map[attribute.Key]bool {
	keys := map[attribute.Key]bool{
		"http.request.method":       true,
		"http.route":                true,
		"http.response.status_code": true,
		"http.request.body.size":    true,
		"http.response.body.size":   true,
		"url.scheme":                true,
		"network.protocol.version":  true,
		"bridge.claimed":            true,
	}
	for _, k := range AllowedKeys() {
		keys[attribute.Key(k)] = true
	}
	return keys
}()

// redactingExporter removes all other attributes from every span before export.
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
		if exportedKeys[a.Key] {
			out = append(out, a)
		}
	}
	return out
}
