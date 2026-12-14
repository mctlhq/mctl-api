package telemetry

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// exportedKeys are the only span and link attribute keys that leave the process. It is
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

// redactingExporter removes caller-reachable data from every span before
// export: unlisted span and link attributes, link tracestate, status
// descriptions and all events. Events are dropped whole because their names are
// free text too and nothing here relies on them (RecordError puts the error
// message into one).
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
	return allowed(s.ReadOnlySpan.Attributes())
}

func (s redactedSpan) Events() []sdktrace.Event { return nil }

func (s redactedSpan) Links() []sdktrace.Link {
	in := s.ReadOnlySpan.Links()
	out := make([]sdktrace.Link, len(in))
	for i, l := range in {
		l.SpanContext = l.SpanContext.WithTraceState(trace.TraceState{})
		l.Attributes = allowed(l.Attributes)
		out[i] = l
	}
	return out
}

func (s redactedSpan) Status() sdktrace.Status {
	return sdktrace.Status{Code: s.ReadOnlySpan.Status().Code}
}

// allowed returns a copy of in holding only the exportedKeys attributes.
func allowed(in []attribute.KeyValue) []attribute.KeyValue {
	out := make([]attribute.KeyValue, 0, len(in))
	for _, a := range in {
		if exportedKeys[a.Key] {
			out = append(out, a)
		}
	}
	return out
}
