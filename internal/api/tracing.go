package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// tracingMiddleware starts a server span per request, continuing an incoming
// W3C traceparent. Probe and metrics paths and the long-lived GET /mcp listen stream are filtered out; headers and
// bodies are never captured. The span is renamed to the chi route pattern once
// routing has happened, so path parameters do not explode cardinality. The
// caller data otelhttp records (client address, user agent, raw path, Host) is
// removed before export (telemetry.redactingExporter).
func tracingMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		renamed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r)
			if rc := chi.RouteContext(r.Context()); rc != nil {
				if p := rc.RoutePattern(); p != "" {
					span := trace.SpanFromContext(r.Context())
					span.SetName(spanMethod(r.Method) + " " + p)
					span.SetAttributes(attribute.String("http.route", p))
				}
			}
		})
		return otelhttp.NewHandler(renamed, "http.server",
			otelhttp.WithFilter(func(r *http.Request) bool {
				switch r.URL.Path {
				case "/healthz", "/readyz", "/metrics":
					return false
				case "/mcp":
					// The MCP listen stream stays open for the life of the
					// connection; a span would never end. POST /mcp is traced.
					if r.Method == http.MethodGet {
						return false
					}
				}
				return true
			}),
			otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
				// otelhttp re-invokes the formatter after the handler when
				// r.Pattern is set; keep the route pattern in that case.
				if r.Pattern != "" {
					return spanMethod(r.Method) + " " + r.Pattern
				}
				return spanMethod(r.Method) + " request"
			}),
		)
	}
}

// spanMethod keeps a caller-invented HTTP method out of span names.
func spanMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return m
	}
	return "HTTP"
}
