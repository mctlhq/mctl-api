package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mctlhq/mctl-api/internal/telemetry"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
)

// Baggage and tracestate sent by a caller must not be re-sent on outbound calls
// (loopback REST, mctl-support): it is arbitrary caller-controlled data. Runs with the
// propagator telemetry.Setup installs, behind otelhttp as in the router.
func TestCallerBaggageAndTracestateAreNotForwarded(t *testing.T) {
	oldTP, oldProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	defer func() { otel.SetTracerProvider(oldTP); otel.SetTextMapPropagator(oldProp) }()
	for _, k := range []string{"OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_SDK_DISABLED", "OTEL_TRACES_SAMPLER"} {
		t.Setenv(k, "")
	}
	res, err := telemetry.Setup(context.Background(), telemetry.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Shutdown(context.Background()) }()

	var out http.Header
	tr := tracingTransport{base: rtFunc(func(r *http.Request) (*http.Response, error) {
		out = r.Header.Clone()
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})}
	h := otelhttp.NewHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://localhost/x", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Error(err)
			return
		}
		_ = resp.Body.Close()
	}), "in")

	in := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	in.Header.Set("traceparent", "00-"+httpTID+"-00f067aa0ba902b7-01")
	in.Header.Set("baggage", "injected=SENTINEL")
	in.Header.Set("tracestate", "vendor=SENTINEL")
	h.ServeHTTP(httptest.NewRecorder(), in)

	if got := out.Get("baggage"); got != "" {
		t.Fatalf("caller baggage forwarded: %q", got)
	}
	if got := out.Get("tracestate"); got != "" {
		t.Fatalf("caller tracestate forwarded: %q", got)
	}
	if got := out.Get("traceparent"); len(got) < 35 || got[3:35] != httpTID {
		t.Fatalf("trace context not propagated: %q", got)
	}
}

// The _meta carrier is caller input too: its tracestate must not reach spans.
func TestMetaTracestateIsIgnored(t *testing.T) {
	var req mcplib.CallToolRequest
	req.Params.Meta = &mcplib.Meta{AdditionalFields: map[string]any{
		"traceparent": "00-" + httpTID + "-00f067aa0ba902b7-01",
		"tracestate":  "vendor=SENTINEL",
	}}
	sc, ok := metaSpanContext(req)
	if !ok || sc.TraceID().String() != httpTID {
		t.Fatalf("_meta traceparent not used: %v %s", ok, sc.TraceID())
	}
	if got := sc.TraceState().String(); got != "" {
		t.Fatalf("_meta tracestate kept: %q", got)
	}
}
