package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mctlhq/mctl-api/internal/telemetry"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
)

// Baggage sent by a caller must not be re-sent on outbound calls (loopback
// REST, mctl-support): it is arbitrary caller-controlled data. Runs with the
// propagator telemetry.Setup installs, behind otelhttp as in the router.
func TestCallerBaggageIsNotForwarded(t *testing.T) {
	oldTP, oldProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	defer func() { otel.SetTracerProvider(oldTP); otel.SetTextMapPropagator(oldProp) }()
	res, err := telemetry.Setup(context.Background(), telemetry.Config{Getenv: func(string) string { return "" }})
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
	h.ServeHTTP(httptest.NewRecorder(), in)

	if got := out.Get("baggage"); got != "" {
		t.Fatalf("caller baggage forwarded: %q", got)
	}
	if got := out.Get("traceparent"); len(got) < 35 || got[3:35] != httpTID {
		t.Fatalf("trace context not propagated: %q", got)
	}
}
