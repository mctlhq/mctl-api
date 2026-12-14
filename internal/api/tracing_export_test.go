package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/go-chi/chi/v5"
	"github.com/mctlhq/mctl-api/internal/telemetry"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
)

// captureSink is an OTLP endpoint that appends every request body to sent. A
// body it cannot read completely is reported: the absence checks below prove
// nothing about a partial capture.
func captureSink(report func(format string, args ...any), mu *sync.Mutex, sent *bytes.Buffer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if _, err := io.Copy(sent, r.Body); err != nil {
			report("OTLP sink: incomplete export body: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}
}

func TestCaptureSinkReportsUnreadableBody(t *testing.T) {
	var (
		mu       sync.Mutex
		sent     bytes.Buffer
		reported bool
	)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/traces", iotest.ErrReader(errors.New("cut off")))
	captureSink(func(string, ...any) { reported = true }, &mu, &sent).ServeHTTP(w, req)
	if !reported || w.Code != http.StatusInternalServerError {
		t.Fatalf("read failure accepted: reported=%v status=%d", reported, w.Code)
	}
}

// Checks the bytes that actually leave the process: no client address, user
// agent, raw path, query, header, Host, method, tracestate, unlisted attribute
// or panic value in an exported span.
func TestExportedSpansCarryNoCallerData(t *testing.T) {
	var (
		mu   sync.Mutex
		sent bytes.Buffer
	)
	sink := httptest.NewServer(captureSink(t.Errorf, &mu, &sent))
	defer sink.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", sink.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_COMPRESSION", "")
	t.Setenv("OTEL_SDK_DISABLED", "")
	t.Setenv("OTEL_TRACES_SAMPLER", "")

	oldTP, oldProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	defer func() { otel.SetTracerProvider(oldTP); otel.SetTextMapPropagator(oldProp) }()
	res, err := telemetry.Setup(context.Background(), telemetry.Config{})
	if err != nil {
		t.Fatal(err)
	}

	r := chi.NewRouter()
	r.Use(tracingMiddleware())
	r.Get("/things/{id}", func(http.ResponseWriter, *http.Request) {})

	req := httptest.NewRequest(http.MethodGet, "/things/SENTINEL-path?q=SENTINEL-query", nil)
	req.RemoteAddr = "198.51.100.77:40123"
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	req.Header.Set("User-Agent", "SENTINEL-agent")
	req.Header.Set("Authorization", "Bearer SENTINEL-token")
	req.Header.Set("baggage", "k=SENTINEL-baggage")
	req.Header.Set("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
	req.Header.Set("tracestate", "vendor=SENTINEL-tracestate")
	req.Host = "SENTINEL-host"
	r.ServeHTTP(httptest.NewRecorder(), req)

	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("SENTINELMETHOD", "/things/1", nil))

	_, listed := telemetry.Tracer().Start(context.Background(), "listed")
	listed.SetAttributes(attribute.Int("bridge.claimed", 1), telemetry.ToolName("a-tool"),
		attribute.String("unlisted.attribute", "SENTINEL-unlisted"))
	listed.End()

	func() {
		defer func() { _ = recover() }()
		_, span := telemetry.Tracer().Start(context.Background(), "panicking")
		defer span.End()
		panic("SENTINEL-panic")
	}()

	if err := res.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	body := sent.String()
	for _, want := range []string{"GET /things/{id}", "HTTP request", "http.route", "http.response.status_code",
		"bridge.claimed", "mctl.tool.name", "panicking"} {
		if !bytes.Contains([]byte(body), []byte(want)) {
			t.Errorf("export is missing %q", want)
		}
	}
	for _, bad := range []string{"SENTINEL", "198.51.100.77", "203.0.113.99",
		"client.address", "network.peer.address", "network.peer.port", "user_agent.original", "url.path",
		"server.address", "server.port", "http.request.method_original", "unlisted.attribute"} {
		if bytes.Contains([]byte(body), []byte(bad)) {
			t.Errorf("export contains %q", bad)
		}
	}
}
