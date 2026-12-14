package telemetry

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
)

func startUnderUnsampledRemoteParent(t *testing.T) trace.SpanContext {
	t.Helper()
	oldTP, oldProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	t.Cleanup(func() { otel.SetTracerProvider(oldTP); otel.SetTextMapPropagator(oldProp) })
	res, err := Setup(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Shutdown(context.Background()) })
	tid, _ := trace.TraceIDFromHex("0af7651916cd43dd8448eb211c80319c")
	sid, _ := trace.SpanIDFromHex("b7ad6b7169203331")
	ctx := trace.ContextWithRemoteSpanContext(context.Background(),
		trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid, SpanID: sid, Remote: true}))
	_, span := Tracer().Start(ctx, "server")
	defer span.End()
	sc := span.SpanContext()
	if sc.TraceID() != tid {
		t.Fatalf("incoming trace id not continued: %s", sc.TraceID())
	}
	return sc
}

// A caller's "not sampled" flag must not suppress this service's spans.
func TestUnsampledRemoteParentIsStillSampled(t *testing.T) {
	t.Setenv("OTEL_TRACES_SAMPLER", "")
	if !startUnderUnsampledRemoteParent(t).IsSampled() {
		t.Fatal("caller's unsampled traceparent suppressed the span")
	}
}

// The operator's OTEL_TRACES_SAMPLER must win over the built-in default. A root
// span is used so that only the sampler choice decides the outcome.
func TestSamplerEnvIsHonoured(t *testing.T) {
	t.Setenv("OTEL_TRACES_SAMPLER", "always_off")
	oldTP, oldProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	t.Cleanup(func() { otel.SetTracerProvider(oldTP); otel.SetTextMapPropagator(oldProp) })
	res, err := Setup(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Shutdown(context.Background()) })
	_, span := Tracer().Start(context.Background(), "root")
	defer span.End()
	if span.SpanContext().IsSampled() {
		t.Fatal("OTEL_TRACES_SAMPLER=always_off ignored")
	}
}
