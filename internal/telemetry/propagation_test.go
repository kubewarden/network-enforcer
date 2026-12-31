package telemetry

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/baggage"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

type propagationTestKey struct{}

func TestTraceCarrierRoundTrip(t *testing.T) {
	t.Parallel()
	state, err := trace.ParseTraceState("vendor=example")
	require.NoError(t, err)
	tid, err := trace.TraceIDFromHex("12345678901234567890123456789012")
	require.NoError(t, err)
	sid, err := trace.SpanIDFromHex("1234567890123456")
	require.NoError(t, err)
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: tid, SpanID: sid, TraceFlags: trace.FlagsSampled, TraceState: state,
	})
	bag, err := baggage.Parse("key=value")
	require.NoError(t, err)
	ctx := baggage.ContextWithBaggage(trace.ContextWithSpanContext(t.Context(), sc), bag)
	carrier := InjectTraceContext(ctx)
	require.ElementsMatch(t, []string{"traceparent", "tracestate"}, carrier.Keys())
	require.Empty(t, carrier.Get("baggage"))

	base, cancel := context.WithCancel(context.WithValue(t.Context(), propagationTestKey{}, "retained"))
	defer cancel()
	extracted, ok := ExtractTraceContext(base, carrier)
	require.True(t, ok)
	require.Equal(t, sc.WithRemote(true), trace.SpanContextFromContext(extracted))
	require.Equal(t, "retained", extracted.Value(propagationTestKey{}))
	cancel()
	require.ErrorIs(t, extracted.Err(), context.Canceled)

	carrier.Set("tracestate", "invalid")
	extracted, ok = ExtractTraceContext(base, carrier)
	require.True(t, ok)
	require.Equal(t, sc.WithRemote(true).WithTraceState(trace.TraceState{}), trace.SpanContextFromContext(extracted))
}

func TestExtractTraceContextInvalidPreservesOriginal(t *testing.T) {
	t.Parallel()
	ctx, span := sdktrace.NewTracerProvider().Tracer(t.Name()).Start(t.Context(), "ambient")
	defer span.End()
	ctx, cancel := context.WithCancel(context.WithValue(ctx, propagationTestKey{}, "retained"))
	cancel()

	for _, carrier := range []TraceCarrier{nil, {}, {"traceparent": "malformed"}, {"tracestate": "vendor=example"}} {
		extracted, ok := ExtractTraceContext(ctx, carrier)
		require.False(t, ok)
		require.Same(t, ctx, extracted)
		require.ErrorIs(t, extracted.Err(), context.Canceled)
		require.Equal(t, "retained", extracted.Value(propagationTestKey{}))
	}
}

func TestInjectTraceContextUnsampledSDKSpan(t *testing.T) {
	t.Parallel()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.NeverSample()))
	ctx, span := provider.Tracer(t.Name()).Start(t.Context(), "unsampled")
	defer span.End()
	sc := span.SpanContext()
	require.True(t, sc.IsValid())
	require.False(t, sc.IsSampled())
	require.False(t, span.IsRecording())
	extracted, ok := ExtractTraceContext(t.Context(), InjectTraceContext(ctx))
	require.True(t, ok)
	require.Equal(t, sc.WithRemote(true), trace.SpanContextFromContext(extracted))
}

func TestInjectTraceContextNoopAllocations(t *testing.T) {
	ctx, span := noop.NewTracerProvider().Tracer(t.Name()).Start(t.Context(), "disabled")
	defer span.End()
	var carrier TraceCarrier
	allocations := testing.AllocsPerRun(100, func() { carrier = InjectTraceContext(ctx) })
	require.Zero(t, allocations)
	require.Nil(t, carrier)
	require.Empty(t, carrier.Get("traceparent"))
	require.Empty(t, carrier.Keys())
}
