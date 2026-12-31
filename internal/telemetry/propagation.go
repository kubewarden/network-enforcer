package telemetry

import (
	"context"
	"maps"
	"slices"

	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

type TraceCarrier map[string]string

func (c TraceCarrier) Get(key string) string { return c[key] }

func (c TraceCarrier) Set(key, value string) { c[key] = value }

func (c TraceCarrier) Keys() []string { return slices.Collect(maps.Keys(c)) }

func InjectTraceContext(ctx context.Context) TraceCarrier {
	if !trace.SpanContextFromContext(ctx).IsValid() {
		return nil
	}
	carrier := make(TraceCarrier)
	propagation.TraceContext{}.Inject(ctx, carrier)
	if len(carrier) == 0 {
		return nil
	}
	return carrier
}

func ExtractTraceContext(ctx context.Context, carrier TraceCarrier) (context.Context, bool) {
	if len(carrier) == 0 {
		return ctx, false
	}
	extracted := propagation.TraceContext{}.Extract(context.Background(), carrier)
	sc := trace.SpanContextFromContext(extracted)
	if !sc.IsValid() {
		return ctx, false
	}
	return trace.ContextWithRemoteSpanContext(ctx, sc), true
}
