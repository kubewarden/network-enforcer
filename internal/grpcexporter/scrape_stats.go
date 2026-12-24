package grpcexporter

import (
	"context"

	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/stats"

	agentv1 "github.com/kubewarden/network-enforcer/proto/agent/v1"
)

type scrapeStatsHandler struct {
	stats.Handler
}

type scrapeRPCKey struct{}

func newScrapeStatsHandler(
	newHandler func(...otelgrpc.Option) stats.Handler,
	provider trace.TracerProvider,
) stats.Handler {
	opts := []otelgrpc.Option{
		otelgrpc.WithPropagators(propagation.TraceContext{}),
		otelgrpc.WithMeterProvider(metricnoop.NewMeterProvider()),
	}
	if provider != nil {
		opts = append(opts, otelgrpc.WithTracerProvider(provider))
	}
	return scrapeStatsHandler{Handler: newHandler(opts...)}
}

func (h scrapeStatsHandler) TagRPC(ctx context.Context, info *stats.RPCTagInfo) context.Context {
	if info.FullMethodName != agentv1.AgentService_ScrapeEvents_FullMethodName {
		return context.WithValue(ctx, scrapeRPCKey{}, false)
	}
	return context.WithValue(h.Handler.TagRPC(ctx, info), scrapeRPCKey{}, true)
}

func (h scrapeStatsHandler) HandleRPC(ctx context.Context, event stats.RPCStats) {
	if active, _ := ctx.Value(scrapeRPCKey{}).(bool); active {
		h.Handler.HandleRPC(ctx, event)
	}
}
