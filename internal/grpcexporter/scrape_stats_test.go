package grpcexporter

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"google.golang.org/grpc/stats"

	agentv1 "github.com/kubewarden/network-enforcer/proto/agent/v1"
)

func TestScrapeStatsHandlerShadowsInheritedMarker(t *testing.T) {
	t.Parallel()
	provider, recorder := newTestTracerProvider()
	handler := newScrapeStatsHandler(otelgrpc.NewClientHandler, provider)
	ctx := context.WithValue(context.Background(), scrapeRPCKey{}, true)
	ctx = handler.TagRPC(ctx, &stats.RPCTagInfo{
		FullMethodName: agentv1.AgentService_GetStatus_FullMethodName,
	})
	handler.HandleRPC(ctx, &stats.End{})
	require.False(t, ctx.Value(scrapeRPCKey{}).(bool))
	require.Empty(t, recorder.Started())
	require.Empty(t, recorder.Ended())
}
