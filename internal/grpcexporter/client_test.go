package grpcexporter

import (
	"context"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/baggage"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/kubewarden/network-enforcer/internal/tlsutil"
	agentv1 "github.com/kubewarden/network-enforcer/proto/agent/v1"
)

func TestAgentClientFactoryScrapesOverMTLS(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	serverDir := t.TempDir()
	controllerDir := t.TempDir()
	ca.writeLeaf(t, serverDir, "agent-pod", x509.ExtKeyUsageServerAuth)
	ca.writeLeaf(t, controllerDir, controllerSAN, x509.ExtKeyUsageClientAuth)
	serverProvider, serverRecorder := newTestTracerProvider()
	clientProvider, clientRecorder := newTestTracerProvider()
	batchProvider, batchRecorder := newTestTracerProvider()
	service := newTraceProbeService()
	addr := startTestServerWithService(t, ServerConfig{
		MTLSEnabled: true, CertDirPath: serverDir, ExpectedClientSAN: controllerSAN, TracerProvider: serverProvider,
	}, service)
	factory, err := NewAgentClientFactory(AgentFactoryConfig{
		MTLSEnabled: true, CertDirPath: controllerDir, TracerProvider: clientProvider,
	})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	traceState, err := trace.ParseTraceState("vendor=value")
	require.NoError(t, err)
	traceID, err := trace.TraceIDFromHex("0102030405060708090a0b0c0d0e0f10")
	require.NoError(t, err)
	spanID, err := trace.SpanIDFromHex("0102030405060708")
	require.NoError(t, err)
	ctx = trace.ContextWithSpanContext(ctx, trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceState: traceState,
		TraceFlags: trace.FlagsSampled,
		Remote:     true,
	}))
	ctx, batch := batchProvider.Tracer("test").Start(ctx, "istio.agent.scrape")
	defer batch.End()
	bag, err := baggage.Parse("test=value")
	require.NoError(t, err)
	ctx = baggage.ContextWithBaggage(ctx, bag)
	client, err := factory.Dial(ctx, addr, "agent-pod")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	events, err := client.ScrapeEvents(ctx)
	require.NoError(t, err)
	require.Len(t, events, 1)

	clientSpan := requireScrapeRPCSpan(t, clientRecorder, trace.SpanKindClient, "OK")
	serverSpan := requireScrapeRPCSpan(t, serverRecorder, trace.SpanKindServer, "OK")
	require.Len(t, batchRecorder.Started(), 1)
	require.True(t, batch.SpanContext().Equal(clientSpan.Parent()))
	require.True(t, clientSpan.SpanContext().WithRemote(true).Equal(serverSpan.Parent()))
	require.Equal(t, batch.SpanContext().TraceID(), serverSpan.SpanContext().TraceID())
	require.Equal(t, "vendor=value", serverSpan.Parent().TraceState().String())
	scrapeMD, _ := metadata.FromIncomingContext(<-service.scrapeContext)
	require.NotEmpty(t, scrapeMD.Get("traceparent"))
	require.Equal(t, []string{"vendor=value"}, scrapeMD.Get("tracestate"))
	require.Empty(t, scrapeMD.Get("baggage"))

	_, err = client.GetStatus(ctx)
	require.NoError(t, err)
	statusMD, _ := metadata.FromIncomingContext(<-service.statusContext)
	require.Empty(t, statusMD.Get("traceparent"))
	require.Empty(t, statusMD.Get("tracestate"))
	require.Len(t, clientRecorder.Started(), 1)
	require.Len(t, serverRecorder.Started(), 1)
}

func TestAgentClientFactoryScrapeEventsStartsRootWithoutParent(t *testing.T) {
	t.Parallel()
	serverProvider, serverRecorder := newTestTracerProvider()
	clientProvider, clientRecorder := newTestTracerProvider()
	addr := startTestServer(t, ServerConfig{TracerProvider: serverProvider})
	factory, err := NewAgentClientFactory(AgentFactoryConfig{TracerProvider: clientProvider})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := factory.Dial(ctx, addr, "agent-pod")
	require.NoError(t, err)
	defer client.Close()
	events, err := client.ScrapeEvents(ctx)
	require.NoError(t, err)
	require.Len(t, events, 1)

	clientSpan := requireScrapeRPCSpan(t, clientRecorder, trace.SpanKindClient, "OK")
	serverSpan := requireScrapeRPCSpan(t, serverRecorder, trace.SpanKindServer, "OK")
	require.False(t, clientSpan.Parent().IsValid())
	require.True(t, clientSpan.SpanContext().WithRemote(true).Equal(serverSpan.Parent()))
}

func TestAgentClientFactoryRejectsWrongTLSIdentities(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name           string
		serverSAN      string
		clientSAN      string
		authority      string
		expectedClient string
	}{
		{
			name:           "wrong agent server authority",
			serverSAN:      "actual-agent",
			clientSAN:      controllerSAN,
			authority:      "expected-agent",
			expectedClient: controllerSAN,
		},
		{
			name:           "wrong controller client identity",
			serverSAN:      "agent-pod",
			clientSAN:      "intruder",
			authority:      "agent-pod",
			expectedClient: controllerSAN,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ca := newTestCA(t)
			serverDir, clientDir := t.TempDir(), t.TempDir()
			ca.writeLeaf(t, serverDir, tc.serverSAN, x509.ExtKeyUsageServerAuth)
			ca.writeLeaf(t, clientDir, tc.clientSAN, x509.ExtKeyUsageClientAuth)
			serverProvider, serverRecorder := newTestTracerProvider()
			clientProvider, clientRecorder := newTestTracerProvider()
			addr := startTestServer(t, ServerConfig{
				MTLSEnabled:       true,
				CertDirPath:       serverDir,
				ExpectedClientSAN: tc.expectedClient,
				TracerProvider:    serverProvider,
			})
			factory, err := NewAgentClientFactory(AgentFactoryConfig{
				MTLSEnabled: true, CertDirPath: clientDir, TracerProvider: clientProvider,
			})
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client, err := factory.Dial(ctx, addr, tc.authority)
			require.NoError(t, err)
			defer client.Close()
			_, err = client.ScrapeEvents(ctx)
			require.Error(t, err)
			require.Equal(t, codes.Unavailable, status.Code(err))
			span := requireScrapeRPCSpan(t, clientRecorder, trace.SpanKindClient, "UNAVAILABLE")
			require.Equal(t, otelcodes.Error, span.Status().Code)
			require.Empty(t, serverRecorder.Started())
		})
	}
}

func TestAgentClientFactoryReloadsCertificateDirectoryAfterFailure(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t)
	serverDir, clientDir := t.TempDir(), t.TempDir()
	ca.writeLeaf(t, serverDir, "agent-pod", x509.ExtKeyUsageServerAuth)
	ca.writeLeaf(t, clientDir, controllerSAN, x509.ExtKeyUsageClientAuth)
	certPath := filepath.Join(clientDir, tlsutil.CertFile)
	originalCert, err := os.ReadFile(certPath)
	require.NoError(t, err)
	addr := startTestServer(
		t,
		ServerConfig{MTLSEnabled: true, CertDirPath: serverDir, ExpectedClientSAN: controllerSAN},
	)
	factory, err := NewAgentClientFactory(AgentFactoryConfig{MTLSEnabled: true, CertDirPath: clientDir})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(certPath, []byte("invalid rotation"), 0o600))
	if _, err = factory.Dial(context.Background(), addr, "agent-pod"); err == nil {
		t.Fatal("expected invalid rotated certificate to fail dial")
	}
	require.NoError(t, os.WriteFile(certPath, originalCert, 0o600))
	client, err := factory.Dial(context.Background(), addr, "agent-pod")
	require.NoError(t, err)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = client.ScrapeEvents(ctx)
	require.NoError(t, err)
}

func TestAgentClientFactoryValidatesReceiveLimit(t *testing.T) {
	t.Parallel()
	_, err := NewAgentClientFactory(AgentFactoryConfig{MaxRecvMsgSize: -1})
	require.ErrorContains(t, err, "maximum receive message size must be positive")
}

func TestAgentClientFactoryScrapesPlaintext(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name           string
		eventCount     int
		rawSize        int
		maxRecvMsgSize int
		wantCode       codes.Code
	}{
		{name: "insecure client", eventCount: 1, rawSize: 128},
		{name: "representative full batch", eventCount: 10_000, rawSize: 1024},
		{
			name: "response exceeds configured limit", eventCount: 1, rawSize: 2 * 1024 * 1024,
			maxRecvMsgSize: 1024 * 1024, wantCode: codes.ResourceExhausted,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			addr := startLargeResponseTestServer(t, tc.eventCount, tc.rawSize)
			factory, err := NewAgentClientFactory(AgentFactoryConfig{
				MTLSEnabled: false, MaxRecvMsgSize: tc.maxRecvMsgSize,
			})
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			client, err := factory.Dial(ctx, addr, "agent-pod")
			require.NoError(t, err)
			t.Cleanup(func() { _ = client.Close() })
			events, err := client.ScrapeEvents(ctx)
			if tc.wantCode != codes.OK {
				require.Error(t, err)
				require.Equal(t, tc.wantCode, status.Code(err))
				return
			}
			require.NoError(t, err)
			require.Len(t, events, tc.eventCount)
			assert.Len(t, events[0].GetRawRecord(), tc.rawSize)
		})
	}
}

func TestNewAgentClientFactoryValidatesCA(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		writeCert func(t *testing.T, ca *testCA, dir string)
		wantErr   bool
	}{
		{name: "accepts a complete cert dir", writeCert: func(t *testing.T, ca *testCA, dir string) {
			ca.writeLeaf(t, dir, controllerSAN, x509.ExtKeyUsageClientAuth)
		}},
		{name: "rejects malformed CA", writeCert: func(t *testing.T, ca *testCA, dir string) {
			ca.writeLeaf(t, dir, controllerSAN, x509.ExtKeyUsageClientAuth)
			require.NoError(t, os.WriteFile(filepath.Join(dir, tlsutil.CAFile), []byte("not a certificate"), 0o600))
		}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			tc.writeCert(t, newTestCA(t), dir)
			factory, err := NewAgentClientFactory(AgentFactoryConfig{MTLSEnabled: true, CertDirPath: dir})
			if tc.wantErr {
				require.Error(t, err)
				require.Nil(t, factory)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, factory)
		})
	}
}

type largeResponseService struct {
	agentv1.UnimplementedAgentServiceServer

	eventCount int
	rawSize    int
}

func (s largeResponseService) ScrapeEvents(
	context.Context,
	*agentv1.ScrapeEventsRequest,
) (*agentv1.ScrapeEventsResponse, error) {
	events := make([]*agentv1.Event, s.eventCount)
	for i := range events {
		events[i] = &agentv1.Event{RawRecord: make([]byte, s.rawSize)}
	}
	return &agentv1.ScrapeEventsResponse{Events: events}, nil
}

func startLargeResponseTestServer(t *testing.T, eventCount, rawSize int) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	agentv1.RegisterAgentServiceServer(server, largeResponseService{eventCount: eventCount, rawSize: rawSize})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}
