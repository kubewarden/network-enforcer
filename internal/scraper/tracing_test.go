package scraper

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	hubbleObserver "github.com/cilium/cilium/api/v1/observer"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/embedded"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	grpccodes "google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/certsource"
	"github.com/kubewarden/network-enforcer/internal/controller"
	"github.com/kubewarden/network-enforcer/internal/ringbuf"
	pb "github.com/kubewarden/network-enforcer/internal/scraper/goldmane"
	"github.com/kubewarden/network-enforcer/internal/telemetry"
	"github.com/kubewarden/network-enforcer/internal/types"
	"github.com/kubewarden/network-enforcer/internal/violation"
	"github.com/kubewarden/network-enforcer/internal/workload"
)

const (
	testStreamMessages = 500
	testTLSServerName  = "network-enforcer.hubble-relay.cilium.io"
	spanNameDeny       = "violation.deny"
)

// recordSpans replaces the global tracer provider. A test that calls it must not call t.Parallel.
func recordSpans(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	provider, propagator := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	t.Cleanup(func() {
		otel.SetTracerProvider(provider)
		otel.SetTextMapPropagator(propagator)
	})
	recorder := tracetest.NewSpanRecorder()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder)))
	otel.SetTextMapPropagator(propagation.TraceContext{})
	return recorder
}

func spansByName(recorder *tracetest.SpanRecorder) map[string][]sdktrace.ReadOnlySpan {
	spans := make(map[string][]sdktrace.ReadOnlySpan)
	for _, span := range recorder.Ended() {
		spans[span.Name()] = append(spans[span.Name()], span)
	}
	return spans
}

type fakeHubble struct {
	hubbleObserver.UnimplementedObserverServer

	traceparent chan []string
}

func (f *fakeHubble) GetFlows(
	_ *hubbleObserver.GetFlowsRequest,
	stream grpc.ServerStreamingServer[hubbleObserver.GetFlowsResponse],
) error {
	f.traceparent <- metadata.ValueFromIncomingContext(stream.Context(), "traceparent")
	for range testStreamMessages {
		if err := stream.Send(flowResponse(&flowpb.Flow{IsReply: wrapperspb.Bool(true)})); err != nil {
			return err
		}
	}
	return nil
}

type fakeGoldmane struct {
	pb.UnimplementedFlowsServer

	traceparent chan []string
}

func (f *fakeGoldmane) Stream(_ *pb.FlowStreamRequest, stream grpc.ServerStreamingServer[pb.FlowResult]) error {
	f.traceparent <- metadata.ValueFromIncomingContext(stream.Context(), "traceparent")
	key := allowDstWorkloadKey()
	key.Action = pb.Action_Pass
	for range testStreamMessages {
		if err := stream.Send(calicoFlowResult(key)); err != nil {
			return err
		}
	}
	return nil
}

// startFlowServer serves both fake providers with TLS. It returns the endpoint and the received traceparent values.
func startFlowServer(t *testing.T, cert, key []byte, opts ...grpc.ServerOption) (string, <-chan []string) {
	t.Helper()
	pair, err := tls.X509KeyPair(cert, key)
	require.NoError(t, err)
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	traceparent := make(chan []string, 1)
	server := grpc.NewServer(append(opts, grpc.Creds(credentials.NewServerTLSFromCert(&pair)))...)
	hubbleObserver.RegisterObserverServer(server, &fakeHubble{traceparent: traceparent})
	pb.RegisterFlowsServer(server, &fakeGoldmane{traceparent: traceparent})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return listener.Addr().String(), traceparent
}

type flowScraper interface {
	Start(ctx context.Context) error
	stream(ctx context.Context, successfulConnection *bool) error
}

// flowScrapers makes one scraper for each provider from the same connection settings.
func flowScrapers(endpoint string, source certsource.Source) map[string]flowScraper {
	return map[string]flowScraper{
		"cilium": newTestCiliumScraper(CiliumScraperConfig{
			Endpoint:      endpoint,
			CertSource:    source,
			TLSServerName: testTLSServerName,
			TLSMode:       certsource.ModeIssuer,
		}),
		"calico": newTestCalicoScraper(CalicoScraperConfig{
			Endpoint:      endpoint,
			CertSource:    source,
			TLSServerName: testTLSServerName,
			TLSMode:       certsource.ModeIssuer,
		}),
	}
}

func TestStreamSpansOnSuccess(t *testing.T) {
	ca, cert, key := newClientCertPEMs(t)
	endpoint, traceparent := startFlowServer(t, cert, key)
	aggregates := map[string]int{"cilium": 0, "calico": testStreamMessages}

	for provider, scraper := range flowScrapers(endpoint, &stubCertSource{ca: ca, cert: cert, key: key}) {
		t.Run(provider, func(t *testing.T) {
			recorder := recordSpans(t)
			var connected bool
			// The server closes the stream after the last message.
			require.ErrorContains(t, scraper.stream(t.Context(), &connected), "EOF")
			require.True(t, connected)
			// Read the value before the assertions. If you do not, a failure blocks the server for the next provider.
			received := <-traceparent

			spans := spansByName(recorder)
			require.Len(t, spans[spanNameConnect], 1)
			require.Len(t, spans[spanNameAggregate], aggregates[provider])
			// No other span is present, so the stream has no span.
			require.Len(t, recorder.Started(), 1+aggregates[provider])

			connect := spans[spanNameConnect][0]
			require.Equal(t, codes.Unset, connect.Status().Code)
			require.ElementsMatch(t, []attribute.KeyValue{
				attribute.String("provider", provider),
				attribute.String("endpoint", endpoint),
				attribute.String("tls_mode", "issuer"),
			}, connect.Attributes())
			for _, aggregate := range spans[spanNameAggregate] {
				require.False(t, aggregate.Parent().IsValid())
			}

			sc := connect.SpanContext()
			require.Equal(t,
				[]string{"00-" + sc.TraceID().String() + "-" + sc.SpanID().String() + "-01"},
				received,
			)
		})
	}
}

func TestConnectSpanRecordsTLSHandshakeFailure(t *testing.T) {
	_, cert, key := newClientCertPEMs(t)
	otherCA, _, _ := newClientCertPEMs(t)
	endpoint, _ := startFlowServer(t, cert, key)

	for provider, scraper := range flowScrapers(endpoint, &stubCertSource{ca: otherCA, cert: cert, key: key}) {
		t.Run(provider, func(t *testing.T) {
			recorder := recordSpans(t)
			var connected bool
			require.Error(t, scraper.stream(t.Context(), &connected))

			spans := recorder.Ended()
			require.Len(t, spans, 1)
			require.Equal(t, spanNameConnect, spans[0].Name())
			require.Equal(t, codes.Error, spans[0].Status().Code)
			require.Contains(t, spans[0].Status().Description, "certificate")
		})
	}
}

func TestConnectSpanRecordsServerRejection(t *testing.T) {
	ca, cert, key := newClientCertPEMs(t)
	for _, code := range []grpccodes.Code{grpccodes.PermissionDenied, grpccodes.Unimplemented} {
		endpoint, _ := startFlowServer(t, cert, key, grpc.StreamInterceptor(
			func(any, grpc.ServerStream, *grpc.StreamServerInfo, grpc.StreamHandler) error {
				return status.Error(code, "rejected by server")
			},
		))
		for provider, scraper := range flowScrapers(endpoint, &stubCertSource{ca: ca, cert: cert, key: key}) {
			t.Run(provider+"/"+code.String(), func(t *testing.T) {
				recorder := recordSpans(t)
				var connected bool
				require.Equal(t, code, status.Code(scraper.stream(t.Context(), &connected)))
				require.False(t, connected)

				spans := recorder.Ended()
				require.Len(t, spans, 1)
				require.Equal(t, spanNameConnect, spans[0].Name())
				require.Equal(t, codes.Error, spans[0].Status().Code)
				require.Contains(t, spans[0].Status().Description, "rejected by server")
			})
		}
	}
}

// quietStream sends no message. Recv returns when the context ends.
type quietStream struct {
	grpc.ServerStreamingClient[pb.FlowResult]

	done <-chan struct{}
}

func (s *quietStream) Recv() (*pb.FlowResult, error) {
	<-s.done
	return nil, status.Error(grpccodes.Canceled, "context canceled")
}

func TestConnectSpanOnQuietStream(t *testing.T) {
	cases := []struct {
		name string
		// shutdownAfter is the time from the connection to the shutdown.
		shutdownAfter time.Duration
		wantDuration  time.Duration
		wantTimeout   bool
	}{
		{
			name:          "limit ends the span",
			shutdownAfter: time.Hour,
			wantDuration:  connectSpanLimit,
			wantTimeout:   true,
		},
		{
			name:          "shutdown is not an error",
			shutdownAfter: time.Second,
			wantDuration:  time.Second,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := recordSpans(t)
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				_, stream, endSpan, err := traceConnect(
					ctx,
					types.ProviderCalico,
					"goldmane:7443",
					certsource.ModeIssuer,
					func(ctx context.Context) (*grpc.ClientConn, grpc.ServerStreamingClient[pb.FlowResult], error) {
						return nil, &quietStream{done: ctx.Done()}, nil
					},
				)
				require.NoError(t, err)
				time.AfterFunc(tc.shutdownAfter, cancel)
				start := time.Now()
				_, err = stream.Recv()
				endSpan(err)
				require.Equal(t, grpccodes.Canceled, status.Code(err))
				// The span limit does not stop the stream.
				require.Equal(t, tc.shutdownAfter, time.Since(start))
			})

			spans := recorder.Ended()
			require.Len(t, spans, 1)
			require.Equal(t, codes.Unset, spans[0].Status().Code)
			require.Equal(t, tc.wantDuration, spans[0].EndTime().Sub(spans[0].StartTime()))
			timeout := attribute.String("connect.first_result", "timeout")
			require.Equal(t, tc.wantTimeout, slices.Contains(spans[0].Attributes(), timeout))
		})
	}
}

func TestReconnectAttemptsHaveSeparateConnectSpans(t *testing.T) {
	source := &stubCertSource{err: errors.New("secret not found")}
	for provider, scraper := range flowScrapers("127.0.0.1:1", source) {
		t.Run(provider, func(t *testing.T) {
			recorder := recordSpans(t)
			// The fake clock of synctest skips the reconnect delay.
			synctest.Test(t, func(t *testing.T) {
				require.ErrorContains(t, scraper.Start(t.Context()), "5 consecutive failures")
			})

			spans := recorder.Ended()
			require.Len(t, spans, 5)
			traces := make(map[trace.TraceID]struct{})
			for _, span := range spans {
				require.Equal(t, spanNameConnect, span.Name())
				require.Equal(t, codes.Error, span.Status().Code)
				require.Contains(t, span.Status().Description, "secret not found")
				traces[span.SpanContext().TraceID()] = struct{}{}
			}
			require.Len(t, traces, 5)
		})
	}
}

// spanContextLogger records the span context of each log record.
type spanContextLogger struct {
	embedded.Logger

	spanContexts []trace.SpanContext
}

func (l *spanContextLogger) Emit(ctx context.Context, _ otellog.Record) {
	l.spanContexts = append(l.spanContexts, trace.SpanContextFromContext(ctx))
}

func (*spanContextLogger) Enabled(context.Context, otellog.EnabledParameters) bool { return true }

func TestCalicoAggregateSpanIsParentOfDeny(t *testing.T) {
	recorder := recordSpans(t)
	server, serverOwner := newLearningObjects("http-server-def456-pod", "server", map[string]string{"app": "server"})
	client, clientOwner := newLearningObjects("http-client-abc123-pod", "client", map[string]string{"app": "client"})
	logger := &spanContextLogger{}
	violationProvider, denyRecorder := newScrapeTestTracerProvider()
	s := NewCalicoScraper(CalicoScraperConfig{
		Client:                  newLearningTestClient(t, server, serverOwner, client, clientOwner),
		Logger:                  slog.New(slog.DiscardHandler),
		ViolationBuffer:         ringbuf.New[violation.Observation](),
		ViolationOtelLogger:     logger,
		ViolationTracerProvider: violationProvider,
	})

	s.handleFlow(t.Context(), calicoFlowResult(denyDstWorkloadKey()))
	s.handleFlow(t.Context(), calicoFlowResult(allowDstWorkloadKey()))
	s.handleFlow(t.Context(), &pb.FlowResult{})
	s.handleFlow(t.Context(), calicoFlowResult(denyDstWorkloadKey()))

	aggregates, denies := recorder.Ended(), denyRecorder.Ended()
	require.Len(t, aggregates, 4)
	require.Len(t, denies, 2)
	for _, aggregate := range aggregates {
		require.Equal(t, spanNameAggregate, aggregate.Name())
	}
	require.Equal(t, codes.Error, aggregates[2].Status().Code)
	buffered := s.ViolationBuffer.Drain()
	require.Len(t, buffered, 2)
	for i, aggregate := range []sdktrace.ReadOnlySpan{aggregates[0], aggregates[3]} {
		// The deny is an error, but the aggregate that contains it is not.
		require.Equal(t, codes.Unset, aggregate.Status().Code)
		require.Equal(t, aggregate.SpanContext(), denies[i].Parent())
		requireProtectDenySpan(t, denies[i], "calico", "Ingress")
		requireBufferedDenySpan(t, buffered[len(buffered)-1-i], denies[i])
	}
	require.Equal(t,
		[]trace.SpanContext{denies[0].SpanContext(), denies[1].SpanContext()},
		logger.spanContexts,
	)
}

func TestCiliumDenySpan(t *testing.T) {
	t.Parallel()
	violationProvider, recorder := newScrapeTestTracerProvider()
	server, serverOwner := newLearningObjects("server-0", "server", map[string]string{"app": "server"})
	logger := &spanContextLogger{}
	s := newTestCiliumScraper(CiliumScraperConfig{
		Client:                  newLearningTestClient(t, server, serverOwner),
		ViolationBuffer:         ringbuf.New[violation.Observation](),
		ViolationOtelLogger:     logger,
		ViolationTracerProvider: violationProvider,
	})
	s.handleFlow(t.Context(), ciliumIngressDenyFlow())
	s.handleFlow(t.Context(), flowResponse(&flowpb.Flow{IsReply: wrapperspb.Bool(true)}))

	spans := recorder.Ended()
	require.Len(t, spans, 1)
	require.False(t, spans[0].Parent().IsValid())
	requireProtectDenySpan(t, spans[0], "cilium", "Ingress")
	require.Equal(t, []trace.SpanContext{spans[0].SpanContext()}, logger.spanContexts)
	buffered := s.ViolationBuffer.Drain()
	require.Len(t, buffered, 1)
	requireBufferedDenySpan(t, buffered[0], spans[0])
}

func ciliumIngressDenyFlow() *hubbleObserver.GetFlowsResponse {
	return flowResponse(&flowpb.Flow{
		Verdict:          flowpb.Verdict_DROPPED,
		DropReasonDesc:   flowpb.DropReason_POLICY_DENIED,
		TrafficDirection: flowpb.TrafficDirection_INGRESS,
		L4:               &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{DestinationPort: 8080}}},
		IP:               &flowpb.IP{Source: "203.0.113.7"},
		Source:           worldEndpoint(),
		Destination: &flowpb.Endpoint{
			Namespace: "default",
			Workloads: []*flowpb.Workload{{Name: "server", Kind: "StatefulSet"}},
		},
	})
}

func TestBufferedCiliumViolationAcknowledgementTrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		provider, recorder := newScrapeTestTracerProvider()
		logger := &fakeOtelEventLogger{}
		buffer := ringbuf.New[violation.Observation]()
		server, serverOwner := newLearningObjects("server-0", "server", map[string]string{"app": "server"})
		wnp := &securityv1alpha1.WorkloadNetworkPolicy{}
		wnp.Name, wnp.Namespace, wnp.UID = "cilium-policy", server.Namespace, "cilium-policy-uid"
		wnp.Spec = securityv1alpha1.WorkloadNetworkPolicySpec{
			TargetRef: securityv1alpha1.WorkloadTargetRef{Kind: "StatefulSet", Name: serverOwner.Name},
			Direction: networkingv1.PolicyTypeIngress,
			Mode:      securityv1alpha1.WorkloadNetworkPolicyModeProtect,
			Backend:   securityv1alpha1.PolicyBackendKubernetes,
			Kubernetes: &networkingv1.NetworkPolicySpec{
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			},
		}
		scheme := runtime.NewScheme()
		require.NoError(t, securityv1alpha1.AddToScheme(scheme))
		require.NoError(t, appsv1.AddToScheme(scheme))
		require.NoError(t, corev1.AddToScheme(scheme))
		require.NoError(t, networkingv1.AddToScheme(scheme))
		cl := fake.NewClientBuilder().WithScheme(scheme).
			WithStatusSubresource(wnp).
			WithIndex(wnp, workload.WNPTargetIndexField, workload.IndexWNPByTarget).
			WithObjects(wnp, server, serverOwner).Build()
		s := newTestCiliumScraper(CiliumScraperConfig{
			Client: cl, ViolationBuffer: buffer, ViolationOtelLogger: logger, ViolationTracerProvider: provider,
		})
		syncer, err := controller.NewWorkloadNetworkPolicyStatusSync(cl, cl, slog.New(slog.DiscardHandler),
			&controller.WorkloadNetworkPolicyStatusSyncConfig{
				UpdateInterval: time.Second, EventLogger: logger, ViolationBuffer: buffer,
				ViolationTracerProvider: provider,
			})
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- syncer.Start(ctx) }()
		defer func() {
			cancel()
			require.NoError(t, <-done)
		}()
		s.handleFlow(ctx, ciliumIngressDenyFlow())
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		require.NoError(t, cl.Get(ctx, wnp.NamespacedName(), wnp))
		require.Len(t, wnp.Status.Violations, 1)
		require.Zero(t, wnp.Status.Violations[0].ID)
		require.Empty(t, buffer.Drain())
		require.Len(t, logger.emitted, 1)
		require.Len(t, recorder.Ended(), 1)
		wnp.Annotations = map[string]string{securityv1alpha1.ViolationAcknowledgePrefix + "0": "reviewed"}
		require.NoError(t, cl.Update(ctx, wnp))
		time.Sleep(time.Second)
		synctest.Wait()

		spans := recorder.Ended()
		require.Len(t, spans, 2)
		deny, ack := spans[0], spans[1]
		require.Equal(t, spanNameDeny, deny.Name())
		require.Equal(t, "violation.acknowledge", ack.Name())
		require.Equal(t, deny.SpanContext().WithRemote(true), ack.Parent())
		require.Equal(t, 2*time.Second, ack.StartTime().Sub(deny.EndTime()))
		require.Len(t, logger.emitted, 2)
		require.Equal(t, "policy_violation_acknowledged", logger.emitted[1].EventName())
		require.Equal(t, logger.spanContexts[0].TraceID(), logger.spanContexts[1].TraceID())
		require.Equal(t, ack.SpanContext(), logger.spanContexts[1])
	})
}

func requireBufferedDenySpan(t *testing.T, buffered violation.Observation, deny sdktrace.ReadOnlySpan) {
	t.Helper()
	ctx, ok := telemetry.ExtractTraceContext(t.Context(), buffered.TraceCarrier)
	require.True(t, ok)
	require.Equal(t, deny.SpanContext().WithRemote(true), trace.SpanContextFromContext(ctx))
}

func requireProtectDenySpan(t *testing.T, span sdktrace.ReadOnlySpan, provider, direction string) {
	t.Helper()
	require.Equal(t, spanNameDeny, span.Name())
	require.Equal(t, codes.Error, span.Status().Code)
	require.Contains(t, span.Attributes(), attribute.String("provider", provider))
	require.Contains(t, span.Attributes(), attribute.String("direction", direction))
}
