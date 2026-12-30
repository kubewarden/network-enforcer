package telemetry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/baggage"
	otellog "go.opentelemetry.io/otel/log"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/kubewarden/network-enforcer/internal/tlsutil"
	"github.com/kubewarden/network-enforcer/internal/types/otlp"
)

type otlpReceiver struct {
	mu        sync.Mutex
	logs      []*collogspb.ExportLogsServiceRequest
	traces    []*coltracepb.ExportTraceServiceRequest
	metrics   []*colmetricspb.ExportMetricsServiceRequest
	blockLogs <-chan struct{}
	logCalls  atomic.Int32
	// blockScope is the scope whose trace exports wait for blockTraces.
	blockScope    string
	blockTraces   <-chan struct{}
	blockedTraces atomic.Int32
}

type logsReceiver struct {
	collogspb.UnimplementedLogsServiceServer

	recv *otlpReceiver
}

type traceReceiver struct {
	coltracepb.UnimplementedTraceServiceServer

	recv *otlpReceiver
}

type metricsReceiver struct {
	colmetricspb.UnimplementedMetricsServiceServer

	recv *otlpReceiver
}

func (r logsReceiver) Export(
	ctx context.Context,
	req *collogspb.ExportLogsServiceRequest,
) (*collogspb.ExportLogsServiceResponse, error) {
	r.recv.logCalls.Add(1)
	if r.recv.blockLogs != nil {
		select {
		case <-r.recv.blockLogs:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	r.recv.mu.Lock()
	r.recv.logs = append(r.recv.logs, req)
	r.recv.mu.Unlock()
	return &collogspb.ExportLogsServiceResponse{}, nil
}

func (r traceReceiver) Export(
	ctx context.Context,
	req *coltracepb.ExportTraceServiceRequest,
) (*coltracepb.ExportTraceServiceResponse, error) {
	if r.recv.blockTraces != nil &&
		req.GetResourceSpans()[0].GetScopeSpans()[0].GetScope().GetName() == r.recv.blockScope {
		r.recv.blockedTraces.Add(1)
		select {
		case <-r.recv.blockTraces:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	r.recv.mu.Lock()
	r.recv.traces = append(r.recv.traces, req)
	r.recv.mu.Unlock()
	return &coltracepb.ExportTraceServiceResponse{}, nil
}

func (r metricsReceiver) Export(
	_ context.Context,
	req *colmetricspb.ExportMetricsServiceRequest,
) (*colmetricspb.ExportMetricsServiceResponse, error) {
	r.recv.mu.Lock()
	r.recv.metrics = append(r.recv.metrics, req)
	r.recv.mu.Unlock()
	return &colmetricspb.ExportMetricsServiceResponse{}, nil
}

func (r *otlpReceiver) snapshot() (
	[]*collogspb.ExportLogsServiceRequest,
	[]*coltracepb.ExportTraceServiceRequest,
	[]*colmetricspb.ExportMetricsServiceRequest,
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*collogspb.ExportLogsServiceRequest(nil), r.logs...),
		append([]*coltracepb.ExportTraceServiceRequest(nil), r.traces...),
		append([]*colmetricspb.ExportMetricsServiceRequest(nil), r.metrics...)
}

type testCertificates struct {
	caPath            string
	clientCertPath    string
	clientKeyPath     string
	serverCredentials credentials.TransportCredentials
}

type blockingMetricProducer struct {
	started chan<- struct{}
	release <-chan struct{}
}

func (p blockingMetricProducer) Produce(context.Context) ([]metricdata.ScopeMetrics, error) {
	close(p.started)
	<-p.release
	return nil, nil
}

type stubMetricProducer struct{}

func (stubMetricProducer) Produce(context.Context) ([]metricdata.ScopeMetrics, error) {
	return []metricdata.ScopeMetrics{{
		Scope: instrumentation.Scope{Name: "bridge"},
		Metrics: []metricdata.Metrics{{
			Name: "bridge_metric",
			Data: metricdata.Gauge[int64]{
				DataPoints: []metricdata.DataPoint[int64]{{Value: 7, Time: time.Now()}},
			},
		}},
	}}, nil
}

func clearOTelEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"OTEL_EXPORTER_OTLP_ENDPOINT",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
		"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
		"OTEL_EXPORTER_OTLP_PROTOCOL",
		"OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
		"OTEL_EXPORTER_OTLP_METRICS_PROTOCOL",
		"OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
		"OTEL_EXPORTER_OTLP_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_CLIENT_KEY",
		"OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_TRACES_CLIENT_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_TRACES_CLIENT_KEY",
		"OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_METRICS_CLIENT_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_METRICS_CLIENT_KEY",
		"OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE",
		"OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY",
		"OTEL_EXPORTER_OTLP_TIMEOUT",
		"OTEL_EXPORTER_OTLP_TRACES_TIMEOUT",
		"OTEL_EXPORTER_OTLP_METRICS_TIMEOUT",
		"OTEL_EXPORTER_OTLP_LOGS_TIMEOUT",
		"OTEL_TRACES_SAMPLER",
		"OTEL_TRACES_SAMPLER_ARG",
		"OTEL_METRIC_EXPORT_INTERVAL",
		"OTEL_METRIC_EXPORT_MAX_BATCH_SIZE",
		"OTEL_METRIC_EXPORT_TIMEOUT",
		"OTEL_SERVICE_NAME",
		"OTEL_RESOURCE_ATTRIBUTES",
		"K8S_POD_NAME",
		"K8S_POD_NAMESPACE",
		"K8S_NODE_NAME",
		"K8S_POD_UID",
		"K8S_CONTAINER_NAME",
	} {
		t.Setenv(key, "")
	}
}

func resetOTelGlobals(t *testing.T) {
	t.Helper()
	previousTracer := otel.GetTracerProvider()
	previousMeter := otel.GetMeterProvider()
	previousPropagator := otel.GetTextMapPropagator()
	t.Cleanup(func() {
		otel.SetTracerProvider(previousTracer)
		otel.SetMeterProvider(previousMeter)
		otel.SetTextMapPropagator(previousPropagator)
	})
	otel.SetTracerProvider(tracenoop.NewTracerProvider())
	otel.SetMeterProvider(metricnoop.NewMeterProvider())
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator())
}

func assertW3CPropagators(t *testing.T) {
	t.Helper()
	prop := otel.GetTextMapPropagator()
	require.ElementsMatch(t, []string{"traceparent", "tracestate", "baggage"}, prop.Fields())

	traceID, err := trace.TraceIDFromHex("0102030405060708090a0b0c0d0e0f10")
	require.NoError(t, err)
	spanID, err := trace.SpanIDFromHex("0102030405060708")
	require.NoError(t, err)
	bag, err := baggage.Parse("tenant=acme")
	require.NoError(t, err)

	ctx := trace.ContextWithSpanContext(t.Context(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
	}))
	ctx = baggage.ContextWithBaggage(ctx, bag)
	carrier := propagation.MapCarrier{}
	prop.Inject(ctx, carrier)
	require.NotEmpty(t, carrier["traceparent"])
	require.NotEmpty(t, carrier["baggage"])

	extracted := prop.Extract(context.Background(), carrier)
	require.Equal(t, traceID, trace.SpanContextFromContext(extracted).TraceID())
	require.Equal(t, "acme", baggage.FromContext(extracted).Member("tenant").Value())
}

func startOTLPReceiver(t *testing.T, recv *otlpReceiver, opts ...grpc.ServerOption) string {
	t.Helper()
	lis, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := grpc.NewServer(opts...)
	collogspb.RegisterLogsServiceServer(srv, logsReceiver{recv: recv})
	coltracepb.RegisterTraceServiceServer(srv, traceReceiver{recv: recv})
	colmetricspb.RegisterMetricsServiceServer(srv, metricsReceiver{recv: recv})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

func resourceAttrs(res *resource.Resource) map[string]string {
	out := map[string]string{}
	for _, kv := range res.Attributes() {
		out[string(kv.Key)] = kv.Value.String()
	}
	return out
}

func protoAttrs(attrs []*commonpb.KeyValue) map[string]string {
	out := map[string]string{}
	for _, kv := range attrs {
		out[kv.GetKey()] = kv.GetValue().GetStringValue()
	}
	return out
}

func assertSharedResource(t *testing.T, attrs map[string]string) {
	t.Helper()
	require.Equal(t, "network-enforcer", attrs["service.name"])
	require.Equal(t, "v1.2.3", attrs["service.version"])
	require.Equal(t, "enforcer-system/controller-abc", attrs["service.instance.id"])
	require.Equal(t, "controller-abc", attrs["k8s.pod.name"])
	require.Equal(t, "enforcer-system", attrs["k8s.namespace.name"])
}

func TestSetupDisabled(t *testing.T) {
	clearOTelEnv(t)
	resetOTelGlobals(t)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://127.0.0.1:1")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "http://127.0.0.1:1")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "http://127.0.0.1:1")

	sentinelTP := sdktrace.NewTracerProvider()
	sentinelMP := sdkmetric.NewMeterProvider()
	otel.SetTracerProvider(sentinelTP)
	otel.SetMeterProvider(sentinelMP)

	logger, clientProvider, violationProvider, shutdown, err := Setup(t.Context(), "test-service", "v0.0.0")
	require.NoError(t, err)
	require.Nil(t, logger)
	require.IsType(t, tracenoop.NewTracerProvider(), clientProvider)
	require.IsType(t, tracenoop.NewTracerProvider(), violationProvider)
	require.Same(t, sentinelTP, otel.GetTracerProvider())
	require.Same(t, sentinelMP, otel.GetMeterProvider())
	assertW3CPropagators(t)
	require.NoError(t, shutdown(t.Context()))
	require.NoError(t, shutdown(t.Context()))
}

func TestSetupAgentTracingDisabled(t *testing.T) {
	clearOTelEnv(t)
	recv := &otlpReceiver{}
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://"+startOTLPReceiver(t, recv))
	assertOTelGlobalsUnchanged(t)

	provider, shutdown, err := SetupAgentTracing(t.Context(), "network-enforcer-agent", "v1.2.3")
	require.NoError(t, err)
	require.IsType(t, tracenoop.NewTracerProvider(), provider)
	_, span := TracerFor(provider, "internal/test").Start(t.Context(), "test-span")
	require.False(t, span.IsRecording())
	span.End()
	require.NoError(t, shutdown(t.Context()))
	require.NoError(t, shutdown(t.Context()))
	_, traces, _ := recv.snapshot()
	require.Empty(t, traces)
}

func TestSetupAgentTracingExportsOnlyTraces(t *testing.T) {
	clearOTelEnv(t)
	assertOTelGlobalsUnchanged(t)
	recv := &otlpReceiver{}
	t.Setenv(envOTLPEndpoint, "http://"+startOTLPReceiver(t, recv))
	t.Setenv("K8S_POD_NAMESPACE", "enforcer-system")
	t.Setenv("K8S_POD_NAME", "agent-abc")

	provider, shutdown, err := SetupAgentTracing(t.Context(), "network-enforcer-agent", "v1.2.3")
	require.NoError(t, err)
	_, span := TracerFor(provider, "internal/test").Start(t.Context(), "test-span")
	span.End()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, shutdown(ctx))
	require.NoError(t, shutdown(ctx))

	logs, traces, metrics := recv.snapshot()
	require.Empty(t, logs)
	require.Empty(t, metrics)
	require.Len(t, traces, 1)
	res := traces[0].GetResourceSpans()[0]
	attrs := protoAttrs(res.GetResource().GetAttributes())
	require.Equal(t, "network-enforcer-agent", attrs["service.name"])
	require.Equal(t, "v1.2.3", attrs["service.version"])
	require.Equal(t, "enforcer-system/agent-abc", attrs["service.instance.id"])
	require.Equal(t, "agent-abc", attrs["k8s.pod.name"])
	require.Equal(t, "enforcer-system", attrs["k8s.namespace.name"])
	scope := res.GetScopeSpans()[0]
	require.Equal(t, moduleRoot+"/internal/test", scope.GetScope().GetName())
	require.Len(t, scope.GetSpans(), 1)
	require.Equal(t, "test-span", scope.GetSpans()[0].GetName())
}

func TestSetupAgentTracingRejectsInvalidConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint, protocol, certificateEnv, wantErr string
	}{
		{"endpoint", "collector:4317", "grpc", "", "invalid OTLP endpoint"},
		{"protocol", "http://127.0.0.1:1", "not-otlp", "", "unsupported protocol"},
		{
			"exporter",
			"http://127.0.0.1:1",
			"http/protobuf",
			"OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE",
			"creating OTLP trace exporter",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envOTLPEndpoint, tc.endpoint)
			t.Setenv(envOTLPProtocol, tc.protocol)
			if tc.certificateEnv != "" {
				t.Setenv(tc.certificateEnv, newTestCertificates(t).caPath)
			}
			assertOTelGlobalsUnchanged(t)
			provider, shutdown, err := SetupAgentTracing(t.Context(), "network-enforcer-agent", "v1.2.3")
			require.ErrorContains(t, err, tc.wantErr)
			require.Nil(t, provider)
			require.Nil(t, shutdown)
		})
	}
}

func assertOTelGlobalsUnchanged(t *testing.T) {
	t.Helper()
	tp, mp, propagator := otel.GetTracerProvider(), otel.GetMeterProvider(), otel.GetTextMapPropagator()
	t.Cleanup(func() {
		require.Equal(t, tp, otel.GetTracerProvider())
		require.Equal(t, mp, otel.GetMeterProvider())
		require.Equal(t, propagator, otel.GetTextMapPropagator())
	})
}

func TestSetupRejectsInvalidConfiguration(t *testing.T) {
	cases := []struct {
		name           string
		endpoint       string
		protocol       string
		certificateEnv string
		wantErr        string
	}{
		{name: "invalid endpoint", endpoint: "collector:4317", wantErr: "invalid OTLP endpoint"},
		{name: "invalid protocol", endpoint: "http://127.0.0.1:1", protocol: "foo", wantErr: "unsupported protocol"},
		{
			name:           "TLS configuration for a plaintext HTTP metrics endpoint",
			endpoint:       "http://127.0.0.1:1",
			protocol:       "http/protobuf",
			certificateEnv: "OTEL_EXPORTER_OTLP_METRICS_CERTIFICATE",
			wantErr:        "creating OTLP metric exporter",
		},
		{
			name:           "TLS configuration for a plaintext HTTP logs endpoint",
			endpoint:       "http://127.0.0.1:1",
			protocol:       "http/protobuf",
			certificateEnv: "OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE",
			wantErr:        "failed to create OTLP log exporter",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearOTelEnv(t)
			resetOTelGlobals(t)
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", tc.endpoint)
			t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", tc.protocol)
			if tc.certificateEnv != "" {
				t.Setenv(tc.certificateEnv, newTestCertificates(t).caPath)
			}
			sentinelTP := sdktrace.NewTracerProvider()
			sentinelMP := sdkmetric.NewMeterProvider()
			otel.SetTracerProvider(sentinelTP)
			otel.SetMeterProvider(sentinelMP)

			registry := prometheus.NewRegistry()
			opt := WithPrometheusRegisterer(registry)
			logger, clientProvider, violationProvider, shutdown, err := Setup(
				t.Context(), "test-service", "v0.0.0", opt)
			require.ErrorContains(t, err, tc.wantErr)
			require.Nil(t, logger)
			require.Nil(t, clientProvider)
			require.Nil(t, violationProvider)
			require.Nil(t, shutdown)
			require.Same(t, sentinelTP, otel.GetTracerProvider())
			require.Same(t, sentinelMP, otel.GetMeterProvider())
			assertW3CPropagators(t)

			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
			_, _, _, retryShutdown, err := Setup(t.Context(), "test-service", "v0.0.0", opt)
			require.NoError(t, err, "a failed setup must unregister its Prometheus collector")
			require.NoError(t, retryShutdown(t.Context()))
		})
	}
}

func TestNewLogProviderRejectsUnsupportedProtocol(t *testing.T) {
	t.Parallel()
	logger, provider, err := newLogProvider(
		t.Context(),
		otlp.Protocol("unsupported"),
		buildResource(t.Context(), "network-enforcer", "test"),
	)
	require.ErrorContains(t, err, "unsupported protocol")
	require.Nil(t, logger)
	require.Nil(t, provider)
}

func TestSetupExportsAllSignals(t *testing.T) {
	clearOTelEnv(t)
	resetOTelGlobals(t)
	certs := newTestCertificates(t)
	recv := &otlpReceiver{}
	addr := startOTLPReceiver(t, recv, grpc.Creds(certs.serverCredentials))
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://"+addr)
	t.Setenv("OTEL_EXPORTER_OTLP_CERTIFICATE", certs.caPath)
	t.Setenv("OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE", certs.clientCertPath)
	t.Setenv("OTEL_EXPORTER_OTLP_CLIENT_KEY", certs.clientKeyPath)
	t.Setenv("K8S_POD_NAMESPACE", "enforcer-system")
	t.Setenv("K8S_POD_NAME", "controller-abc")

	logger, clientProvider, violationProvider, shutdown, err := Setup(
		t.Context(),
		"network-enforcer",
		"v1.2.3",
		WithMetricProducer(nil),
		WithMetricProducer(stubMetricProducer{}),
	)
	require.NoError(t, err)
	require.NotNil(t, logger)
	require.IsType(t, &sdktrace.TracerProvider{}, clientProvider)
	require.IsType(t, &sdktrace.TracerProvider{}, otel.GetTracerProvider())
	require.IsType(t, &sdkmetric.MeterProvider{}, otel.GetMeterProvider())

	var rec otellog.Record
	rec.SetBody(attribute.StringValue("policy_violation_acknowledged"))
	logger.Emit(t.Context(), rec)

	_, span := Tracer("internal/test").Start(t.Context(), "test-span")
	span.End()
	_, denySpan := violationProvider.Tracer("violation").Start(t.Context(), "deny-span")
	denySpan.End()

	counter, err := Meter("internal/test").Int64Counter("test_counter")
	require.NoError(t, err)
	counter.Add(t.Context(), 1)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, shutdown(shutdownCtx))

	logs, traces, metrics := recv.snapshot()
	require.NotEmpty(t, logs)
	require.NotEmpty(t, traces)
	require.NotEmpty(t, metrics)

	resourceLogs := logs[0].GetResourceLogs()[0]
	assertSharedResource(t, protoAttrs(resourceLogs.GetResource().GetAttributes()))
	require.Equal(t, "network-enforcer", resourceLogs.GetScopeLogs()[0].GetScope().GetName())
	require.Equal(t,
		"policy_violation_acknowledged",
		resourceLogs.GetScopeLogs()[0].GetLogRecords()[0].GetBody().GetStringValue())

	spanNames := map[string]bool{}
	scopeNames := map[string]bool{}
	for _, request := range traces {
		resourceSpans := request.GetResourceSpans()[0]
		assertSharedResource(t, protoAttrs(resourceSpans.GetResource().GetAttributes()))
		for _, scopeSpan := range resourceSpans.GetScopeSpans() {
			scopeNames[scopeSpan.GetScope().GetName()] = true
			for _, exportedSpan := range scopeSpan.GetSpans() {
				spanNames[exportedSpan.GetName()] = true
			}
		}
	}
	require.True(t, spanNames["deny-span"])
	require.True(t, spanNames["test-span"])
	require.True(t, scopeNames[moduleRoot+"/internal/test"])

	resourceMetrics := metrics[0].GetResourceMetrics()[0]
	assertSharedResource(t, protoAttrs(resourceMetrics.GetResource().GetAttributes()))
	metricNames := map[string]bool{}
	for _, scopeMetrics := range resourceMetrics.GetScopeMetrics() {
		for _, metric := range scopeMetrics.GetMetrics() {
			metricNames[metric.GetName()] = true
		}
	}
	require.True(t, metricNames["test_counter"])
	require.True(t, metricNames["bridge_metric"])

	secondCtx, secondCancel := context.WithTimeout(context.Background(), time.Second)
	defer secondCancel()
	require.NoError(t, shutdown(secondCtx))
	secondLogs, secondTraces, secondMetrics := recv.snapshot()
	require.Len(t, secondLogs, len(logs))
	require.Len(t, secondTraces, len(traces))
	require.Len(t, secondMetrics, len(metrics))
}

func TestSetupExportsAllSignalsOverHTTP(t *testing.T) {
	clearOTelEnv(t)
	resetOTelGlobals(t)
	var mu sync.Mutex
	var requests []string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/{signal}", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/x-protobuf" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		requests = append(requests, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", server.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")

	logger, _, _, shutdown, err := Setup(t.Context(), "network-enforcer", "v1.2.3")
	require.NoError(t, err)
	record := otellog.Record{}
	record.SetBody(attribute.StringValue("policy_violation_acknowledged"))
	logger.Emit(t.Context(), record)
	_, span := Tracer("internal/test").Start(t.Context(), "test-span")
	span.End()
	counter, err := Meter("internal/test").Int64Counter("test_counter")
	require.NoError(t, err)
	counter.Add(t.Context(), 1)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, shutdown(ctx))
	mu.Lock()
	defer mu.Unlock()
	require.ElementsMatch(t, []string{"/v1/logs", "/v1/traces", "/v1/metrics"}, requests)
}

func TestSetupSampling(t *testing.T) {
	clearOTelEnv(t)
	resetOTelGlobals(t)
	recv := &otlpReceiver{}
	addr := startOTLPReceiver(t, recv)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+addr)
	t.Setenv("OTEL_TRACES_SAMPLER", "always_off")

	_, clientProvider, _, shutdown, err := Setup(t.Context(), "test-service", "v0.0.0")
	require.NoError(t, err)

	_, globalSpan := Tracer("internal/test").Start(t.Context(), "global-root")
	require.False(t, globalSpan.SpanContext().IsSampled())
	globalSpan.End()

	clientTracer := clientProvider.Tracer("client")
	_, orphan := clientTracer.Start(t.Context(), "orphan")
	require.False(t, orphan.SpanContext().IsSampled())
	orphan.End()

	traceID, err := trace.TraceIDFromHex("0102030405060708090a0b0c0d0e0f10")
	require.NoError(t, err)
	spanID, err := trace.SpanIDFromHex("0102030405060708")
	require.NoError(t, err)
	sampledParent := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
		Remote:     true,
	})
	_, child := clientTracer.Start(
		trace.ContextWithSpanContext(context.Background(), sampledParent),
		"client-child",
	)
	require.True(t, child.SpanContext().IsSampled())
	require.Equal(t, traceID, child.SpanContext().TraceID())
	child.End()

	unsampledParent := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: traceID,
		SpanID:  spanID,
		Remote:  true,
	})
	_, unsampledChild := clientTracer.Start(
		trace.ContextWithSpanContext(context.Background(), unsampledParent),
		"client-unsampled-child",
	)
	require.False(t, unsampledChild.SpanContext().IsSampled())
	require.Equal(t, traceID, unsampledChild.SpanContext().TraceID())
	unsampledChild.End()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, shutdown(shutdownCtx))

	_, traces, _ := recv.snapshot()
	exported := map[string]bool{}
	for _, traceReq := range traces {
		for _, rs := range traceReq.GetResourceSpans() {
			for _, ss := range rs.GetScopeSpans() {
				for _, s := range ss.GetSpans() {
					exported[s.GetName()] = true
				}
			}
		}
	}
	require.Equal(t, map[string]bool{"client-child": true}, exported)
}

func TestFullViolationQueueKeepsOtherSpans(t *testing.T) {
	clearOTelEnv(t)
	resetOTelGlobals(t)
	release := make(chan struct{})
	recv := &otlpReceiver{blockScope: "violation", blockTraces: release}
	addr := startOTLPReceiver(t, recv)
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+addr)
	t.Setenv("OTEL_BSP_MAX_QUEUE_SIZE", "1")
	t.Setenv("OTEL_BSP_SCHEDULE_DELAY", "10")

	_, _, violationProvider, shutdown, err := Setup(t.Context(), "test-service", "v0.0.0")
	require.NoError(t, err)
	deny := func() {
		_, span := violationProvider.Tracer("violation").Start(t.Context(), "violation.deny")
		span.End()
	}

	deny()
	require.Eventually(t, func() bool { return recv.blockedTraces.Load() == 1 }, 3*time.Second, time.Millisecond)
	// The collector does not answer, so these spans fill the violation queue.
	for range 10 {
		deny()
	}
	_, span := Tracer("internal/scraper").Start(t.Context(), "scraper.connect")
	span.End()

	require.Eventually(t, func() bool {
		_, traces, _ := recv.snapshot()
		return len(traces) == 1
	}, 3*time.Second, time.Millisecond, "a full violation queue must not drop or delay other spans")

	unblock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, shutdown(ctx))
}

func TestShutdownBoundedAndIdempotentOnFailure(t *testing.T) {
	clearOTelEnv(t)
	resetOTelGlobals(t)
	release := make(chan struct{})
	recv := &otlpReceiver{blockLogs: release}
	addr := startOTLPReceiver(t, recv)
	t.Cleanup(func() { close(release) })
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+addr)

	logger, _, _, shutdown, err := Setup(t.Context(), "test-service", "v0.0.0")
	require.NoError(t, err)

	var rec otellog.Record
	rec.SetBody(attribute.StringValue("blocked"))
	logger.Emit(t.Context(), rec)
	_, span := Tracer("internal/test").Start(t.Context(), "test-span")
	span.End()
	counter, err := Meter("internal/test").Int64Counter("test_counter")
	require.NoError(t, err)
	counter.Add(t.Context(), 1)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	require.ErrorIs(t, shutdown(shutdownCtx), context.DeadlineExceeded)
	require.Less(t, time.Since(start), 3*time.Second)

	logs, traces, metrics := recv.snapshot()
	require.Empty(t, logs)
	require.NotEmpty(t, traces)
	require.NotEmpty(t, metrics)
	callsAfterFirst := recv.logCalls.Load()
	require.Positive(t, callsAfterFirst)

	secondCtx, secondCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer secondCancel()
	require.ErrorIs(t, shutdown(secondCtx), context.DeadlineExceeded)
	require.Equal(t, callsAfterFirst, recv.logCalls.Load())
}

func TestShutdownHonorsConcurrentCallersWithBlockedProducer(t *testing.T) {
	clearOTelEnv(t)
	resetOTelGlobals(t)
	addr := startOTLPReceiver(t, &otlpReceiver{})
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://"+addr)
	t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "60000")
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	_, _, _, shutdown, err := Setup(t.Context(), "test-service", "v0.0.0", WithMetricProducer(blockingMetricProducer{
		started: started,
		release: release,
	}))
	require.NoError(t, err)

	firstCtx, cancelFirst := context.WithCancel(t.Context())
	defer cancelFirst()
	first := make(chan error, 1)
	go func() { first <- shutdown(firstCtx) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("metric producer was not called during shutdown")
	}

	secondCtx, cancelSecond := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancelSecond()
	second := make(chan error, 1)
	go func() { second <- shutdown(secondCtx) }()
	select {
	case shutdownErr := <-second:
		require.ErrorIs(t, shutdownErr, context.DeadlineExceeded)
	case <-time.After(3 * time.Second):
		t.Fatal("second shutdown caller waited for the blocked producer")
	}

	cancelFirst()
	select {
	case shutdownErr := <-first:
		require.ErrorIs(t, shutdownErr, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("first shutdown caller waited for the blocked producer")
	}
	unblock()
	waitCtx, cancelWait := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancelWait()
	require.NotErrorIs(t, shutdown(waitCtx), context.DeadlineExceeded)
}

func TestBuildResource(t *testing.T) {
	clearOTelEnv(t)
	t.Setenv("K8S_POD_NAMESPACE", "enforcer-system")
	t.Setenv("K8S_POD_NAME", "controller-abc")

	res := buildResource(t.Context(), "svc-under-test", "v1.2.3")
	attrs := resourceAttrs(res)
	require.Equal(t, "svc-under-test", attrs["service.name"])
	require.Equal(t, "v1.2.3", attrs["service.version"])
	require.Equal(t, "enforcer-system/controller-abc", attrs["service.instance.id"])
	require.Equal(t, "controller-abc", attrs["k8s.pod.name"])
	require.Equal(t, "enforcer-system", attrs["k8s.namespace.name"])
}

func TestBuildResourceEnvOverridesAndFallback(t *testing.T) {
	clearOTelEnv(t)
	res := buildResource(t.Context(), "svc-under-test", "")
	attrs := resourceAttrs(res)
	require.NotContains(t, attrs, "service.version")
	require.NotEmpty(t, attrs["service.instance.id"])
	require.NotContains(t, attrs, "k8s.pod.name")
	require.NotContains(t, attrs, "k8s.namespace.name")

	t.Setenv("K8S_POD_NAME", "controller-abc")
	res = buildResource(t.Context(), "svc-under-test", "v1.2.3")
	require.Equal(t, "controller-abc", resourceAttrs(res)["service.instance.id"])

	t.Setenv("OTEL_SERVICE_NAME", "from-env")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "service.version=9.9.9,service.instance.id=override")
	res = buildResource(t.Context(), "svc-under-test", "v1.2.3")
	attrs = resourceAttrs(res)
	require.Equal(t, "from-env", attrs["service.name"])
	require.Equal(t, "9.9.9", attrs["service.version"])
	require.Equal(t, "override", attrs["service.instance.id"])
}

func TestBuildResourceToleratesMalformedEnv(t *testing.T) {
	clearOTelEnv(t)
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "good.key=good-value,malformed")

	res := buildResource(t.Context(), "svc-under-test", "v1.2.3")
	attrs := resourceAttrs(res)
	require.Equal(t, "good-value", attrs["good.key"])
	require.Equal(t, "svc-under-test", attrs["service.name"])
}

func newTestCertificates(t *testing.T) testCertificates {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"Test CA"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	serverCertPEM, serverKeyPEM := issueTestLeaf(
		t, caCert, caKey, x509.ExtKeyUsageServerAuth, nil, []net.IP{net.ParseIP("127.0.0.1")},
	)
	clientCertPEM, clientKeyPEM := issueTestLeaf(
		t, caCert, caKey, x509.ExtKeyUsageClientAuth, []string{"network-enforcer-controller"}, nil,
	)
	serverCredentials, err := tlsutil.ServerCredentialsFromPEM(caPEM, serverCertPEM, serverKeyPEM)
	require.NoError(t, err)

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	clientCertPath := filepath.Join(dir, "client.crt")
	clientKeyPath := filepath.Join(dir, "client.key")
	require.NoError(t, os.WriteFile(caPath, caPEM, 0o600))
	require.NoError(t, os.WriteFile(clientCertPath, clientCertPEM, 0o600))
	require.NoError(t, os.WriteFile(clientKeyPath, clientKeyPEM, 0o600))

	return testCertificates{
		caPath:            caPath,
		clientCertPath:    clientCertPath,
		clientKeyPath:     clientKeyPath,
		serverCredentials: serverCredentials,
	}
}

func issueTestLeaf(
	t *testing.T,
	ca *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	usage x509.ExtKeyUsage,
	dnsNames []string,
	ips []net.IP,
) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{Organization: []string{"Test Leaf"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	keyBytes, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
}
