package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"github.com/kubewarden/network-enforcer/internal/metrics"
	"github.com/kubewarden/network-enforcer/internal/types"
)

func TestSetupPrometheusOnly(t *testing.T) {
	clearOTelEnv(t)
	resetOTelGlobals(t)
	tracerProvider := otel.GetTracerProvider()
	var networkCalls atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		networkCalls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(receiver.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", receiver.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", receiver.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", receiver.URL)

	registry := prometheus.NewRegistry()
	classic := prometheus.NewCounter(
		prometheus.CounterOpts{Name: "network_enforcer_classic_total", Help: "Classic metric"},
	)
	registry.MustRegister(classic)
	classic.Inc()
	optionCalls := 0
	logger, clientProvider, _, shutdown, err := Setup(t.Context(), "network-enforcer", "test",
		func(*setupConfig) { optionCalls++ }, WithPrometheusRegisterer(registry),
		WithPrometheusRegisterer(nil), WithMetricProducer(stubMetricProducer{}))
	require.NoError(t, err)
	require.Equal(t, 1, optionCalls)
	require.Nil(t, logger)
	require.Equal(t, tracerProvider, otel.GetTracerProvider())
	require.IsType(t, &sdkmetric.MeterProvider{}, otel.GetMeterProvider())
	_, span := clientProvider.Tracer("test").Start(t.Context(), "never exported")
	require.False(t, span.IsRecording())
	span.End()
	_, err = metrics.New(Meter("internal/metrics"), types.ProviderCilium, nil)
	require.NoError(t, err)

	w := httptest.NewRecorder()
	promhttp.HandlerFor(registry, promhttp.HandlerOpts{}).
		ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	require.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	require.Contains(t, body, "network_enforcer_classic_total 1")
	require.Contains(t, body, `network_enforcer_flows_observed_total{provider="cilium"} 0`)
	require.Contains(t, body, `network_enforcer_denies_total{action="protect",provider="calico"} 0`)
	require.Contains(t, body, `network_enforcer_proposals_generated_total{backend="kubernetes"} 0`)
	require.Contains(t, body, `network_enforcer_learned_edges{provider="istio"} 0`)
	require.NotContains(t, body, "target_info")
	require.NotContains(t, body, "otel_scope_")
	require.NotContains(t, body, "bridge_metric")

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var results [3]error
	for idx := range results {
		wg.Go(func() { results[idx] = shutdown(ctx) })
	}
	wg.Wait()
	for _, result := range results {
		require.NoError(t, result)
	}
	require.Zero(t, networkCalls.Load())
	families, err := registry.Gather()
	require.NoError(t, err)
	require.Len(t, families, 1)
	require.Equal(t, "network_enforcer_classic_total", families[0].GetName())

	_, _, _, restartShutdown, err := Setup(t.Context(), "network-enforcer", "test", WithPrometheusRegisterer(registry))
	require.NoError(t, err)
	_, err = metrics.New(Meter("internal/metrics"), types.ProviderCilium, nil)
	require.NoError(t, err)
	families, err = registry.Gather()
	require.NoError(t, err)
	require.Len(t, families, len(metrics.MetricNames())+1)
	require.NoError(t, restartShutdown(ctx))
	families, err = registry.Gather()
	require.NoError(t, err)
	require.Len(t, families, 1)
	require.Equal(t, "network_enforcer_classic_total", families[0].GetName())
}

type recordingCollector struct {
	collected bool
}

func (*recordingCollector) Describe(chan<- *prometheus.Desc) {}

func (c *recordingCollector) Collect(chan<- prometheus.Metric) {
	c.collected = true
}

func TestPrometheusRegistrationHelpers(t *testing.T) {
	t.Parallel()
	collector := &recordingCollector{}
	capture := &capturingRegisterer{}
	capture.MustRegister(collector)
	require.Same(t, collector, capture.collector)
	require.False(t, capture.Unregister(collector))

	wrapped := newRegistrationCollector(collector)
	descs := make(chan *prometheus.Desc, 1)
	wrapped.Describe(descs)
	require.Equal(t, wrapped.descriptor, <-descs)
	wrapped.Collect(make(chan prometheus.Metric, 1))
	require.True(t, collector.collected)
}

func TestSetupPrometheusRegistrationFailureKeepsPreviousExporter(t *testing.T) {
	clearOTelEnv(t)
	resetOTelGlobals(t)
	registry := prometheus.NewRegistry()
	opt := WithPrometheusRegisterer(registry)
	_, _, _, shutdown, err := Setup(t.Context(), "network-enforcer", "test", opt)
	require.NoError(t, err)
	defer func() { require.NoError(t, shutdown(t.Context())) }()
	previous := otel.GetMeterProvider()
	i, err := metrics.New(Meter("internal/metrics"), types.ProviderCilium, nil)
	require.NoError(t, err)
	i.RecordFlow(t.Context(), types.ProviderCilium)

	logger, tracer, _, failedShutdown, err := Setup(t.Context(), "network-enforcer", "test", opt)
	require.ErrorContains(t, err, "creating Prometheus exporter")
	require.ErrorAs(t, err, new(prometheus.AlreadyRegisteredError))
	require.Nil(t, logger)
	require.Nil(t, tracer)
	require.Nil(t, failedShutdown)
	require.Same(t, previous, otel.GetMeterProvider())
	families, err := registry.Gather()
	require.NoError(t, err)
	require.Len(t, families, len(metrics.MetricNames()))
}
