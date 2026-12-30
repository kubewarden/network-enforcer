package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	colmetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"google.golang.org/protobuf/proto"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/certsource"
	"github.com/kubewarden/network-enforcer/internal/metrics"
	"github.com/kubewarden/network-enforcer/internal/scraper"
	"github.com/kubewarden/network-enforcer/internal/telemetry"
	"github.com/kubewarden/network-enforcer/internal/types"
)

func restoreMetricTestGlobals(t *testing.T) {
	t.Helper()
	tracerProvider, meterProvider := otel.GetTracerProvider(), otel.GetMeterProvider()
	propagator := otel.GetTextMapPropagator()
	t.Cleanup(func() {
		otel.SetTracerProvider(tracerProvider)
		otel.SetMeterProvider(meterProvider)
		otel.SetTextMapPropagator(propagator)
	})
}

func TestClassicEnforcerProducerExportsAlongsideNativeInstruments(t *testing.T) {
	restoreMetricTestGlobals(t)
	registry := prometheus.NewRegistry()
	classicName := "network_enforcer_selector_overlaps_total"
	for _, name := range []string{classicName, "controller_runtime_reconcile_total", "target_info", "otel_scope_info"} {
		counter := prometheus.NewCounter(prometheus.CounterOpts{Name: name, Help: name})
		registry.MustRegister(counter)
		counter.Add(3)
	}
	requests := make(chan *colmetricspb.ExportMetricsServiceRequest, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/v1/metrics" {
			http.NotFound(w, req)
			return
		}
		data, err := io.ReadAll(req.Body)
		var decoded colmetricspb.ExportMetricsServiceRequest
		if err != nil || proto.Unmarshal(data, &decoded) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case requests <- &decoded:
		default:
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", server.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_COMPRESSION", "none")
	t.Setenv("OTEL_METRIC_EXPORT_INTERVAL", "60000")

	_, _, _, shutdown, err := setupTelemetry(t.Context(), slog.Default(),
		telemetry.WithPrometheusRegisterer(registry),
		telemetry.WithMetricProducer(newClassicEnforcerProducer(registry)),
	)
	require.NoError(t, err)
	t.Cleanup(shutdown)
	i, err := metrics.New(telemetry.Meter("internal/metrics"), types.ProviderIstio, nil)
	require.NoError(t, err)
	i.RecordFlow(t.Context(), types.ProviderCalico)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, otel.GetMeterProvider().(interface{ ForceFlush(context.Context) error }).ForceFlush(ctx))
	select {
	case request := <-requests:
		assertBridgedMetricNames(t, request, classicName)
	case <-ctx.Done():
		t.Fatal("OTLP did not receive metrics")
	}
}

func assertBridgedMetricNames(t *testing.T, request *colmetricspb.ExportMetricsServiceRequest, classicName string) {
	t.Helper()
	got := make(map[string]int)
	for _, resource := range request.GetResourceMetrics() {
		for _, scope := range resource.GetScopeMetrics() {
			for _, metric := range scope.GetMetrics() {
				name := metric.GetName()
				got[name]++
				if name == classicName {
					require.InDelta(t, 3, metric.GetSum().GetDataPoints()[0].GetAsDouble(), 0)
				}
			}
		}
	}
	want := map[string]int{classicName: 1}
	for _, name := range metrics.MetricNames() {
		want[name] = 1
	}
	require.Equal(t, want, got)
}

type metricWiringManager struct {
	manager.Manager

	client   client.Client
	runnable manager.Runnable
}

func (m *metricWiringManager) GetClient() client.Client    { return m.client }
func (m *metricWiringManager) GetAPIReader() client.Reader { return m.client }
func (m *metricWiringManager) GetCache() cache.Cache       { return nil }
func (m *metricWiringManager) Add(r manager.Runnable) error {
	m.runnable = r
	return nil
}

func TestMetricWiringUsesConfiguredProviderAndManagerClient(t *testing.T) {
	restoreMetricTestGlobals(t)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	scheme := runtime.NewScheme()
	require.NoError(t, securityv1alpha1.AddToScheme(scheme))
	mgr := &metricWiringManager{client: fake.NewClientBuilder().WithScheme(scheme).Build()}
	_, clientProvider, violationProvider, shutdown, err := setupTelemetry(
		t.Context(),
		slog.Default(),
		telemetry.WithPrometheusRegisterer(ctrlmetrics.Registry),
	)
	require.NoError(t, err)
	t.Cleanup(shutdown)
	i, err := newMetricInstruments(mgr.GetClient(), types.ProviderCilium)
	require.NoError(t, err)
	conf := &config{}
	conf.provider.name, conf.provider.tlsMode = string(types.ProviderCilium), string(certsource.ModeInsecure)
	require.NoError(
		t,
		setupProviderScraper(
			t.Context(), slog.Default(), mgr, conf, nil, nil, nil, nil, clientProvider, violationProvider, i),
	)
	require.Same(t, i, mgr.runnable.(*scraper.CiliumScraper).Instruments)

	proposal := &securityv1alpha1.WorkloadNetworkPolicyProposal{Name: "learned", Namespace: "default"}
	proposal.Spec.Backend = securityv1alpha1.PolicyBackendKubernetes
	proposal.Spec.Kubernetes = &networkingv1.NetworkPolicySpec{Egress: []networkingv1.NetworkPolicyEgressRule{{}}}
	proposal.Spec.Direction = networkingv1.PolicyTypeEgress
	require.NoError(t, mgr.GetClient().Create(t.Context(), proposal))
	families, err := ctrlmetrics.Registry.Gather()
	require.NoError(t, err)
	values := make(map[string]float64)
	for _, family := range families {
		if family.GetName() != "network_enforcer_learned_edges" {
			continue
		}
		for _, sample := range family.GetMetric() {
			labels := sample.GetLabel()
			require.Len(t, labels, 1)
			require.Equal(t, "provider", labels[0].GetName())
			values[labels[0].GetValue()] = sample.GetGauge().GetValue()
		}
	}
	require.Equal(t, map[string]float64{"cilium": 1, "calico": 0, "istio": 0}, values)
}

type partialFailGatherer struct {
	families []*dto.MetricFamily
	err      error
}

func (g partialFailGatherer) Gather() ([]*dto.MetricFamily, error) {
	return g.families, g.err
}

func TestClassicEnforcerGathererKeepsPartialFamiliesOnError(t *testing.T) {
	t.Parallel()
	previous := otel.GetErrorHandler()
	t.Cleanup(func() { otel.SetErrorHandler(previous) })
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(error) {}))
	family := func(name string) *dto.MetricFamily {
		return &dto.MetricFamily{Name: new(name), Type: dto.MetricType_COUNTER.Enum()}
	}
	g := classicEnforcerGatherer{
		Gatherer: partialFailGatherer{
			families: []*dto.MetricFamily{
				family("network_enforcer_selector_overlaps_total"),
				family("go_goroutines"),
				family("network_enforcer_flows_observed_total"),
			},
			err: context.DeadlineExceeded,
		},
		otelNames: map[string]bool{"network_enforcer_flows_observed_total": true},
	}
	families, err := g.Gather()
	require.NoError(t, err)
	require.Len(t, families, 1)
	require.Equal(t, "network_enforcer_selector_overlaps_total", families[0].GetName())
}

func TestSetupProviderScraperUsesViolationProvider(t *testing.T) {
	t.Parallel()
	for provider, got := range map[types.Provider]func(manager.Runnable) trace.TracerProvider{
		types.ProviderCilium: func(r manager.Runnable) trace.TracerProvider {
			return r.(*scraper.CiliumScraper).ViolationTracerProvider
		},
		types.ProviderCalico: func(r manager.Runnable) trace.TracerProvider {
			return r.(*scraper.CalicoScraper).ViolationTracerProvider
		},
		types.ProviderIstio: func(r manager.Runnable) trace.TracerProvider {
			return r.(*scraper.IstioScraper).ViolationTracerProvider
		},
	} {
		t.Run(string(provider), func(t *testing.T) {
			t.Parallel()
			mgr := &metricWiringManager{client: fake.NewClientBuilder().Build()}
			conf := &config{}
			conf.provider.name = string(provider)
			conf.provider.tlsMode = string(certsource.ModeExistingSecret)
			conf.provider.tlsCertSecret, conf.provider.tlsCAConfigMap = "default/tls", "default/ca"
			clientProvider, violationProvider := sdktrace.NewTracerProvider(), sdktrace.NewTracerProvider()

			require.NoError(t, setupProviderScraper(
				t.Context(), slog.Default(), mgr, conf, nil, nil, nil, nil, clientProvider, violationProvider, nil))
			require.Same(t, violationProvider, got(mgr.runnable))
		})
	}
}
