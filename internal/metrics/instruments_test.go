package metrics_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/metrics"
	"github.com/kubewarden/network-enforcer/internal/types"
)

func TestInstruments(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	meterProvider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { require.NoError(t, meterProvider.Shutdown(context.Background())) })

	ctx := t.Context()
	var edges int64
	var sourceErr, handledErr error
	previousHandler := otel.GetErrorHandler()
	t.Cleanup(func() { otel.SetErrorHandler(previousHandler) })
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { handledErr = err }))
	i, err := metrics.New(meterProvider.Meter("test"), types.ProviderCalico, func(context.Context) (int64, error) {
		return edges, sourceErr
	})
	require.NoError(t, err)

	want := map[string]map[attribute.Set]int64{}
	put := func(name string, value int64, labels ...attribute.KeyValue) {
		if want[name] == nil {
			want[name] = map[attribute.Set]int64{}
		}
		want[name][attribute.NewSet(labels...)] = value
	}
	for _, provider := range []string{"istio", "cilium", "calico"} {
		label := attribute.String("provider", provider)
		put("network_enforcer_flows_observed_total", 0, label)
		put("network_enforcer_violations_recorded_total", 0, label)
		put("network_enforcer_learning_events_dropped_total", 0, label)
		put("network_enforcer_learned_edges", 0, label)
		put("network_enforcer_denies_total", 0, label, attribute.String("action", "monitor"))
		put("network_enforcer_denies_total", 0, label, attribute.String("action", "protect"))
	}
	put("network_enforcer_proposals_generated_total", 0, attribute.String("backend", "istio"))
	put("network_enforcer_proposals_generated_total", 0, attribute.String("backend", "kubernetes"))
	require.Equal(t, want, collectInstruments(t, reader))

	i.RecordFlow(ctx, types.ProviderIstio)
	i.RecordDeny(ctx, types.ProviderCilium, securityv1alpha1.WorkloadNetworkPolicyModeMonitor)
	i.RecordViolations(ctx, types.ProviderCalico, 3)
	i.RecordProposal(ctx, securityv1alpha1.PolicyBackendKubernetes)
	i.RecordDroppedLearningEvent(ctx, types.ProviderIstio)
	edges = 8
	put("network_enforcer_flows_observed_total", 1, attribute.String("provider", "istio"))
	put(
		"network_enforcer_denies_total",
		1,
		attribute.String("provider", "cilium"),
		attribute.String("action", "monitor"),
	)
	put("network_enforcer_violations_recorded_total", 3, attribute.String("provider", "calico"))
	put("network_enforcer_proposals_generated_total", 1, attribute.String("backend", "kubernetes"))
	put("network_enforcer_learning_events_dropped_total", 1, attribute.String("provider", "istio"))
	put("network_enforcer_learned_edges", 8, attribute.String("provider", "calico"))
	require.Equal(t, want, collectInstruments(t, reader))

	edges, sourceErr = 0, errors.New("failed to list proposals")
	require.Equal(t, want, collectInstruments(t, reader))
	require.ErrorIs(t, handledErr, sourceErr)
	sourceErr = nil
	put("network_enforcer_learned_edges", 0, attribute.String("provider", "calico"))
	require.Equal(t, want, collectInstruments(t, reader))
}

func collectInstruments(t *testing.T, reader *sdkmetric.ManualReader) map[string]map[attribute.Set]int64 {
	t.Helper()
	var snapshot metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &snapshot))
	require.Len(t, snapshot.ScopeMetrics, 1)
	got := map[string]map[attribute.Set]int64{}
	for _, m := range snapshot.ScopeMetrics[0].Metrics {
		require.Empty(t, m.Unit)
		require.NotEmpty(t, m.Description)
		values := map[attribute.Set]int64{}
		var points []metricdata.DataPoint[int64]
		switch data := m.Data.(type) {
		case metricdata.Sum[int64]:
			require.True(t, data.IsMonotonic)
			points = data.DataPoints
		case metricdata.Gauge[int64]:
			require.Equal(t, "network_enforcer_learned_edges", m.Name)
			points = data.DataPoints
		default:
			t.Fatalf("unexpected aggregation for %s: %T", m.Name, m.Data)
		}
		for _, point := range points {
			values[point.Attributes] = point.Value
		}
		got[m.Name] = values
	}
	require.ElementsMatch(t, metrics.MetricNames(), metricNames(got))
	return got
}

func metricNames(values map[string]map[attribute.Set]int64) []string {
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	return names
}

func TestNilInstruments(t *testing.T) {
	t.Parallel()
	var i *metrics.Instruments
	i.RecordFlow(t.Context(), types.ProviderIstio)
	i.RecordDeny(t.Context(), types.ProviderCilium, securityv1alpha1.WorkloadNetworkPolicyModeMonitor)
	i.RecordViolations(t.Context(), types.ProviderCalico, 3)
	i.RecordProposal(t.Context(), securityv1alpha1.PolicyBackendKubernetes)
	i.RecordDroppedLearningEvent(t.Context(), types.ProviderIstio)
}
