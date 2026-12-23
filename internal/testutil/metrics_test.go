package testutil

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/types"
)

func TestMetricAssertionHelpers(t *testing.T) {
	t.Parallel()
	instruments, reader := NewMetricInstruments(t, types.ProviderIstio)
	require.NotNil(t, instruments)
	instruments.RecordFlow(t.Context(), types.ProviderIstio)
	instruments.RecordDeny(
		t.Context(),
		types.ProviderIstio,
		securityv1alpha1.WorkloadNetworkPolicyModeMonitor,
	)
	AssertCounter(t, reader, "network_enforcer_flows_observed_total", 1, attribute.String("provider", "istio"))
	AssertCounter(
		t,
		reader,
		"network_enforcer_denies_total",
		1,
		attribute.String("provider", "istio"),
		attribute.String("action", "monitor"),
	)
}

func TestMetricAssertionHelpersForAllProviders(t *testing.T) {
	t.Parallel()
	for _, provider := range []types.Provider{types.ProviderIstio, types.ProviderCilium, types.ProviderCalico} {
		t.Run(string(provider), func(t *testing.T) {
			t.Parallel()
			instruments, reader := NewMetricInstruments(t, provider)
			instruments.RecordFlow(t.Context(), provider)
			AssertCounter(
				t,
				reader,
				"network_enforcer_flows_observed_total",
				1,
				attribute.String("provider", string(provider)),
			)
		})
	}
}
