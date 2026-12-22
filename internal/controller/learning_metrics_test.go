package controller

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/testutil"
	"github.com/kubewarden/network-enforcer/internal/types"
)

func TestLearningReconcilerRecordsProposalChanges(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		backend  securityv1alpha1.PolicyBackend
		provider types.Provider
		changes  int64
	}{
		{securityv1alpha1.PolicyBackendIstio, types.ProviderIstio, 1},
		{securityv1alpha1.PolicyBackendKubernetes, types.ProviderCilium, 2},
	} {
		t.Run(string(tc.backend), func(t *testing.T) {
			t.Parallel()
			src, dst := newDeployment("client"), newDeployment("server")
			r := newTestLearningReconciler(t, []client.Object{src, dst})
			instruments, reader := testutil.NewMetricInstruments(t, tc.provider)
			r.provider, r.instruments = tc.provider, instruments
			evt := types.LearningEvent{
				Backend: tc.backend, DstPort: 80, Protocol: corev1.ProtocolTCP,
				Source: &securityv1alpha1.WorkloadRef{
					Namespace: src.Namespace, OwnerKind: securityv1alpha1.WorkloadKindDeployment,
					OwnerName: src.Name, Selector: *src.Spec.Selector, Identity: "cluster.local/ns/default/sa/client",
				},
				Dest: &securityv1alpha1.WorkloadRef{
					Namespace: dst.Namespace, OwnerKind: securityv1alpha1.WorkloadKindDeployment,
					OwnerName: dst.Name, Selector: *dst.Spec.Selector,
				},
			}
			for idx, port := range []int32{80, 443, 443} {
				evt.DstPort = port
				_, err := r.Reconcile(t.Context(), evt)
				require.NoError(t, err)
				testutil.AssertCounter(t, reader, "network_enforcer_proposals_generated_total",
					int64(min(idx+1, 2))*tc.changes, attribute.String("backend", string(tc.backend)))
			}
		})
	}
}

func TestNewLearningReconcilerDefaultsToNoMetrics(t *testing.T) {
	t.Parallel()
	r := NewLearningReconciler(nil, runtime.NewScheme(), nil, nil, nil)
	require.NotNil(t, r)
	require.Empty(t, r.provider)
	require.Nil(t, r.instruments)
}

func TestLearningReconcilerRecordsChannelFullAndMonitorDenial(t *testing.T) {
	t.Parallel()
	r := newTestLearningReconciler(t, nil)
	instruments, reader := testutil.NewMetricInstruments(t, types.ProviderCalico)
	r.provider, r.instruments = types.ProviderCalico, instruments
	r.eventChan = make(chan event.TypedGenericEvent[types.LearningEvent], 1)
	enqueue := r.GetEnqueueFunc()
	evt := types.LearningEvent{Source: &securityv1alpha1.WorkloadRef{}, Dest: &securityv1alpha1.WorkloadRef{}}
	require.True(t, enqueue(evt))
	require.False(t, enqueue(evt))
	<-r.eventChan
	require.True(t, enqueue(evt))
	provider := attribute.String("provider", "calico")
	testutil.AssertCounter(t, reader, "network_enforcer_learning_events_dropped_total", 1, provider)

	policy := securityv1alpha1.WorkloadNetworkPolicy{
		Name: "monitor",
		Spec: securityv1alpha1.WorkloadNetworkPolicySpec{
			PolicyBackendSpec: securityv1alpha1.PolicyBackendSpec{Kubernetes: &networkingv1.NetworkPolicySpec{}},
		},
	}
	subject := &securityv1alpha1.WorkloadRef{Namespace: "ns", OwnerName: "server"}
	peer := &securityv1alpha1.WorkloadRef{Namespace: "ns", OwnerName: "client"}
	require.NoError(
		t,
		r.evaluateMonitorViolation(
			t.Context(),
			policy,
			subject,
			peer,
			corev1.ProtocolTCP,
			networkingv1.PolicyTypeIngress,
			80,
		),
	)
	testutil.AssertCounter(
		t,
		reader,
		"network_enforcer_denies_total",
		1,
		provider,
		attribute.String("action", "monitor"),
	)
	require.Len(t, r.violationBuffer.Drain(), 1)
}
