package scraper

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"k8s.io/apimachinery/pkg/runtime"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/controller"
	"github.com/kubewarden/network-enforcer/internal/ringbuf"
	pb "github.com/kubewarden/network-enforcer/internal/scraper/goldmane"
	"github.com/kubewarden/network-enforcer/internal/testutil"
	"github.com/kubewarden/network-enforcer/internal/types"
	"github.com/kubewarden/network-enforcer/internal/violation"
	agentv1 "github.com/kubewarden/network-enforcer/proto/agent/v1"
)

func TestCalicoHandleFlowRecordsAggregateMessagesAndDenies(t *testing.T) {
	t.Parallel()
	pod, owner := newLearningObjects("http-server-def456-pod", "server", map[string]string{"app": "server"})
	srcPod, srcOwner := newLearningObjects("http-client-abc123-pod", "client", map[string]string{"app": "client"})
	client := newLearningTestClient(t, pod, owner, srcPod, srcOwner)
	instruments, reader := testutil.NewMetricInstruments(t, types.ProviderCalico)
	buffer := ringbuf.NewWithSize[violation.Observation](1)
	enqueue := controller.NewLearningReconcilerWithMetrics(nil, client.Scheme(), nil, nil, nil, nil, types.ProviderCalico, instruments).
		GetEnqueueFunc()
	for enqueue(types.LearningEvent{}) {
	}
	s := NewCalicoScraper(CalicoScraperConfig{
		Client:               client,
		Logger:               slog.New(slog.DiscardHandler),
		ViolationBuffer:      buffer,
		Instruments:          instruments,
		EnqueueLearningEvent: enqueue,
	})
	denied := calicoFlowResult(denyDstWorkloadKey())
	s.handleFlow(t.Context(), denied)
	s.handleFlow(t.Context(), denied)
	pass := allowDstWorkloadKey()
	pass.Action = pb.Action_Pass
	s.handleFlow(t.Context(), calicoFlowResult(pass))
	s.handleFlow(t.Context(), &pb.FlowResult{})
	s.handleFlow(t.Context(), calicoFlowResult(allowDstWorkloadKey()))
	observations := buffer.Drain()
	require.Len(t, observations, 1)
	require.Equal(t, securityv1alpha1.PolicyBackendKubernetes, observations[0].Provider)
	provider := attribute.String("provider", "calico")
	testutil.AssertCounter(t, reader, "network_enforcer_flows_observed_total", 5, provider)
	testutil.AssertCounter(
		t,
		reader,
		"network_enforcer_denies_total",
		2,
		provider,
		attribute.String("action", "protect"),
	)
	testutil.AssertCounter(t, reader, "network_enforcer_learning_events_dropped_total", 2, provider)
}

func TestIstioProcessEventRecordsFlowsDeniesAndRealChannelDrops(t *testing.T) {
	t.Parallel()
	pod, owner := newLearningObjects("server-0", "server", map[string]string{"app": "server"})
	client := newLearningTestClient(t, pod, owner)
	instruments, reader := testutil.NewMetricInstruments(t, types.ProviderIstio)
	reconciler := controller.NewLearningReconcilerWithMetrics(
		nil,
		runtime.NewScheme(),
		nil,
		nil,
		nil,
		nil,
		types.ProviderIstio,
		instruments,
	)
	enqueue := reconciler.GetEnqueueFunc()
	s := newLearningTestScraper(client, enqueue, nil)
	s.Instruments = instruments
	provider := attribute.String("provider", "istio")

	learn := newLearningEvent(pod.Name, "client", "8080")
	s.processEvent(t.Context(), learn)
	for enqueue(types.LearningEvent{}) {
	}
	testutil.AssertCounter(t, reader, "network_enforcer_learning_events_dropped_total", 1, provider)
	s.processEvent(t.Context(), learn)
	s.processEvent(t.Context(), newLearningEvent(pod.Name, "client", "not-a-port"))
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	s.processEvent(canceled, newLearningEvent(pod.Name, "canceled-client", "8080"))
	s.EnqueueLearningEvent = nil
	s.processEvent(t.Context(), newLearningEvent(pod.Name, "without-callback", "8080"))
	testutil.AssertCounter(t, reader, "network_enforcer_learning_events_dropped_total", 1, provider)

	s.EnqueueLearningEvent = enqueue
	s.processEvent(t.Context(), newLearningEvent(pod.Name, "other-client", "8080"))
	s.processEvent(
		t.Context(),
		newLearningEvent(pod.Name, strings.Repeat("a", maxLearningAggregationKeyBytes+1), "8080"),
	)
	testutil.AssertCounter(t, reader, "network_enforcer_learning_events_dropped_total", 3, provider)

	s.processEvent(t.Context(), nil)
	s.processEvent(t.Context(), &agentv1.Event{})
	s.processEvent(t.Context(), &agentv1.Event{Kind: &agentv1.Event_Learn{}})
	s.processEvent(t.Context(), &agentv1.Event{Kind: &agentv1.Event_Policy{}})
	s.processEvent(t.Context(), typedPolicy(agentv1.PolicyMode_POLICY_MODE_UNSPECIFIED, nil, nil))
	s.processEvent(t.Context(), typedPolicy(agentv1.PolicyMode_POLICY_MODE_PROTECT, nil, nil))
	s.processEvent(t.Context(), typedPolicy(agentv1.PolicyMode_POLICY_MODE_MONITOR, nil, nil))
	testutil.AssertCounter(t, reader, "network_enforcer_flows_observed_total", 10, provider)
	testutil.AssertCounter(
		t,
		reader,
		"network_enforcer_denies_total",
		1,
		provider,
		attribute.String("action", "protect"),
	)
	testutil.AssertCounter(
		t,
		reader,
		"network_enforcer_denies_total",
		1,
		provider,
		attribute.String("action", "monitor"),
	)
}
