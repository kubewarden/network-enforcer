package metrics

import (
	"context"
	"fmt"
	"sync"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/types"
)

const (
	flowsObserved         = "network_enforcer_flows_observed_total"
	denies                = "network_enforcer_denies_total"
	violationsRecorded    = "network_enforcer_violations_recorded_total"
	proposalsGenerated    = "network_enforcer_proposals_generated_total"
	learningEventsDropped = "network_enforcer_learning_events_dropped_total"
	learnedEdges          = "network_enforcer_learned_edges"

	providerKey attribute.Key = "provider"
	actionKey   attribute.Key = "action"
	backendKey  attribute.Key = "backend"
)

func MetricNames() []string {
	return []string{flowsObserved, denies, violationsRecorded, proposalsGenerated, learningEventsDropped, learnedEdges}
}

type LearnedEdgeSource func(context.Context) (int64, error)

type Instruments struct {
	flowsObserved         metric.Int64Counter
	denies                metric.Int64Counter
	violationsRecorded    metric.Int64Counter
	proposalsGenerated    metric.Int64Counter
	learningEventsDropped metric.Int64Counter

	activeProvider types.Provider
	learnedEdgesMu sync.Mutex
	learnedSource  LearnedEdgeSource
	lastKnownEdges int64
}

func New(meter metric.Meter, activeProvider types.Provider, source LearnedEdgeSource) (*Instruments, error) {
	i := &Instruments{}
	counters := []struct {
		name, description string
		instrument        *metric.Int64Counter
	}{
		{
			flowsObserved,
			"Flow messages received (Calico messages are aggregate updates, not individual connections)",
			&i.flowsObserved,
		},
		{denies, "Policy denial observations emitted", &i.denies},
		{
			violationsRecorded,
			"Violation observations included in committed policy status patches",
			&i.violationsRecorded,
		},
		{proposalsGenerated, "Policy proposals created or updated by learning", &i.proposalsGenerated},
		{learningEventsDropped, "Learning events dropped because the event channel was full", &i.learningEventsDropped},
	}
	for _, counter := range counters {
		instrument, err := meter.Int64Counter(counter.name, metric.WithDescription(counter.description))
		if err != nil {
			return nil, fmt.Errorf("creating %s: %w", counter.name, err)
		}
		*counter.instrument = instrument
	}

	providers := [...]types.Provider{types.ProviderIstio, types.ProviderCilium, types.ProviderCalico}
	ctx := context.Background()
	for _, provider := range providers {
		i.flowsObserved.Add(ctx, 0, metric.WithAttributes(providerKey.String(string(provider))))
		i.addDenies(ctx, provider, securityv1alpha1.WorkloadNetworkPolicyModeMonitor, 0)
		i.addDenies(ctx, provider, securityv1alpha1.WorkloadNetworkPolicyModeProtect, 0)
		i.RecordViolations(ctx, provider, 0)
		i.learningEventsDropped.Add(ctx, 0, metric.WithAttributes(providerKey.String(string(provider))))
	}
	for _, backend := range []securityv1alpha1.PolicyBackend{securityv1alpha1.PolicyBackendIstio, securityv1alpha1.PolicyBackendKubernetes} {
		i.proposalsGenerated.Add(ctx, 0, metric.WithAttributes(backendKey.String(string(backend))))
	}

	i.activeProvider = activeProvider
	i.learnedSource = source
	_, err := meter.Int64ObservableGauge(learnedEdges,
		metric.WithDescription("Unique directional edges in current learned policy proposals"),
		metric.WithInt64Callback(func(ctx context.Context, observer metric.Int64Observer) error {
			value := i.refreshLearnedEdges(ctx)
			for _, provider := range providers {
				var observed int64
				if provider == activeProvider {
					observed = value
				}
				observer.Observe(observed, metric.WithAttributes(providerKey.String(string(provider))))
			}
			return nil
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("creating %s: %w", learnedEdges, err)
	}
	return i, nil
}

func (i *Instruments) refreshLearnedEdges(ctx context.Context) int64 {
	i.learnedEdgesMu.Lock()
	defer i.learnedEdgesMu.Unlock()
	if i.learnedSource != nil {
		value, err := i.learnedSource(ctx)
		if err != nil {
			otel.Handle(fmt.Errorf("counting learned edges: %w", err))
		} else {
			i.lastKnownEdges = value
		}
	}
	return i.lastKnownEdges
}

func validProvider(provider types.Provider) bool {
	switch provider {
	case types.ProviderIstio, types.ProviderCilium, types.ProviderCalico:
		return true
	default:
		return false
	}
}

func (i *Instruments) RecordFlow(ctx context.Context, provider types.Provider) {
	if i != nil && validProvider(provider) {
		i.flowsObserved.Add(ctx, 1, metric.WithAttributes(providerKey.String(string(provider))))
	}
}

func (i *Instruments) RecordDeny(
	ctx context.Context,
	provider types.Provider,
	action securityv1alpha1.WorkloadNetworkPolicyMode,
) {
	if i != nil && validProvider(provider) &&
		(action == securityv1alpha1.WorkloadNetworkPolicyModeMonitor || action == securityv1alpha1.WorkloadNetworkPolicyModeProtect) {
		i.addDenies(ctx, provider, action, 1)
	}
}

func (i *Instruments) addDenies(
	ctx context.Context,
	provider types.Provider,
	action securityv1alpha1.WorkloadNetworkPolicyMode,
	count int64,
) {
	i.denies.Add(
		ctx,
		count,
		metric.WithAttributes(providerKey.String(string(provider)), actionKey.String(string(action))),
	)
}

func (i *Instruments) RecordViolations(ctx context.Context, provider types.Provider, count int64) {
	if i != nil && validProvider(provider) {
		i.violationsRecorded.Add(ctx, count, metric.WithAttributes(providerKey.String(string(provider))))
	}
}

func (i *Instruments) RecordProposal(ctx context.Context, backend securityv1alpha1.PolicyBackend) {
	if i != nil &&
		(backend == securityv1alpha1.PolicyBackendIstio || backend == securityv1alpha1.PolicyBackendKubernetes) {
		i.proposalsGenerated.Add(ctx, 1, metric.WithAttributes(backendKey.String(string(backend))))
	}
}

func (i *Instruments) RecordDroppedLearningEvent(ctx context.Context, provider types.Provider) {
	if i != nil && validProvider(provider) {
		i.learningEventsDropped.Add(ctx, 1, metric.WithAttributes(providerKey.String(string(provider))))
	}
}
