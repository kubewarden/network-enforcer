package scraper

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"

	agentv1 "github.com/kubewarden/network-enforcer/proto/agent/v1"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/istio"
	"github.com/kubewarden/network-enforcer/internal/metrics"
	"github.com/kubewarden/network-enforcer/internal/ringbuf"
	"github.com/kubewarden/network-enforcer/internal/types"
	"github.com/kubewarden/network-enforcer/internal/violation"
)

type LearningEnqueueFunc func(types.LearningEvent) bool

const (
	// Attribute keys shared with the ztunnel parser.
	srcIdentityKey  = "src.identity"
	dstNamespaceKey = "dst.namespace"
	dstNameKey      = "dst.name"
	dstPortKey      = "dst.port"

	spiffeURIPrefix = "spiffe://"
)

// IstioScraperConfig configures typed events pulled from discovered agents.
type IstioScraperConfig struct {
	ViolationBuffer         *ringbuf.Buffer[violation.Observation]
	EnqueueLearningEvent    LearningEnqueueFunc
	Logger                  *slog.Logger
	Instruments             *metrics.Instruments
	ViolationOtelLogger     otellog.Logger
	ViolationTracerProvider trace.TracerProvider
	Enricher                *istio.Enricher
	FlowDumperBuffer        *ringbuf.Buffer[json.RawMessage]
	MetricsRegisterer       prometheus.Registerer
	TracerProvider          trace.TracerProvider
}

// IstioScraper converts agent events into the existing learning and policy pipelines.
type IstioScraper struct {
	IstioScraperConfig

	pull                      IstioPullConfig
	jitter                    func(time.Duration, float64) time.Duration
	wait                      func(context.Context, time.Duration) bool
	now                       func() time.Time
	learningAggregation       *learningAggregation
	learningLookupsSuppressed prometheus.Counter
}

// NewIstioScraper creates a scraper for typed Istio agent events.
func NewIstioScraper(conf IstioScraperConfig) *IstioScraper {
	if conf.Logger == nil {
		conf.Logger = slog.Default()
	}
	s := &IstioScraper{
		IstioScraperConfig:  conf,
		jitter:              wait.Jitter,
		wait:                waitForDelay,
		now:                 time.Now,
		learningAggregation: newLearningAggregation(),
	}
	if conf.MetricsRegisterer != nil {
		counter, err := registerLearningLookupsSuppressed(conf.MetricsRegisterer)
		if err != nil {
			s.Logger.Error("Failed to register Istio learning aggregation metric", "error", err)
		} else {
			s.learningLookupsSuppressed = counter
		}
	}
	return s
}

func (s *IstioScraper) processEvent(ctx context.Context, event *agentv1.Event) {
	if event == nil {
		s.Logger.WarnContext(ctx, "Skipping nil Istio agent event")
		return
	}

	// A malformed debug payload must not interfere with processing the typed event.
	if raw := event.GetRawRecord(); len(raw) != 0 {
		dumpFlow(ctx, s.Logger, s.FlowDumperBuffer, json.RawMessage(raw))
	}

	switch kind := event.GetKind().(type) {
	case *agentv1.Event_Learn:
		if kind == nil || kind.Learn == nil {
			s.Logger.WarnContext(ctx, "Skipping Istio learning event with empty payload")
			return
		}
		s.Instruments.RecordFlow(ctx, types.ProviderIstio)
		s.enqueueLearningEvent(ctx, kind.Learn)
	case *agentv1.Event_Policy:
		if kind == nil || kind.Policy == nil {
			s.Logger.WarnContext(ctx, "Skipping Istio policy event with empty payload")
			return
		}
		s.Instruments.RecordFlow(ctx, types.ProviderIstio)
		if kind.Policy.GetMode() != agentv1.PolicyMode_POLICY_MODE_MONITOR &&
			kind.Policy.GetMode() != agentv1.PolicyMode_POLICY_MODE_PROTECT {
			s.Logger.WarnContext(ctx, "Skipping Istio policy event with unknown mode", "mode", kind.Policy.GetMode())
			return
		}
		s.recordPolicyEvent(ctx, event, kind.Policy)
	default:
		s.Logger.WarnContext(ctx, "Skipping Istio agent event with unknown kind")
	}
}

func (s *IstioScraper) enqueueLearningEvent(ctx context.Context, event *agentv1.LearnEvent) {
	dstPodName := event.GetDestinationName()
	dstNamespace := event.GetDestinationNamespace()
	dstPortAttr := event.GetDestinationPort()
	srcIdentity, hasSPIFFEPrefix := strings.CutPrefix(event.GetSourceIdentity(), spiffeURIPrefix)
	if dstPodName == "" || dstNamespace == "" || dstPortAttr == "" || !hasSPIFFEPrefix || srcIdentity == "" {
		s.Logger.WarnContext(ctx, "Skipping learning event with missing required fields",
			dstNameKey, dstPodName,
			dstNamespaceKey, dstNamespace,
			dstPortKey, dstPortAttr,
			srcIdentityKey, event.GetSourceIdentity(),
		)
		return
	}

	dstPort, err := parsePort(dstPortAttr)
	if err != nil {
		s.Logger.WarnContext(ctx, "Failed to parse destination port", "dstPort", dstPortAttr, "error", err)
		return
	}
	if s.Enricher == nil {
		s.Logger.ErrorContext(ctx, "Cannot send learning events without enricher")
		return
	}

	podKey := learningPodKey{namespace: dstNamespace, name: dstPodName}
	cacheable := s.learningAggregation != nil && !isLearningAggregationKeyTooLarge(podKey, srcIdentity)
	var generation uint64
	if cacheable {
		var cacheHit bool
		generation, cacheHit = s.learningAggregation.beginResolution(s.now, podKey, srcIdentity, dstPort)
		if cacheHit {
			if s.learningLookupsSuppressed != nil {
				s.learningLookupsSuppressed.Inc()
			}
			s.logLearningVerdict(ctx, podKey, srcIdentity, dstPort, learningEnqueueDuplicate, true)
			return
		}
	}

	dstWorkloadRef, ownerUID, err := s.Enricher.GetWorkloadRef(ctx,
		k8stypes.NamespacedName{Namespace: dstNamespace, Name: dstPodName})
	if err != nil {
		s.Logger.WarnContext(ctx, "Failed to get destination workload reference", "error", err)
		return
	}
	if !dstWorkloadRef.IsSupported() {
		s.Logger.DebugContext(ctx, "Skipping learning event with unsupported destination workload",
			"dstWorkloadRef", dstWorkloadRef)
		return
	}
	s.enqueueResolvedLearningEvent(ctx, podKey, generation, srcIdentity, dstPort, dstWorkloadRef, ownerUID, cacheable)
}

func (s *IstioScraper) enqueueResolvedLearningEvent(
	ctx context.Context,
	pod learningPodKey,
	generation uint64,
	identity string,
	port int32,
	dstWorkloadRef securityv1alpha1.WorkloadRef,
	ownerUID k8stypes.UID,
	cacheable bool,
) {
	learningEvent := types.LearningEvent{
		Source:   &securityv1alpha1.WorkloadRef{Identity: identity},
		Dest:     &dstWorkloadRef,
		DstPort:  port,
		Protocol: corev1.ProtocolTCP,
		Backend:  securityv1alpha1.PolicyBackendIstio,
	}
	if cacheable {
		workloadKey := learningWorkloadKey{
			namespace: dstWorkloadRef.Namespace,
			kind:      dstWorkloadRef.OwnerKind,
			name:      dstWorkloadRef.OwnerName,
			uid:       ownerUID,
		}
		tuple := learningTupleKey{workload: workloadKey, identity: identity, port: port}
		result := s.learningAggregation.enqueueResolved(s.now, generation, pod, tuple, func() bool {
			return ctx.Err() == nil && s.EnqueueLearningEvent != nil && s.EnqueueLearningEvent(learningEvent)
		})
		s.logLearningVerdict(ctx, pod, identity, port, result, false)
		if result == learningEnqueueRejected && ctx.Err() == nil {
			s.Logger.WarnContext(ctx, "Failed to enqueue learning event, channel is full")
		}
		return
	}

	if ctx.Err() != nil {
		return
	}
	if s.EnqueueLearningEvent == nil || !s.EnqueueLearningEvent(learningEvent) {
		s.Logger.WarnContext(ctx, "Failed to enqueue learning event, channel is full")
	}
}

func (s *IstioScraper) logLearningVerdict(
	ctx context.Context,
	pod learningPodKey,
	identity string,
	port int32,
	result learningEnqueueResult,
	lookupSkipped bool,
) {
	if s.Logger.Enabled(ctx, slog.LevelDebug) {
		s.Logger.DebugContext(ctx, "Evaluated Istio learning event",
			"verdict", result, "workloadLookupSkipped", lookupSkipped,
			dstNamespaceKey, pod.namespace, dstNameKey, pod.name,
			srcIdentityKey, identity, dstPortKey, port,
		)
	}
}

func (s *IstioScraper) recordPolicyEvent(ctx context.Context, event *agentv1.Event, policy *agentv1.PolicyEvent) {
	observation := policyEventToObservation(event, policy)
	if s.Enricher != nil {
		observation = s.Enricher.Enrich(ctx, s.Logger, observation)
	}
	if identity := policy.SourceIdentity; identity != nil {
		// ztunnel reports a SPIFFE URI over mTLS, and an empty value for a caller
		// outside the mesh. Leave the identity unknown for anything else instead
		// of publishing a value the rule principals could match by accident.
		observation.Source.Identity = ""
		if *identity != "" {
			srcIdentity, isSPIFFE := strings.CutPrefix(*identity, spiffeURIPrefix)
			if isSPIFFE {
				observation.Source.Identity = srcIdentity
			} else {
				s.Logger.WarnContext(ctx, "Ignoring source identity without a SPIFFE prefix",
					srcIdentityKey, *identity)
			}
		}
	}
	if observation.Source.Namespace == "" && observation.Source.OwnerKind == "" {
		// The source did not resolve to a pod (for example a caller from outside
		// the cluster). It is identified by its address alone, so key it by host:
		// keeping the ephemeral source port would make every reconnect a new
		// violation record.
		if host, _, err := net.SplitHostPort(observation.Source.OwnerName); err == nil {
			observation.Source.OwnerName = host
		}
	}
	denyCtx, span := violation.StartDenySpan(ctx, s.ViolationTracerProvider, types.ProviderIstio, observation)
	s.Instruments.RecordDeny(denyCtx, types.ProviderIstio, observation.Action)
	violation.EmitOtelLog(denyCtx, s.ViolationOtelLogger, observation)
	span.End()
	if s.ViolationBuffer != nil {
		if dropped := s.ViolationBuffer.Record(violation.WithDenyTrace(ctx, denyCtx, observation)); dropped {
			s.Logger.WarnContext(denyCtx, "Violation buffer is full, dropped the oldest violation")
		}
	}
}

func policyEventToObservation(event *agentv1.Event, policy *agentv1.PolicyEvent) violation.Observation {
	dstNamespace, dstName := splitNamespacedName(policy.GetDestinationNamespacedName())
	policyNamespace, policyName := splitNamespacedName(policy.GetPolicy())
	action := securityv1alpha1.WorkloadNetworkPolicyModeProtect
	if policy.GetMode() == agentv1.PolicyMode_POLICY_MODE_MONITOR {
		action = securityv1alpha1.WorkloadNetworkPolicyModeMonitor
	}
	return violation.Observation{
		Provider:               securityv1alpha1.PolicyBackendIstio,
		Direction:              networkingv1.PolicyTypeIngress,
		Timestamp:              timestampFromEvent(event),
		Source:                 securityv1alpha1.WorkloadRef{OwnerName: policy.GetSourceAddress()},
		Dest:                   securityv1alpha1.WorkloadRef{Namespace: dstNamespace, OwnerName: dstName},
		Protocol:               corev1.ProtocolTCP,
		Action:                 action,
		DenyingPolicyNamespace: policyNamespace,
		DenyingPolicyName:      policyName,
	}
}

// timestampFromEvent preserves valid timestamps, including the Unix epoch, and falls back when absent/invalid.
func timestampFromEvent(event *agentv1.Event) metav1.Time {
	observedAt := event.GetObservedAt()
	if observedAt != nil && observedAt.CheckValid() == nil {
		return metav1.NewTime(observedAt.AsTime())
	}
	return metav1.NewTime(time.Now())
}

func splitNamespacedName(namespacedName string) (string, string) {
	namespace, name, found := strings.Cut(namespacedName, "/")
	if !found {
		return "", namespacedName
	}
	return namespace, name
}
