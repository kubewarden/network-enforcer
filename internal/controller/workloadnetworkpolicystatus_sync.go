package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/trace"
	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/metrics"
	"github.com/kubewarden/network-enforcer/internal/ringbuf"
	"github.com/kubewarden/network-enforcer/internal/telemetry"
	enforcertypes "github.com/kubewarden/network-enforcer/internal/types"
	"github.com/kubewarden/network-enforcer/internal/violation"
	"github.com/kubewarden/network-enforcer/internal/workload"
)

const (
	eventNamePolicyViolationAcknowledged = "policy_violation_acknowledged"

	statusSyncScope             = "internal/controller"
	statusSyncAcknowledgedCount = attribute.Key("network_enforcer.status_sync.acknowledged_violation_count")
	statusSyncCommitted         = attribute.Key("network_enforcer.status_sync.status_committed")
	maxStatusPatchAttempts      = 3
)

// +kubebuilder:rbac:groups=networkenforcer.kubewarden.io,resources=workloadnetworkpolicies/status,verbs=get;patch;update

// WorkloadNetworkPolicyStatusSync drains buffered violation observations, correlates denies
// to the owning WNP, and writes status/annotations via two-phase patch.
// When eventLogger is set it emits policy_violation_acknowledged after a
// successful status patch (ordering guard, no duplicate logs on retry).
type WorkloadNetworkPolicyStatusSync struct {
	client.Client

	// APIReader bypasses the manager cache; nil falls back to Client.
	APIReader client.Reader

	updateInterval  time.Duration
	eventLogger     otellog.Logger
	logger          *slog.Logger
	violationBuffer *ringbuf.Buffer[violation.Observation]
	// metrics counts unattributed violations and attribution disagreements;
	// nil disables counting.
	metrics                 *attributionMetrics
	provider                enforcertypes.Provider
	instruments             *metrics.Instruments
	tracerProvider          trace.TracerProvider
	violationTracerProvider trace.TracerProvider
	violationTraces         map[types.NamespacedName]policyViolationTraces
}

type policyViolationTraces struct {
	uid     types.UID
	entries map[int64]violationTrace
}

type violationTrace struct {
	key       securityv1alpha1.ViolationRecordKey
	timestamp time.Time
	carrier   telemetry.TraceCarrier
}

type violationBatch struct {
	records  []securityv1alpha1.ViolationRecord
	carriers []telemetry.TraceCarrier
}

type WorkloadNetworkPolicyStatusSyncConfig struct {
	UpdateInterval time.Duration
	// EventLogger for OTLP policy_violation_acknowledged; nil = disabled.
	EventLogger     otellog.Logger
	ViolationBuffer *ringbuf.Buffer[violation.Observation]
	// MetricsRegisterer registers the violation attribution counters; nil
	// disables them.
	MetricsRegisterer       prometheus.Registerer
	Provider                enforcertypes.Provider
	Instruments             *metrics.Instruments
	ViolationTracerProvider trace.TracerProvider
}

func NewWorkloadNetworkPolicyStatusSync(
	c client.Client,
	apiReader client.Reader,
	logger *slog.Logger,
	config *WorkloadNetworkPolicyStatusSyncConfig,
) (*WorkloadNetworkPolicyStatusSync, error) {
	if config.UpdateInterval <= 0 {
		return nil, fmt.Errorf("invalid update interval: %v", config.UpdateInterval)
	}

	var m *attributionMetrics
	if config.MetricsRegisterer != nil {
		var err error
		if m, err = registerAttributionMetrics(config.MetricsRegisterer); err != nil {
			return nil, err
		}
	}

	return &WorkloadNetworkPolicyStatusSync{
		Client:                  c,
		APIReader:               apiReader,
		updateInterval:          config.UpdateInterval,
		eventLogger:             config.EventLogger,
		logger:                  logger.With("logger", "WorkloadNetworkPolicyStatusSync"),
		violationBuffer:         config.ViolationBuffer,
		metrics:                 m,
		provider:                config.Provider,
		instruments:             config.Instruments,
		violationTracerProvider: config.ViolationTracerProvider,
	}, nil
}

// Start implements manager.Runnable. Runs the periodic sync loop.
func (r *WorkloadNetworkPolicyStatusSync) Start(ctx context.Context) error {
	interval := r.updateInterval
	r.logger.InfoContext(ctx, "Starting with", "interval", interval.String())

	for {
		select {
		case <-ctx.Done():
			r.logger.InfoContext(ctx, "Closing")
			return nil
		case <-time.After(interval):
			_ = r.sync(ctx)
		}
	}
}

// sync runs one cycle: list policies, drain observations, correlate, patch.
func (r *WorkloadNetworkPolicyStatusSync) sync(ctx context.Context) error {
	ctx, span := telemetry.TracerFor(r.tracerProvider, statusSyncScope).Start(ctx, "status-sync", trace.WithNewRoot())
	defer span.End()
	fail := func(err error) error {
		if isStatusSyncCancellation(ctx, err) {
			r.logger.InfoContext(ctx, "Stopped status sync during shutdown")
			return err
		}
		r.logger.ErrorContext(ctx, "Failed to sync", "err", err)
		return recordStatusSyncError(ctx, span, err)
	}

	var wnpList securityv1alpha1.WorkloadNetworkPolicyList
	if err := r.List(ctx, &wnpList); err != nil {
		return fail(fmt.Errorf("failed to list WorkloadNetworkPolicies: %w", err))
	}
	span.SetAttributes(attribute.Int("network_enforcer.status_sync.listed_policy_count", len(wnpList.Items)))

	// Build index of WNP by NamespacedName for quick lookup.
	wnpByKey := make(map[types.NamespacedName]*securityv1alpha1.WorkloadNetworkPolicy, len(wnpList.Items))
	for i := range wnpList.Items {
		key := types.NamespacedName{Namespace: wnpList.Items[i].Namespace, Name: wnpList.Items[i].Name}
		wnpByKey[key] = &wnpList.Items[i]
	}
	for key := range r.violationTraces {
		if _, found := wnpByKey[key]; !found {
			delete(r.violationTraces, key)
		}
	}

	// Build ownership index: NetworkPolicy key -> owning WNP key.
	ownedIndex, indexErr := r.buildOwnershipIndex(ctx, wnpByKey)
	if indexErr != nil {
		return fail(fmt.Errorf("failed to build ownership index: %w", indexErr))
	}

	// Group scraped observations by the owning WNP. Observations are already
	// enriched at scrape time (source/dest workload + SPIFFE identity), so the
	// controller only correlates them here; it no longer resolves workloads.
	// The buffer is drained even when no WNP exists so those observations are
	// counted as unattributed.
	observations := r.violationBuffer.Drain()
	span.SetAttributes(attribute.Int("network_enforcer.status_sync.drained_observation_count", len(observations)))
	duplicates := duplicateTargets(wnpByKey)
	violationsByWNP := r.correlateViolationsToWNPs(ctx, observations, ownedIndex, wnpByKey, duplicates)
	span.SetAttributes(attribute.Int("network_enforcer.status_sync.correlated_policy_count", len(violationsByWNP)))

	if len(wnpByKey) == 0 {
		r.logger.DebugContext(ctx, "No WorkloadNetworkPolicies found, skipping status update")
		return nil
	}

	// Process every WNP: those with scraped violations get them merged;
	// those without still get clearAllowedViolations + acknowledgeViolationsFromAnnotations.
	for key, wnp := range wnpByKey {
		if err := r.processWorkloadNetworkPolicy(ctx, wnp, violationsByWNP[key]); err != nil {
			if isStatusSyncCancellation(ctx, err) {
				r.logger.InfoContext(ctx, "Stopped status sync during shutdown", "policy", key)
				return nil
			}
			const message = "Failed to process WorkloadNetworkPolicy"
			span.RecordError(err)
			span.SetStatus(codes.Error, message)
			r.logger.ErrorContext(ctx, message, "err", err, "policy", key)
		}
	}

	return nil
}

// buildOwnershipIndex maps NetworkPolicy keys to their owning WNP key.
func (r *WorkloadNetworkPolicyStatusSync) buildOwnershipIndex(
	ctx context.Context,
	wnpByKey map[types.NamespacedName]*securityv1alpha1.WorkloadNetworkPolicy,
) (map[types.NamespacedName]*types.NamespacedName, error) {
	var npList networkingv1.NetworkPolicyList
	if err := r.List(ctx, &npList); err != nil {
		return nil, fmt.Errorf("failed to list NetworkPolicies: %w", err)
	}

	apiVersion := securityv1alpha1.GroupVersion.String()
	wnpKind := "WorkloadNetworkPolicy"

	index := make(map[types.NamespacedName]*types.NamespacedName, len(npList.Items))
	for _, np := range npList.Items {
		npKey := types.NamespacedName{Namespace: np.Namespace, Name: np.Name}
		if wnpKey, ok := findWNPOwnerRef(
			np.OwnerReferences, np.Namespace, apiVersion, wnpKind, wnpByKey,
		); ok {
			index[npKey] = &wnpKey
		} else {
			// we store a nil pointer to indicate no owner
			index[npKey] = nil
		}
	}
	return index, nil
}

// findWNPOwnerRef returns the owning WNP NamespacedName from a
// NetworkPolicy's OwnerReferences that matches a known WNP.
func findWNPOwnerRef(
	refs []metav1.OwnerReference,
	namespace, apiVersion, kind string,
	wnpByKey map[types.NamespacedName]*securityv1alpha1.WorkloadNetworkPolicy,
) (types.NamespacedName, bool) {
	for _, ref := range refs {
		if ref.Controller != nil && *ref.Controller &&
			ref.APIVersion == apiVersion &&
			ref.Kind == kind {
			wnpKey := types.NamespacedName{Namespace: namespace, Name: ref.Name}
			if _, ok := wnpByKey[wnpKey]; ok {
				return wnpKey, true
			}
		}
	}
	return types.NamespacedName{}, false
}

// correlateViolationsToWNPs groups scraped observations by the WNP they are
// attributed to (see attributeViolation). Unattributed observations are counted
// and dropped.
func (r *WorkloadNetworkPolicyStatusSync) correlateViolationsToWNPs(
	ctx context.Context,
	scraped []violation.Observation,
	ownedIndex map[types.NamespacedName]*types.NamespacedName,
	wnpByKey map[types.NamespacedName]*securityv1alpha1.WorkloadNetworkPolicy,
	duplicates map[wnpTarget]struct{},
) map[types.NamespacedName]violationBatch {
	result := make(map[types.NamespacedName]violationBatch)

	for _, obs := range scraped {
		wnpKey, reason := r.attributeViolation(ctx, obs, ownedIndex, wnpByKey, duplicates)
		if reason != "" {
			if reason == unattributedReasonLookupFailed {
				trace.SpanFromContext(ctx).
					SetStatus(codes.Error, "Failed to look up WorkloadNetworkPolicy for attribution")
			}
			r.metrics.recordUnattributed(obs, reason)
			r.logger.DebugContext(ctx, "Could not attribute violation to a WorkloadNetworkPolicy",
				"reason", reason,
				"direction", obs.Direction,
				"source", obs.Source,
				"destination", obs.Dest,
				"reportedPolicyNamespace", obs.DenyingPolicyNamespace,
				"reportedPolicyName", obs.DenyingPolicyName)
			continue
		}

		violationInfo := obs.ViolationInfo
		// The record always names the WNP it belongs to, which may differ from
		// the reported enforcing object (or be absent from the observation).
		violationInfo.DenyingPolicyNamespace = wnpKey.Namespace
		violationInfo.DenyingPolicyName = wnpKey.Name
		batch := result[wnpKey]
		batch.add(securityv1alpha1.ViolationRecord{ViolationInfo: violationInfo}, obs.TraceCarrier)
		result[wnpKey] = batch
	}

	return result
}

// attributeViolation resolves the WorkloadNetworkPolicy an observation belongs
// to. It returns the WNP key and an empty reason on success, or the
// unattributed reason otherwise. The chain is:
//
//  0. When more than one WNP targets the subject workload in that direction,
//     the violation is unattributed, regardless of the reported enforcing
//     object.
//  1. The enforcing object reported by the data plane, when its owning WNP is
//     verified against the ownership index and targets the subject workload.
//  2. Otherwise, the WNP whose (targetRef, direction) matches the subject.
//  3. Otherwise, the violation is unattributed.
func (r *WorkloadNetworkPolicyStatusSync) attributeViolation(
	ctx context.Context,
	obs violation.Observation,
	ownedIndex map[types.NamespacedName]*types.NamespacedName,
	wnpByKey map[types.NamespacedName]*securityv1alpha1.WorkloadNetworkPolicy,
	duplicates map[wnpTarget]struct{},
) (types.NamespacedName, string) {
	subject, hasSubject := violationSubject(obs)

	if hasSubject {
		key := wnpTarget{
			namespace: subject.Namespace,
			target:    workload.WNPTargetIndexKey(subject.OwnerKind, subject.OwnerName, obs.Direction),
		}
		if _, duplicated := duplicates[key]; duplicated {
			return types.NamespacedName{}, unattributedReasonDuplicateTargetPolicy
		}
	}

	if reportedWNP, ok := r.reportedOwningWNP(ctx, obs, ownedIndex, wnpByKey); ok && hasSubject {
		if wnpKey, reason, resolved := r.attributeReportedPolicy(ctx, obs, reportedWNP, subject); resolved {
			return wnpKey, reason
		}
	}

	if !hasSubject {
		return types.NamespacedName{}, unattributedReasonUnknownSubject
	}

	wnp, err := workload.LookupWNPByTarget(
		ctx, r.Client, subject.Namespace, subject.OwnerKind, subject.OwnerName, obs.Direction,
	)
	switch {
	case errors.Is(err, workload.ErrTargetNotFound):
		return types.NamespacedName{}, unattributedReasonNoTargetPolicy
	case errors.Is(err, workload.ErrDuplicateTarget):
		return types.NamespacedName{}, unattributedReasonDuplicateTargetPolicy
	case err != nil:
		r.logger.ErrorContext(ctx, "Failed to look up WorkloadNetworkPolicy by targetRef",
			"err", err, "subject", subject)
		return types.NamespacedName{}, unattributedReasonLookupFailed
	}

	// The cache may already hold a WNP that is not in this cycle's snapshot.
	wnpKey := wnp.NamespacedName()
	if _, ok := wnpByKey[wnpKey]; !ok {
		return types.NamespacedName{}, unattributedReasonNoTargetPolicy
	}
	return wnpKey, ""
}

// attributeReportedPolicy resolves the violation from the enforcing object
// reported by the data plane. It reports false when the reported owner does
// not target the subject in the observed direction, so attribution falls back
// to the targetRef lookup.
func (r *WorkloadNetworkPolicyStatusSync) attributeReportedPolicy(
	ctx context.Context,
	obs violation.Observation,
	reportedWNP *securityv1alpha1.WorkloadNetworkPolicy,
	subject securityv1alpha1.WorkloadRef,
) (types.NamespacedName, string, bool) {
	targetsSubject := reportedWNP.Namespace == subject.Namespace &&
		reportedWNP.Spec.TargetRef.Kind == subject.OwnerKind &&
		reportedWNP.Spec.TargetRef.Name == subject.OwnerName
	if !targetsSubject {
		r.metrics.recordDisagreement(obs)
		r.logger.InfoContext(ctx, "Reported policy is owned by a WorkloadNetworkPolicy targeting another workload, "+
			"attributing violation to the subject; pod selectors likely overlap",
			"reportedPolicyNamespace", obs.DenyingPolicyNamespace,
			"reportedPolicyName", obs.DenyingPolicyName,
			"owningPolicy", reportedWNP.NamespacedName().String(),
			"subject", subject)
		return types.NamespacedName{}, "", false
	}
	if reportedWNP.Spec.Direction != obs.Direction {
		return types.NamespacedName{}, "", false
	}

	duplicated, err := r.targetDuplicated(ctx, subject, obs.Direction)
	if err != nil {
		r.logger.ErrorContext(ctx, "Failed to verify WorkloadNetworkPolicy uniqueness",
			"err", err, "subject", subject)
		return types.NamespacedName{}, unattributedReasonLookupFailed, true
	}
	if duplicated {
		return types.NamespacedName{}, unattributedReasonDuplicateTargetPolicy, true
	}
	return reportedWNP.NamespacedName(), "", true
}

// targetDuplicated reports whether the cache currently holds more than one
// WNP targeting the subject workload in the given direction.
func (r *WorkloadNetworkPolicyStatusSync) targetDuplicated(
	ctx context.Context,
	subject securityv1alpha1.WorkloadRef,
	direction networkingv1.PolicyType,
) (bool, error) {
	_, err := workload.LookupWNPByTarget(
		ctx, r.Client, subject.Namespace, subject.OwnerKind, subject.OwnerName, direction,
	)
	switch {
	case errors.Is(err, workload.ErrDuplicateTarget):
		return true, nil
	case errors.Is(err, workload.ErrTargetNotFound):
		return false, nil
	case err != nil:
		return false, err
	default:
		return false, nil
	}
}

// wnpTarget identifies a (namespace, targetRef, direction) tuple.
type wnpTarget struct {
	namespace string
	target    string
}

func wnpTargetKey(wnp *securityv1alpha1.WorkloadNetworkPolicy) (wnpTarget, bool) {
	ref := wnp.Spec.TargetRef
	if ref.Kind == "" || ref.Name == "" || wnp.Spec.Direction == "" {
		return wnpTarget{}, false
	}
	return wnpTarget{
		namespace: wnp.Namespace,
		target:    workload.WNPTargetIndexKey(ref.Kind, ref.Name, wnp.Spec.Direction),
	}, true
}

// duplicateTargets returns the tuples targeted by more than one WNP in the
// given snapshot.
func duplicateTargets(
	wnpByKey map[types.NamespacedName]*securityv1alpha1.WorkloadNetworkPolicy,
) map[wnpTarget]struct{} {
	counts := make(map[wnpTarget]int, len(wnpByKey))
	for _, wnp := range wnpByKey {
		if key, ok := wnpTargetKey(wnp); ok {
			counts[key]++
		}
	}

	duplicates := make(map[wnpTarget]struct{}, len(counts))
	for key, count := range counts {
		if count > 1 {
			duplicates[key] = struct{}{}
		}
	}
	return duplicates
}

// violationSubject returns the workload the violated policy selects: the
// source for egress, the destination for ingress. It is never the peer, so an
// off-cluster egress destination does not prevent attribution. It reports false
// when the direction is unknown or the subject is not a supported workload.
func violationSubject(obs violation.Observation) (securityv1alpha1.WorkloadRef, bool) {
	var subject securityv1alpha1.WorkloadRef
	switch obs.Direction {
	case networkingv1.PolicyTypeEgress:
		subject = obs.Source
	case networkingv1.PolicyTypeIngress:
		subject = obs.Dest
	default:
		return securityv1alpha1.WorkloadRef{}, false
	}
	if subject.Namespace == "" || subject.OwnerName == "" || !subject.IsSupported() {
		return securityv1alpha1.WorkloadRef{}, false
	}
	return subject, true
}

// reportedOwningWNP returns the WNP owning the enforcing object reported in the
// observation. A reported Istio AuthorizationPolicy or NetworkPolicy must be
// controlled by a known WNP. A Kubernetes report with no NetworkPolicy behind
// it (monitor mode deletes it) is accepted when a WNP with that name exists.
func (r *WorkloadNetworkPolicyStatusSync) reportedOwningWNP(
	ctx context.Context,
	obs violation.Observation,
	ownedIndex map[types.NamespacedName]*types.NamespacedName,
	wnpByKey map[types.NamespacedName]*securityv1alpha1.WorkloadNetworkPolicy,
) (*securityv1alpha1.WorkloadNetworkPolicy, bool) {
	if obs.DenyingPolicyName == "" {
		return nil, false
	}
	reported := types.NamespacedName{Namespace: obs.DenyingPolicyNamespace, Name: obs.DenyingPolicyName}

	// Istio reports name an AuthorizationPolicy, which the controller renders
	// with its WNP's name: trust it only if that WNP controls it.
	if obs.Provider == securityv1alpha1.PolicyBackendIstio {
		var ap istiosecurityv1.AuthorizationPolicy
		wnp, ok := wnpByKey[reported]
		if !ok || r.Get(ctx, reported, &ap) != nil || !metav1.IsControlledBy(&ap, wnp) {
			r.logger.DebugContext(ctx,
				"Reported AuthorizationPolicy is not managed by a WorkloadNetworkPolicy",
				"reportedPolicy", reported.String())
			return nil, false
		}
		return wnp, true
	}

	// Kubernetes reports name a NetworkPolicy: when it exists, trust it only if
	// a known WNP controls it, and attribute to that owner.
	if owner, found := ownedIndex[reported]; found {
		if owner == nil {
			r.logger.DebugContext(ctx,
				"Reported NetworkPolicy is not managed by a WorkloadNetworkPolicy",
				"reportedPolicy", reported.String())
			return nil, false
		}
		// findWNPOwnerRef only indexes owners present in wnpByKey.
		return wnpByKey[*owner], true
	}

	// No NetworkPolicy exists, the reported name is then the WNP name.
	if wnp, ok := wnpByKey[reported]; ok {
		return wnp, true
	}
	r.logger.DebugContext(ctx,
		"Reported policy is not managed by a WorkloadNetworkPolicy",
		"reportedPolicy", reported.String())
	return nil, false
}

// processWorkloadNetworkPolicy re-reads the policy from the API server, merges
// the observations under an optimistic lock, then patches annotations. A
// conflict retry reuses the same batch; nothing is replayed after the status
// patch commits.
func (r *WorkloadNetworkPolicyStatusSync) processWorkloadNetworkPolicy(
	ctx context.Context,
	wnp *securityv1alpha1.WorkloadNetworkPolicy,
	batch violationBatch,
) error {
	now := metav1.NewTime(time.Now())
	key := wnp.NamespacedName()
	incoming := batch.traceCandidates(r.violationTraces[key].entries)

	policyCtx := ctx
	var (
		policySpan   trace.Span
		observed     *securityv1alpha1.WorkloadNetworkPolicy
		desired      *securityv1alpha1.WorkloadNetworkPolicy
		acknowledged []securityv1alpha1.AcknowledgedViolationRecord
		traces       map[int64]violationTrace
	)

	for attempt := 1; ; attempt++ {
		current, found, err := r.readWorkloadNetworkPolicyFromAPI(policyCtx, key)
		if err != nil {
			return recordStatusSyncError(policyCtx, policySpan, err)
		}
		if !found {
			delete(r.violationTraces, key)
			r.logger.DebugContext(policyCtx,
				"WorkloadNetworkPolicy no longer exists, dropping its observations", "policy", key)
			return nil
		}
		if current.UID != wnp.UID {
			delete(r.violationTraces, key)
			r.logger.DebugContext(policyCtx,
				"WorkloadNetworkPolicy was recreated, dropping observations attributed to the previous object",
				"policy", key, "listedUID", wnp.UID, "currentUID", current.UID)
			return nil
		}

		cached := r.cachedViolationTraces(key, current.UID)
		candidate := current.DeepCopy()
		acknowledged = candidate.RecomputeStatus(batch.records, now)

		if equality.Semantic.DeepEqual(current.Status, candidate.Status) {
			r.pruneViolationTraces(key, current, cached)
			return nil
		}
		traces = resolveViolationTraces(cached, incoming, current.Status.Violations,
			candidate.Status.Violations, acknowledged, attempt)

		patchBase := client.MergeFromWithOptions(current.DeepCopy(),
			client.MergeFromWithOptimisticLock{})
		if policySpan == nil {
			//nolint:fatcontext // Only the first patch attempt creates a child context; retries reuse it.
			policyCtx, policySpan = telemetry.TracerFor(r.tracerProvider, statusSyncScope).
				Start(ctx, "status-sync.policy", trace.WithAttributes(
					attribute.String("network_enforcer.status_sync.policy.namespace", key.Namespace),
					attribute.String("network_enforcer.status_sync.policy.name", key.Name),
					attribute.Int("network_enforcer.status_sync.incoming_violation_count", len(batch.records)),
					statusSyncAcknowledgedCount.Int(0),
					statusSyncCommitted.Bool(false),
				))
			defer policySpan.End()
		}
		err = r.Status().Patch(policyCtx, candidate.DeepCopy(), patchBase)
		if err != nil {
			if !apierrors.IsConflict(err) || attempt == maxStatusPatchAttempts {
				return recordStatusSyncError(policyCtx, policySpan,
					fmt.Errorf("failed to patch WorkloadNetworkPolicy status for %s: %w", key, err))
			}
			r.logger.DebugContext(policyCtx,
				"WorkloadNetworkPolicy status changed concurrently, retrying from a fresh read",
				"policy", key, "attempt", attempt)
			continue
		}

		observed = current
		desired = candidate
		break
	}

	r.commitViolationTraces(key, desired, traces)
	policySpan.SetAttributes(statusSyncAcknowledgedCount.Int(len(acknowledged)), statusSyncCommitted.Bool(true))
	r.instruments.RecordViolations(policyCtx, r.provider, int64(len(batch.records)))
	r.logger.DebugContext(policyCtx, "Updated WorkloadNetworkPolicy status",
		"policy", key,
		"violations", len(batch.records),
		"acknowledged", len(acknowledged),
		"activeCount", desired.Status.ActiveViolationCount)

	for _, ack := range acknowledged {
		r.emitAcknowledgedViolationOtelLog(policyCtx, ack, traces[ack.Violation.ID].carrier)
	}

	if err := r.Patch(policyCtx, desired.DeepCopy(), client.MergeFrom(observed)); err != nil {
		return recordStatusSyncError(policyCtx, policySpan,
			fmt.Errorf("failed to patch WorkloadNetworkPolicy annotations for %s: %w", key, err))
	}

	return nil
}

func (b *violationBatch) add(record securityv1alpha1.ViolationRecord, carrier telemetry.TraceCarrier) {
	if b.carriers == nil && carrier != nil {
		b.carriers = make([]telemetry.TraceCarrier, len(b.records), len(b.records)+1)
	}
	if b.carriers != nil {
		b.carriers = append(b.carriers, carrier)
	}
	b.records = append(b.records, record)
}

func (b *violationBatch) traceCandidates(
	cached map[int64]violationTrace,
) map[securityv1alpha1.ViolationRecordKey]violationTrace {
	if len(b.records) == 0 || (b.carriers == nil && len(cached) == 0) {
		return nil
	}
	candidates := make(map[securityv1alpha1.ViolationRecordKey]violationTrace)
	for i, record := range b.records {
		key := record.Key()
		if previous, found := candidates[key]; !found || record.Timestamp.Time.After(previous.timestamp) {
			candidate := violationTrace{key: key, timestamp: record.Timestamp.Time}
			if b.carriers != nil {
				candidate.carrier = b.carriers[i]
			}
			candidates[key] = candidate
		}
	}
	return candidates
}

func resolveViolationTraces(
	cached map[int64]violationTrace,
	incoming map[securityv1alpha1.ViolationRecordKey]violationTrace,
	previous, active []securityv1alpha1.ViolationRecord,
	acknowledged []securityv1alpha1.AcknowledgedViolationRecord,
	attempt int,
) map[int64]violationTrace {
	if len(cached) == 0 && len(incoming) == 0 {
		return nil
	}
	oldByID := make(map[int64]*securityv1alpha1.ViolationRecord, len(previous))
	oldByKey := make(map[securityv1alpha1.ViolationRecordKey]*securityv1alpha1.ViolationRecord, len(previous))
	for i := range previous {
		record := &previous[i]
		oldByID[record.ID] = record
		oldByKey[record.Key()] = record
	}
	var traces map[int64]violationTrace
	resolve := func(record securityv1alpha1.ViolationRecord) {
		key := record.Key()
		old := oldByID[record.ID]
		entry, hadEntry := cached[record.ID]
		valid := hadEntry && old != nil && entry.matches(old)
		if candidate, found := incoming[key]; found && (old == nil || old == oldByKey[key]) &&
			candidate.replaces(old, entry, hadEntry, valid, attempt) {
			entry, valid = candidate, candidate.carrier != nil || valid
		}
		if valid {
			if traces == nil {
				traces = make(map[int64]violationTrace)
			}
			traces[record.ID] = entry
		}
	}
	for _, record := range active {
		resolve(record)
	}
	for _, ack := range acknowledged {
		resolve(ack.Violation)
	}
	return traces
}

func (v violationTrace) replaces(
	old *securityv1alpha1.ViolationRecord, entry violationTrace, hadEntry, valid bool, attempt int,
) bool {
	if old == nil {
		return true
	}
	if valid {
		return v.timestamp.After(entry.timestamp) ||
			(v.timestamp.Equal(entry.timestamp) && entry.carrier == nil && v.carrier != nil)
	}
	return !v.timestamp.Before(old.Timestamp.Time) || (attempt == 1 && !hadEntry)
}

func (v violationTrace) matches(record *securityv1alpha1.ViolationRecord) bool {
	return v.key == record.Key() && v.timestamp.Truncate(time.Second).Equal(record.Timestamp.Time.Truncate(time.Second))
}

func (r *WorkloadNetworkPolicyStatusSync) cachedViolationTraces(
	key types.NamespacedName,
	uid types.UID,
) map[int64]violationTrace {
	entry := r.violationTraces[key]
	if entry.uid != uid {
		delete(r.violationTraces, key)
		return nil
	}
	return entry.entries
}

func (r *WorkloadNetworkPolicyStatusSync) pruneViolationTraces(
	key types.NamespacedName,
	current *securityv1alpha1.WorkloadNetworkPolicy,
	cached map[int64]violationTrace,
) {
	if len(cached) == 0 {
		return
	}
	records := current.Status.Violations
	validCount := 0
	for i := range records {
		record := &records[i]
		if entry, found := cached[record.ID]; found {
			if entry.matches(record) {
				validCount++
			} else {
				delete(cached, record.ID)
			}
		}
	}
	if validCount != len(cached) || validCount == 0 {
		r.commitViolationTraces(key, current, cached)
	}
}

func (r *WorkloadNetworkPolicyStatusSync) commitViolationTraces(
	key types.NamespacedName,
	desired *securityv1alpha1.WorkloadNetworkPolicy,
	traces map[int64]violationTrace,
) {
	var active map[int64]violationTrace
	if len(traces) > 0 {
		for _, record := range desired.Status.Violations {
			if entry, found := traces[record.ID]; found {
				if active == nil {
					active = make(map[int64]violationTrace)
				}
				active[record.ID] = entry
			}
		}
	}
	if len(active) == 0 {
		delete(r.violationTraces, key)
		return
	}
	if r.violationTraces == nil {
		r.violationTraces = make(map[types.NamespacedName]policyViolationTraces)
	}
	r.violationTraces[key] = policyViolationTraces{uid: desired.UID, entries: active}
}

func isStatusSyncCancellation(ctx context.Context, err error) bool {
	return ctx.Err() != nil && errors.Is(err, context.Canceled)
}

func recordStatusSyncError(ctx context.Context, span trace.Span, err error) error {
	if span != nil && !isStatusSyncCancellation(ctx, err) {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	return err
}

func (r *WorkloadNetworkPolicyStatusSync) readWorkloadNetworkPolicyFromAPI(
	ctx context.Context,
	key types.NamespacedName,
) (*securityv1alpha1.WorkloadNetworkPolicy, bool, error) {
	reader := r.APIReader
	if reader == nil {
		reader = r.Client
	}

	wnp := &securityv1alpha1.WorkloadNetworkPolicy{}
	if err := reader.Get(ctx, key, wnp); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("failed to read WorkloadNetworkPolicy %s: %w", key, err)
	}

	return wnp, true, nil
}

func (r *WorkloadNetworkPolicyStatusSync) emitAcknowledgedViolationOtelLog(
	ctx context.Context,
	ack securityv1alpha1.AcknowledgedViolationRecord,
	carrier telemetry.TraceCarrier,
) {
	if r.eventLogger == nil {
		return
	}
	if parentCtx, ok := telemetry.ExtractTraceContext(ctx, carrier); ok {
		var span trace.Span
		ctx, span = violation.StartAcknowledgementSpan(parentCtx, r.violationTracerProvider, ack)
		defer span.End()
	}
	violation := ack.Violation
	var rec otellog.Record
	rec.SetEventName(eventNamePolicyViolationAcknowledged)
	rec.SetSeverity(otellog.SeverityInfo)
	rec.SetBody(attribute.StringValue(eventNamePolicyViolationAcknowledged))
	rec.SetTimestamp(time.Now())
	rec.AddAttributes(
		attribute.Int64("id", violation.ID),
		attribute.String("timestamp", violation.Timestamp.UTC().Format(time.RFC3339)),
		attribute.String("reason", ack.Reason),
		attribute.String("source.namespace", violation.Source.Namespace),
		attribute.String("source.workload.kind", string(violation.Source.OwnerKind)),
		attribute.String("source.workload.name", violation.Source.OwnerName),
		attribute.String("source.workload.identity", violation.Source.Identity),
		attribute.String("dest.namespace", violation.Dest.Namespace),
		attribute.String("dest.workload.kind", string(violation.Dest.OwnerKind)),
		attribute.String("dest.workload.name", violation.Dest.OwnerName),
		attribute.String("dest.workload.identity", violation.Dest.Identity),
		attribute.String("protocol", string(violation.Protocol)),
		attribute.Int64("dstPort", int64(violation.DstPort)),
		attribute.String("action", string(violation.Action)),
		attribute.String("denyingPolicy.namespace", violation.DenyingPolicyNamespace),
		attribute.String("denyingPolicy.name", violation.DenyingPolicyName),
	)

	r.eventLogger.Emit(ctx, rec)
}

var _ manager.Runnable = (*WorkloadNetworkPolicyStatusSync)(nil)
