package violation

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/trace"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/telemetry"
	"github.com/kubewarden/network-enforcer/internal/types"
)

// eventNameViolationObserved is the OTel log event name for a raw, un-attributed
// violation observation. Full fidelity lives here (not in status): the
// observation is emitted even when it matches no WorkloadNetworkPolicy.
const eventNameViolationObserved = "policy_violation_observed"

// Stable OTel attribute schema for violation observations. Producers must not
// rename these; consumers (collectors, dashboards) rely on them.
const (
	otelAttrEnforcementProvider = "enforcement.provider"
	otelAttrAction              = "action"

	otelAttrSrcName      = "source.workload.name"
	otelAttrSrcNamespace = "source.workload.namespace"
	otelAttrSrcKind      = "source.workload.kind"
	otelAttrSrcIdentity  = "source.workload.identity"

	otelAttrDstName      = "destination.workload.name"
	otelAttrDstNamespace = "destination.workload.namespace"
	otelAttrDstKind      = "destination.workload.kind"
	otelAttrDstIdentity  = "destination.workload.identity"

	otelAttrTransport = "network.transport"
	otelAttrDstPort   = "destination.port"

	otelAttrPolicyNamespace = "policy.ref.namespace"
	otelAttrPolicyName      = "policy.ref.name"
)

const (
	tracerScope         = "internal/violation"
	spanNameDeny        = "violation.deny"
	spanNameAcknowledge = "violation.acknowledge"
	spanAttrProvider    = "provider"
	spanAttrDirection   = "direction"
	spanAttrViolationID = "violation.id"
	spanAttrReason      = "violation.reason"
)

// OtelAttributeKeys returns every attribute key of the stable schema above.
func OtelAttributeKeys() []string {
	return []string{
		otelAttrEnforcementProvider,
		otelAttrAction,
		otelAttrSrcName,
		otelAttrSrcNamespace,
		otelAttrSrcKind,
		otelAttrSrcIdentity,
		otelAttrDstName,
		otelAttrDstNamespace,
		otelAttrDstKind,
		otelAttrDstIdentity,
		otelAttrTransport,
		otelAttrDstPort,
		otelAttrPolicyNamespace,
		otelAttrPolicyName,
	}
}

// EmitOtelLog emits the observation to the OTel log logger with the stable
// attribute schema. It is a no-op when logger is nil (OTLP disabled).
func EmitOtelLog(ctx context.Context, logger otellog.Logger, observation Observation) {
	if logger == nil {
		return
	}

	var rec otellog.Record
	rec.SetEventName(eventNameViolationObserved)
	rec.SetSeverity(otellog.SeverityWarn)
	rec.SetTimestamp(observation.Timestamp.Time)

	rec.AddAttributes(otelAttributes(observation)...)

	logger.Emit(ctx, rec)
}

// StartDenySpan starts the span for one violation observation. The caller must end the span.
// Pass the returned context to EmitOtelLog, so that the log record and the span have the same IDs.
// If tracerProvider is nil, StartDenySpan uses the global provider.
func StartDenySpan(
	ctx context.Context,
	tracerProvider trace.TracerProvider,
	provider types.Provider,
	observation Observation,
) (context.Context, trace.Span) {
	ctx, span := telemetry.TracerFor(tracerProvider, tracerScope).Start(ctx, spanNameDeny,
		trace.WithAttributes(otelAttributes(observation)...),
		trace.WithAttributes(
			// enforcement.provider is "kubernetes" for both Cilium and Calico.
			attribute.String(spanAttrProvider, string(provider)),
			attribute.String(spanAttrDirection, string(observation.Direction)),
		),
	)
	if observation.Action == securityv1alpha1.WorkloadNetworkPolicyModeProtect {
		span.SetStatus(codes.Error, "network policy denied the traffic")
	}
	return ctx, span
}

func WithDenyTrace(parentCtx, denyCtx context.Context, observation Observation) Observation {
	deny := trace.SpanContextFromContext(denyCtx)
	if !deny.IsValid() || deny.SpanID() == trace.SpanContextFromContext(parentCtx).SpanID() {
		return observation
	}
	if carrier := telemetry.InjectTraceContext(denyCtx); carrier != nil {
		observation.TraceCarrier = carrier
	}
	return observation
}

func StartAcknowledgementSpan(
	ctx context.Context,
	tracerProvider trace.TracerProvider,
	ack securityv1alpha1.AcknowledgedViolationRecord,
) (context.Context, trace.Span) {
	//nolint:spancheck // The caller ends the returned span.
	return telemetry.TracerFor(tracerProvider, tracerScope).
		Start(ctx, spanNameAcknowledge, trace.WithAttributes(
			attribute.Int64(spanAttrViolationID, ack.Violation.ID),
			attribute.String(spanAttrReason, ack.Reason),
			attribute.String(otelAttrPolicyNamespace, ack.Violation.DenyingPolicyNamespace),
			attribute.String(otelAttrPolicyName, ack.Violation.DenyingPolicyName),
		))
}

// otelAttributes returns the stable attribute schema for the observation.
// The log record and the deny span both use it.
func otelAttributes(observation Observation) []attribute.KeyValue {
	attrs := []attribute.KeyValue{attribute.Int64(otelAttrDstPort, int64(observation.DstPort))}

	// Empty string attributes are skipped so the OTel export never carries
	// empty kind/identity placeholders (the istio producer does not know the
	// owner kind of a workload).
	addString := func(key, value string) {
		if value != "" {
			attrs = append(attrs, attribute.String(key, value))
		}
	}

	addString(otelAttrEnforcementProvider, string(observation.Provider))
	addString(otelAttrAction, string(observation.Action))

	addString(otelAttrSrcName, observation.Source.OwnerName)
	addString(otelAttrSrcNamespace, observation.Source.Namespace)
	addString(otelAttrSrcKind, string(observation.Source.OwnerKind))
	addString(otelAttrSrcIdentity, observation.Source.Identity)

	addString(otelAttrDstName, observation.Dest.OwnerName)
	addString(otelAttrDstNamespace, observation.Dest.Namespace)
	addString(otelAttrDstKind, string(observation.Dest.OwnerKind))
	addString(otelAttrDstIdentity, observation.Dest.Identity)

	addString(otelAttrTransport, string(observation.Protocol))

	addString(otelAttrPolicyNamespace, observation.DenyingPolicyNamespace)
	addString(otelAttrPolicyName, observation.DenyingPolicyName)

	return attrs
}
