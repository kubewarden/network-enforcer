package controller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/embedded"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/ringbuf"
	"github.com/kubewarden/network-enforcer/internal/telemetry"
	"github.com/kubewarden/network-enforcer/internal/violation"
)

// spanContextLogger records the span context of each log record.
type spanContextLogger struct {
	embedded.Logger

	spanContexts []trace.SpanContext
}

func (l *spanContextLogger) Emit(ctx context.Context, _ otellog.Record) {
	l.spanContexts = append(l.spanContexts, trace.SpanContextFromContext(ctx))
}

func (*spanContextLogger) Enabled(context.Context, otellog.EnabledParameters) bool { return true }

func TestSendMonitorViolationEmitsDenySpan(t *testing.T) {
	t.Parallel()
	recorder := tracetest.NewSpanRecorder()
	logger := &spanContextLogger{}
	r := newTestLearningReconciler(t, nil)
	r.violationOtelLogger = logger
	r.violationTracerProvider = sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sdktrace.AlwaysSample()), sdktrace.WithSpanProcessor(recorder),
	)
	r.violationBuffer = ringbuf.NewWithSize[violation.Observation](1)
	workload := &securityv1alpha1.WorkloadRef{Namespace: "default", OwnerName: "frontend"}
	peer := &securityv1alpha1.WorkloadRef{Namespace: "default", OwnerName: "backend"}
	send := func(direction networkingv1.PolicyType) error {
		return r.sendMonitorViolation(t.Context(), "policy", workload, peer, corev1.ProtocolTCP, direction, 8080)
	}

	require.NoError(t, send(networkingv1.PolicyTypeEgress))
	// A full buffer returns an error, but the monitor span must stay unmarked.
	require.Error(t, send(networkingv1.PolicyTypeIngress))

	spans := recorder.Ended()
	require.Len(t, spans, 2)
	for i, direction := range []string{"Egress", "Ingress"} {
		require.Equal(t, "violation.deny", spans[i].Name())
		require.False(t, spans[i].Parent().IsValid())
		require.Equal(t, codes.Unset, spans[i].Status().Code)
		require.Contains(t, spans[i].Attributes(), attribute.String("provider", "cilium"))
		require.Contains(t, spans[i].Attributes(), attribute.String("direction", direction))
	}
	require.Equal(t,
		[]trace.SpanContext{spans[0].SpanContext(), spans[1].SpanContext()},
		logger.spanContexts,
	)
	buffered := r.violationBuffer.Drain()
	require.Len(t, buffered, 1)
	ctx, ok := telemetry.ExtractTraceContext(t.Context(), buffered[0].TraceCarrier)
	require.True(t, ok)
	require.Equal(t, spans[1].SpanContext().WithRemote(true), trace.SpanContextFromContext(ctx))
}

func TestSendMonitorViolationWithNoopTracerStoresNoCarrier(t *testing.T) {
	t.Parallel()
	ctx, parent := sdktrace.NewTracerProvider().Tracer(t.Name()).Start(t.Context(), "ambient")
	defer parent.End()
	r := newTestLearningReconciler(t, nil)
	r.violationTracerProvider = noop.NewTracerProvider()
	r.violationBuffer = ringbuf.NewWithSize[violation.Observation](1)
	workload, peer := deploymentRef("frontend"), offClusterPeer()

	require.NoError(t, r.sendMonitorViolation(ctx, "policy", &workload, &peer, corev1.ProtocolTCP,
		networkingv1.PolicyTypeEgress, 8080))
	require.Error(t, r.sendMonitorViolation(ctx, "policy", &workload, &peer, corev1.ProtocolTCP,
		networkingv1.PolicyTypeIngress, 8080))
	buffered := r.violationBuffer.Drain()
	require.Len(t, buffered, 1)
	require.Equal(t, networkingv1.PolicyTypeIngress, buffered[0].Direction)
	require.Nil(t, buffered[0].TraceCarrier)
}
