package violation

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/embedded"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/telemetry"
	"github.com/kubewarden/network-enforcer/internal/types"
)

type fakeOtelLogger struct {
	embedded.Logger

	emitted []otellog.Record
}

func (f *fakeOtelLogger) Enabled(context.Context, otellog.EnabledParameters) bool { return true }

func (f *fakeOtelLogger) Emit(_ context.Context, rec otellog.Record) {
	f.emitted = append(f.emitted, rec.Clone())
}

func testObservation() Observation {
	return Observation{
		Provider:  securityv1alpha1.PolicyBackendIstio,
		Timestamp: metav1.NewTime(time.Date(2026, 8, 3, 15, 39, 7, 0, time.UTC)),
		Source: securityv1alpha1.WorkloadRef{
			Namespace: "default",
			OwnerName: "http-client-1",
			Identity:  "spiffe://cluster.local/ns/default/sa/http-client-sa",
		},
		Dest: securityv1alpha1.WorkloadRef{
			Namespace: "default",
			OwnerName: "http-server-1",
			Identity:  "cluster.local/ns/default/sa/http-server-sa",
		},
		Protocol: corev1.ProtocolTCP,
		DstPort:  80,
		Action:   securityv1alpha1.WorkloadNetworkPolicyModeMonitor,
	}
}

func TestObservationCarriesViolationInfo(t *testing.T) {
	obs := testObservation()

	require.Equal(t, "http-server-1", obs.Dest.OwnerName)
	require.Equal(t, int32(80), obs.DstPort)
	require.Equal(t, securityv1alpha1.WorkloadNetworkPolicyModeMonitor, obs.Action)
	require.Equal(t, securityv1alpha1.PolicyBackendIstio, obs.Provider)
	require.Equal(t, "spiffe://cluster.local/ns/default/sa/http-client-sa", obs.Source.Identity)
}

func TestObservationJSONLogOmitsTraceCarrier(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	obs := testObservation()
	logger.InfoContext(t.Context(), "Observation without trace", "observation", obs)
	obs.TraceCarrier = telemetry.TraceCarrier{"traceparent": "carried context"}
	logger.InfoContext(t.Context(), "Observation with trace", "observation", obs)

	require.Contains(t, buf.String(), "http-server-1")
	require.NotContains(t, buf.String(), "TraceCarrier")
	require.NotContains(t, buf.String(), "traceparent")
	require.NotContains(t, buf.String(), "carried context")
}

func TestEmitOtelLogSchema(t *testing.T) {
	logger := &fakeOtelLogger{}

	obs := testObservation()
	obs.DenyingPolicyNamespace = "default"
	obs.DenyingPolicyName = "deny-http-server"

	EmitOtelLog(context.Background(), logger, obs)
	require.Len(t, logger.emitted, 1)

	attrs := map[string]string{}
	logger.emitted[0].WalkAttributes(func(kv attribute.KeyValue) bool {
		attrs[string(kv.Key)] = kv.Value.String()
		return true
	})

	require.Equal(t, "istio", attrs["enforcement.provider"])
	require.Equal(t, "monitor", attrs["action"])
	require.Equal(t, "http-client-1", attrs["source.workload.name"])
	require.Equal(t, "default", attrs["source.workload.namespace"])
	require.Equal(t, "spiffe://cluster.local/ns/default/sa/http-client-sa", attrs["source.workload.identity"])
	require.Equal(t, "http-server-1", attrs["destination.workload.name"])
	require.Equal(t, "default", attrs["destination.workload.namespace"])
	require.Equal(t, "cluster.local/ns/default/sa/http-server-sa", attrs["destination.workload.identity"])
	require.Equal(t, "TCP", attrs["network.transport"])
	require.Equal(t, "80", attrs["destination.port"])
	require.Equal(t, "default", attrs["policy.ref.namespace"])
	require.Equal(t, "deny-http-server", attrs["policy.ref.name"])

	// Empty kind must not be exported (no empty placeholders).
	_, ok := attrs["source.workload.kind"]
	require.False(t, ok, "kind is unknown for istio and must be omitted")
	_, ok = attrs["destination.workload.kind"]
	require.False(t, ok, "kind is unknown for istio and must be omitted")

	// No-op when the logger is nil.
	require.NotPanics(t, func() { EmitOtelLog(context.Background(), nil, obs) })
}

func TestEmitOtelLogAllowMiss(t *testing.T) {
	logger := &fakeOtelLogger{}

	obs := testObservation()

	EmitOtelLog(context.Background(), logger, obs)
	require.Len(t, logger.emitted, 1)

	attrs := map[string]string{}
	logger.emitted[0].WalkAttributes(func(kv attribute.KeyValue) bool {
		attrs[string(kv.Key)] = kv.Value.String()
		return true
	})

	_, ok := attrs["policy.ref.name"]
	require.False(t, ok, "allow-miss must not fabricate a denying policy")
	_, ok = attrs["policy.ref.namespace"]
	require.False(t, ok, "allow-miss must not fabricate a denying policy")
}

type recordingLogProcessor struct {
	records []sdklog.Record
}

func (*recordingLogProcessor) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }
func (*recordingLogProcessor) Shutdown(context.Context) error                         { return nil }
func (*recordingLogProcessor) ForceFlush(context.Context) error                       { return nil }

func (p *recordingLogProcessor) OnEmit(_ context.Context, record *sdklog.Record) error {
	p.records = append(p.records, record.Clone())
	return nil
}

func TestWithDenyTraceAndStartAcknowledgementSpan(t *testing.T) {
	t.Parallel()
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sdktrace.AlwaysSample()), sdktrace.WithSpanProcessor(recorder),
	)
	parent, parentSpan := provider.Tracer(t.Name()).Start(t.Context(), "producer")
	defer parentSpan.End()
	obs := testObservation()
	denyCtx, deny := StartDenySpan(parent, provider, types.ProviderIstio, obs)
	deny.End()

	buffered := WithDenyTrace(parent, denyCtx, obs)
	require.Nil(t, obs.TraceCarrier)
	require.Equal(t, obs.ViolationInfo, buffered.ViolationInfo)
	ackParent, ok := telemetry.ExtractTraceContext(t.Context(), buffered.TraceCarrier)
	require.True(t, ok)
	denySC := deny.SpanContext()
	require.Equal(t, denySC.WithRemote(true), trace.SpanContextFromContext(ackParent))
	require.NotEqual(t, parentSpan.SpanContext().SpanID(), denySC.SpanID())
	require.NotNil(t, WithDenyTrace(t.Context(), denyCtx, obs).TraceCarrier)

	ackCtx, ack := StartAcknowledgementSpan(ackParent, provider, securityv1alpha1.AcknowledgedViolationRecord{
		Violation: securityv1alpha1.ViolationRecord{ID: 42, ViolationInfo: securityv1alpha1.ViolationInfo{
			DenyingPolicyNamespace: "default", DenyingPolicyName: "policy",
		}},
		Reason: "known",
	})
	ack.End()
	require.Equal(t, denySC.TraceID(), trace.SpanContextFromContext(ackCtx).TraceID())
	require.Len(t, recorder.Ended(), 2)
	span := recorder.Ended()[1]
	require.Equal(t, "violation.acknowledge", span.Name())
	require.Equal(t, recorder.Ended()[0].InstrumentationScope(), span.InstrumentationScope())
	require.Equal(t, denySC.WithRemote(true), span.Parent())
	require.ElementsMatch(t, []attribute.KeyValue{
		attribute.Int64("violation.id", 42),
		attribute.String("violation.reason", "known"),
		attribute.String(otelAttrPolicyNamespace, "default"),
		attribute.String(otelAttrPolicyName, "policy"),
	}, span.Attributes())
}

func TestWithDenyTraceNoopAllocations(t *testing.T) {
	parent, parentSpan := sdktrace.NewTracerProvider().Tracer(t.Name()).Start(t.Context(), "ambient")
	defer parentSpan.End()
	obs := testObservation()
	denyCtx, deny := StartDenySpan(parent, noop.NewTracerProvider(), types.ProviderIstio, obs)
	defer deny.End()
	require.True(t, parentSpan.SpanContext().Equal(trace.SpanContextFromContext(denyCtx)))

	var buffered Observation
	allocations := testing.AllocsPerRun(100, func() { buffered = WithDenyTrace(parent, denyCtx, obs) })
	require.Zero(t, allocations)
	require.Equal(t, obs, buffered)
	var noContext context.Context
	require.Equal(t, obs, WithDenyTrace(parent, noContext, obs))
	require.Equal(t, obs, WithDenyTrace(parent, t.Context(), obs))
}

func TestDenySpanMatchesLogRecord(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		action     securityv1alpha1.WorkloadNetworkPolicyMode
		direction  networkingv1.PolicyType
		wantStatus codes.Code
	}{
		{securityv1alpha1.WorkloadNetworkPolicyModeProtect, networkingv1.PolicyTypeIngress, codes.Error},
		{securityv1alpha1.WorkloadNetworkPolicyModeMonitor, networkingv1.PolicyTypeEgress, codes.Unset},
	} {
		t.Run(string(tc.action), func(t *testing.T) {
			t.Parallel()
			spans := tracetest.NewSpanRecorder()
			logs := &recordingLogProcessor{}
			logger := sdklog.NewLoggerProvider(sdklog.WithProcessor(logs)).Logger("test")
			obs := testObservation()
			obs.Action = tc.action
			obs.Direction = tc.direction

			ctx, span := StartDenySpan(
				t.Context(),
				sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)),
				types.ProviderCilium,
				obs,
			)
			EmitOtelLog(ctx, logger, obs)
			span.End()

			require.Len(t, spans.Ended(), 1)
			require.Len(t, logs.records, 1)
			denySpan, record := spans.Ended()[0], logs.records[0]
			require.Equal(t, "violation.deny", denySpan.Name())
			require.Equal(t, tc.wantStatus, denySpan.Status().Code)
			require.True(t, record.TraceID().IsValid())
			require.Equal(t, denySpan.SpanContext().TraceID(), record.TraceID())
			require.Equal(t, denySpan.SpanContext().SpanID(), record.SpanID())

			// The span has all the log attributes and only two more.
			want := []attribute.KeyValue{
				attribute.String("provider", "cilium"),
				attribute.String("direction", string(tc.direction)),
			}
			record.WalkAttributes(func(kv attribute.KeyValue) bool {
				require.Contains(t, OtelAttributeKeys(), string(kv.Key))
				want = append(want, kv)
				return true
			})
			require.ElementsMatch(t, want, denySpan.Attributes())
		})
	}
}
