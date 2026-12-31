package controller

import (
	"context"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/ringbuf"
	"github.com/kubewarden/network-enforcer/internal/telemetry"
	"github.com/kubewarden/network-enforcer/internal/violation"
)

type violationLogRecorder struct {
	records []sdklog.Record
}

func (*violationLogRecorder) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }
func (*violationLogRecorder) Shutdown(context.Context) error                         { return nil }
func (*violationLogRecorder) ForceFlush(context.Context) error                       { return nil }

func (p *violationLogRecorder) OnEmit(_ context.Context, record *sdklog.Record) error {
	p.records = append(p.records, record.Clone())
	return nil
}

func TestBufferedMonitorViolationAcknowledgementTrace(t *testing.T) {
	t.Parallel()
	for _, timing := range []string{"same-tick", "later-tick"} {
		t.Run(timing, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				wnp := newTargetedWNP("monitor-policy", "frontend", networkingv1.PolicyTypeEgress)
				wnp.Spec.Mode = securityv1alpha1.WorkloadNetworkPolicyModeMonitor
				annotations := wnpWithAckAnnotation(wnp.Name).Annotations
				if timing == "same-tick" {
					wnp.Annotations = annotations
				}
				cl := statusSyncTraceClient(wnp).Build()
				buffer := ringbuf.New[violation.Observation]()
				spans := tracetest.NewSpanRecorder()
				provider := sdktrace.NewTracerProvider(
					sdktrace.WithSampler(sdktrace.AlwaysSample()), sdktrace.WithSpanProcessor(spans),
				)
				logs := &violationLogRecorder{}
				logger := sdklog.NewLoggerProvider(sdklog.WithProcessor(logs)).Logger(t.Name())
				monitor := newTestLearningReconciler(t, nil)
				monitor.violationTracerProvider = provider
				monitor.violationOtelLogger = logger
				monitor.violationBuffer = buffer
				syncer, err := NewWorkloadNetworkPolicyStatusSync(cl, cl, slog.New(slog.DiscardHandler),
					&WorkloadNetworkPolicyStatusSyncConfig{
						UpdateInterval: time.Second, EventLogger: logger, ViolationBuffer: buffer,
						ViolationTracerProvider: provider,
					})
				require.NoError(t, err)
				_ = recordStatusSyncSpans(t, syncer)

				ctx := t.Context()
				frontend, peer := deploymentRef("frontend"), offClusterPeer()
				require.NoError(t, monitor.sendMonitorViolation(ctx, wnp.Name, &frontend, &peer, corev1.ProtocolTCP,
					networkingv1.PolicyTypeEgress, 8080))
				require.Len(t, spans.Ended(), 1)
				if timing == "later-tick" {
					require.NoError(t, syncer.sync(ctx))
					require.Len(t, logs.records, 1)
					require.Empty(t, buffer.Drain())
					require.NoError(t, cl.Get(ctx, wnp.NamespacedName(), wnp))
					require.Len(t, wnp.Status.Violations, 1)
					require.Zero(t, wnp.Status.Violations[0].ID)
					require.Contains(t, syncer.violationTraces[wnp.NamespacedName()].entries, int64(0))
					wnp.Annotations = annotations
					require.NoError(t, cl.Update(ctx, wnp))
				}
				time.Sleep(time.Second)
				require.NoError(t, syncer.sync(ctx))
				require.Empty(t, syncer.violationTraces)
				requireMonitorDenyAndAck(t, spans.Ended(), logs.records)
			})
		})
	}
}

func requireMonitorDenyAndAck(t *testing.T, spans []sdktrace.ReadOnlySpan, logs []sdklog.Record) {
	t.Helper()
	require.Len(t, spans, 2)
	require.Len(t, logs, 2)
	deny, ack := spans[0], spans[1]
	require.Equal(t, "violation.deny", deny.Name())
	require.Equal(t, "violation.acknowledge", ack.Name())
	require.Equal(t, deny.SpanContext().WithRemote(true), ack.Parent())
	require.Equal(t, time.Second, ack.StartTime().Sub(deny.EndTime()))
	require.Equal(t, "policy_violation_observed", logs[0].EventName())
	require.Equal(t, eventNamePolicyViolationAcknowledged, logs[1].EventName())
	require.Equal(t, deny.SpanContext().TraceID(), logs[0].TraceID())
	require.Equal(t, logs[0].TraceID(), logs[1].TraceID())
	require.Equal(t, ack.SpanContext().SpanID(), logs[1].SpanID())
	require.False(t, logs[1].Timestamp().Before(ack.StartTime()))
}

func newTestViolationTrace(t *testing.T) (telemetry.TraceCarrier, trace.SpanContext) {
	t.Helper()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.AlwaysSample()))
	ctx, span := provider.Tracer(t.Name()).Start(t.Context(), "deny")
	defer span.End()
	return telemetry.InjectTraceContext(ctx), span.SpanContext()
}

func TestUntracedViolationAcknowledgementUsesPolicyContext(t *testing.T) {
	t.Parallel()
	wnp := newTargetedWNP("untraced-policy", "frontend", networkingv1.PolicyTypeEgress)
	cl := statusSyncTraceClient(wnp).Build()
	syncer := newTestWorkloadNetworkStatusSync(cl)
	syncer.violationTracerProvider = noop.NewTracerProvider()
	spans := recordStatusSyncSpans(t, syncer)
	obs := statusSyncObservation("frontend")
	require.Nil(t, obs.TraceCarrier)
	require.False(t, syncer.violationBuffer.Record(obs))

	ctx := t.Context()
	require.NoError(t, syncer.sync(ctx))
	require.Nil(t, syncer.violationTraces)
	require.NoError(t, cl.Get(ctx, wnp.NamespacedName(), wnp))
	require.Len(t, wnp.Status.Violations, 1)
	wnp.Annotations = wnpWithAckAnnotation(wnp.Name).Annotations
	require.NoError(t, cl.Update(ctx, wnp))

	require.NoError(t, syncer.sync(ctx))
	require.Nil(t, syncer.violationTraces)
	logger := syncer.getOtelLogger()
	require.Equal(t, 1, logger.Count())
	require.Len(t, spans.Ended(), 4)
	policySpan := spans.Ended()[2]
	require.Equal(t, "status-sync.policy", policySpan.Name())
	require.Equal(t, policySpan.SpanContext(), logger.spanContext)
}

func TestViolationTraceCacheRefresh(t *testing.T) {
	t.Parallel()
	cached, _ := newTestViolationTrace(t)
	incoming, _ := newTestViolationTrace(t)
	for _, tc := range []struct {
		name     string
		cached   telemetry.TraceCarrier
		incoming telemetry.TraceCarrier
		age      time.Duration
		want     telemetry.TraceCarrier
	}{
		{name: "equal fills missing", incoming: incoming, want: incoming},
		{name: "equal keeps cached", cached: cached, incoming: incoming, want: cached},
		{name: "older rejected when provenance is unknown", incoming: incoming, age: -time.Second},
		{name: "older keeps cached", cached: cached, incoming: incoming, age: -time.Second, want: cached},
		{name: "newer untraced clears cache", cached: cached, age: time.Second},
		{name: "newer traced replaces cached", cached: cached, incoming: incoming, age: time.Second, want: incoming},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wnp, old := wnpWithActiveTraceRecord()
			key := wnp.NamespacedName()
			syncer := newTestWorkloadNetworkStatusSync(statusSyncTraceClient(wnp).Build())
			if tc.cached != nil {
				syncer.commitViolationTraces(key, wnp, map[int64]violationTrace{
					old.ID: {key: old.Key(), timestamp: old.Timestamp.Time, carrier: tc.cached},
				})
			}
			observation := observationOf(old)
			observation.Timestamp = metav1.NewTime(old.Timestamp.Add(tc.age))
			var batch violationBatch
			batch.add(observation, tc.incoming)
			require.NoError(t, syncer.processWorkloadNetworkPolicy(t.Context(), wnp, batch))
			entry, found := syncer.violationTraces[key].entries[old.ID]
			require.Equal(t, tc.cached != nil || tc.want != nil, found)
			require.Equal(t, tc.want, entry.carrier)
			if found && tc.want == nil {
				require.Equal(t, violationTrace{key: old.Key(), timestamp: observation.Timestamp.Time}, entry)
				var delayed violationBatch
				delayed.add(observationOf(old), incoming)
				require.NoError(t, syncer.processWorkloadNetworkPolicy(t.Context(), wnp, delayed))
				require.Equal(t, entry, syncer.violationTraces[key].entries[old.ID])
			}
		})
	}
}

func TestAcknowledgementRejectsOlderDenyWithoutCachedTrace(t *testing.T) {
	t.Parallel()
	wnp, stored := wnpWithActiveTraceRecord()
	wnp.Annotations = wnpWithAckAnnotation(wnp.Name).Annotations
	cl := statusSyncTraceClient(wnp).Build()
	syncer := newTestWorkloadNetworkStatusSync(cl)
	policySpans := recordStatusSyncSpans(t, syncer)
	ackSpans := tracetest.NewSpanRecorder()
	syncer.violationTracerProvider = sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sdktrace.AlwaysSample()), sdktrace.WithSpanProcessor(ackSpans),
	)
	carrier, _ := newTestViolationTrace(t)
	delayed := observationOf(stored)
	delayed.Timestamp = metav1.NewTime(stored.Timestamp.Add(-time.Second))
	var batch violationBatch
	batch.add(delayed, carrier)

	require.NoError(t, syncer.processWorkloadNetworkPolicy(t.Context(), wnp, batch))
	require.Empty(t, ackSpans.Started())
	require.Len(t, policySpans.Ended(), 1)
	requireStatusSyncAck(t, syncer, policySpans.Ended()[0], 1)
	require.NoError(t, cl.Get(t.Context(), wnp.NamespacedName(), wnp))
	require.Len(t, wnp.Status.AcknowledgedViolations, 1)
	require.True(t, stored.Timestamp.Equal(&wnp.Status.AcknowledgedViolations[0].Violation.Timestamp))
}

func TestViolationTraceCachePreservesSubsecondOrdering(t *testing.T) {
	t.Parallel()
	wnp, old := wnpWithActiveTraceRecord()
	key := wnp.NamespacedName()
	cl := statusSyncTraceClient(wnp).Build()
	syncer := newTestWorkloadNetworkStatusSync(cl)
	first, _ := newTestViolationTrace(t)
	delayed, _ := newTestViolationTrace(t)
	observation := observationOf(old)
	observation.Timestamp = metav1.NewTime(old.Timestamp.Add(900 * time.Millisecond))
	var batch violationBatch
	batch.add(observation, first)
	ctx := t.Context()
	require.NoError(t, syncer.processWorkloadNetworkPolicy(ctx, wnp, batch))
	want := violationTrace{key: old.Key(), timestamp: observation.Timestamp.Time, carrier: first}
	require.Equal(t, want, syncer.violationTraces[key].entries[old.ID])
	require.NoError(t, cl.Get(ctx, key, wnp))
	require.Len(t, wnp.Status.Violations, 1)
	require.True(t, old.Timestamp.Equal(&wnp.Status.Violations[0].Timestamp))

	observation.Timestamp = metav1.NewTime(old.Timestamp.Add(100 * time.Millisecond))
	batch = violationBatch{}
	batch.add(observation, delayed)
	require.NoError(t, syncer.processWorkloadNetworkPolicy(ctx, wnp, batch))
	require.Equal(t, want, syncer.violationTraces[key].entries[old.ID])
}

func TestViolationBatchTraceCandidatesAlignAndKeepFirstLatest(t *testing.T) {
	t.Parallel()
	first, _ := newTestViolationTrace(t)
	second, _ := newTestViolationTrace(t)
	_, old := wnpWithActiveTraceRecord()
	var batch violationBatch
	batch.add(old, nil)
	require.Nil(t, batch.carriers)
	latest := observationOf(old)
	latest.Timestamp = metav1.NewTime(old.Timestamp.Add(time.Second))
	batch.add(latest, first)
	batch.add(latest, second)
	other := latest
	other.Dest.OwnerName = "other"
	batch.add(other, nil)
	require.Equal(t, []telemetry.TraceCarrier{nil, first, second, nil}, batch.carriers)
	candidates := batch.latestTraces(false)
	require.Equal(t, first, candidates[old.Key()].carrier)
	require.Contains(t, candidates, other.Key())
	require.Nil(t, candidates[other.Key()].carrier)
}

func TestViolationTraceCacheDuplicateStatusKeysUseMergeTargetID(t *testing.T) {
	t.Parallel()
	wnp, first := wnpWithActiveTraceRecord()
	last := first
	last.ID++
	wnp.Status.Violations = append(wnp.Status.Violations, last)
	wnp.Status.ActiveViolationCount++
	wnp.Status.ViolationCount++
	wnp.Annotations = wnpWithAckAnnotation(wnp.Name).Annotations
	cached, firstSC := newTestViolationTrace(t)
	incoming, _ := newTestViolationTrace(t)
	syncer := newTestWorkloadNetworkStatusSync(statusSyncTraceClient(wnp).Build())
	syncer.commitViolationTraces(wnp.NamespacedName(), wnp, map[int64]violationTrace{
		first.ID: {key: first.Key(), timestamp: first.Timestamp.Time, carrier: cached},
	})
	policySpans := recordStatusSyncSpans(t, syncer)
	ackSpans := tracetest.NewSpanRecorder()
	syncer.violationTracerProvider = sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sdktrace.AlwaysSample()), sdktrace.WithSpanProcessor(ackSpans),
	)
	observation := observationOf(last)
	observation.Timestamp = metav1.NewTime(last.Timestamp.Add(time.Second))
	var batch violationBatch
	batch.add(observation, incoming)

	require.NoError(t, syncer.processWorkloadNetworkPolicy(t.Context(), wnp, batch))
	require.Equal(t, firstSC.TraceID(), syncer.getOtelLogger().spanContext.TraceID())
	require.Len(t, policySpans.Ended(), 1)
	require.Len(t, ackSpans.Ended(), 1)
	require.Equal(t, firstSC.WithRemote(true), ackSpans.Ended()[0].Parent())
	require.Equal(t, map[int64]violationTrace{
		last.ID: {key: last.Key(), timestamp: observation.Timestamp.Time, carrier: incoming},
	}, syncer.violationTraces[wnp.NamespacedName()].entries)
}

func TestViolationTraceCachePrunesStaleKeyWithoutStatusPatch(t *testing.T) {
	t.Parallel()
	wnp, record := wnpWithActiveTraceRecord()
	key := wnp.NamespacedName()
	cl := statusSyncTraceClient(wnp).Build()
	syncer := newTestWorkloadNetworkStatusSync(cl)
	spans := recordStatusSyncSpans(t, syncer)
	carrier, _ := newTestViolationTrace(t)
	syncer.commitViolationTraces(key, wnp, map[int64]violationTrace{
		record.ID: {key: record.Key(), timestamp: record.Timestamp.Time, carrier: carrier},
	})
	require.Contains(t, syncer.violationTraces[key].entries, record.ID)
	var current securityv1alpha1.WorkloadNetworkPolicy
	require.NoError(t, cl.Get(t.Context(), key, &current))
	current.Status.Violations[0].DstPort++
	require.NoError(t, cl.Status().Update(t.Context(), &current))

	require.NoError(t, syncer.processWorkloadNetworkPolicy(t.Context(), wnp, violationBatch{}))
	require.Empty(t, spans.Started())
	require.NotContains(t, syncer.violationTraces, key)
}

func TestViolationTraceCachePolicyLifecycle(t *testing.T) {
	t.Parallel()
	for _, lifecycle := range []string{"absent", "recreated"} {
		t.Run(lifecycle, func(t *testing.T) {
			t.Parallel()
			wnp, record := wnpWithActiveTraceRecord()
			cl := statusSyncTraceClient(wnp).Build()
			syncer := newTestWorkloadNetworkStatusSync(cl)
			spans := recordStatusSyncSpans(t, syncer)
			cached, sc := newTestViolationTrace(t)
			key := wnp.NamespacedName()
			syncer.commitViolationTraces(key, wnp, map[int64]violationTrace{
				record.ID: {key: record.Key(), timestamp: record.Timestamp.Time, carrier: cached},
			})
			ctx := t.Context()

			require.NoError(t, cl.Delete(ctx, wnp))
			if lifecycle == "recreated" {
				status := wnp.Status
				wnp.ResourceVersion = ""
				wnp.UID = "replacement"
				wnp.Annotations = wnpWithAckAnnotation(wnp.Name).Annotations
				require.NoError(t, cl.Create(ctx, wnp))
				wnp.Status = status
				require.NoError(t, cl.Status().Update(ctx, wnp))
			}
			require.NoError(t, syncer.sync(ctx))
			require.NotContains(t, syncer.violationTraces, key)
			if lifecycle == "recreated" {
				require.Equal(t, 1, syncer.getOtelLogger().Count())
				require.NotEqual(t, sc.TraceID(), syncer.getOtelLogger().spanContext.TraceID())
				require.Len(t, spans.Ended(), 2)
				require.Equal(t, "status-sync.policy", spans.Ended()[0].Name())
				require.Equal(t, spans.Ended()[0].SpanContext(), syncer.getOtelLogger().spanContext)
			}
		})
	}
}

func TestViolationTraceCacheRetryDropsStaleProvenance(t *testing.T) {
	t.Parallel()
	wnp, old := wnpWithActiveTraceRecord()
	wnp.Annotations = wnpWithAckAnnotation(wnp.Name).Annotations
	cached, _ := newTestViolationTrace(t)
	incoming, _ := newTestViolationTrace(t)
	cache := map[int64]violationTrace{old.ID: {key: old.Key(), timestamp: old.Timestamp.Time, carrier: cached}}
	key := wnp.NamespacedName()
	logger := &fakeEventLogger{}
	spans := tracetest.NewSpanRecorder()
	attempts := 0
	cl := statusSyncTraceClient(wnp).WithInterceptorFuncs(interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, name string, obj client.Object,
			patch client.Patch, opts ...client.SubResourcePatchOption,
		) error {
			attempts++
			require.Zero(t, logger.Count())
			require.Empty(t, spans.Started())
			if attempts == 1 {
				var current securityv1alpha1.WorkloadNetworkPolicy
				require.NoError(t, c.Get(ctx, key, &current))
				current.Status.Violations[0].Timestamp = metav1.NewTime(old.Timestamp.Add(2 * time.Second))
				require.NoError(t, c.Status().Update(ctx, &current))
				current.Annotations[securityv1alpha1.ViolationAcknowledgePrefix+"0"] = "concurrent acknowledgement"
				require.NoError(t, c.Update(ctx, &current))
			}
			err := c.SubResource(name).Patch(ctx, obj, patch, opts...)
			if attempts == 1 {
				require.True(t, apierrors.IsConflict(err))
			}
			return err
		},
	}).Build()
	syncer := newTestWorkloadNetworkStatusSync(cl).withLogger(logger)
	policySpans := recordStatusSyncSpans(t, syncer)
	syncer.violationTracerProvider = sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sdktrace.AlwaysSample()), sdktrace.WithSpanProcessor(spans),
	)
	syncer.commitViolationTraces(key, wnp, cache)
	observation := observationOf(old)
	observation.Timestamp = metav1.NewTime(old.Timestamp.Add(time.Second))
	var batch violationBatch
	batch.add(observation, incoming)

	require.NoError(t, syncer.processWorkloadNetworkPolicy(t.Context(), wnp, batch))
	require.Equal(t, 2, attempts)
	require.Equal(t, 1, logger.Count())
	require.Empty(t, spans.Ended())
	require.Len(t, policySpans.Ended(), 1)
	require.Equal(t, "status-sync.policy", policySpans.Ended()[0].Name())
	require.Equal(t, policySpans.Ended()[0].SpanContext(), logger.spanContext)
	require.NoError(t, cl.Get(t.Context(), key, wnp))
	require.Len(t, wnp.Status.AcknowledgedViolations, 1)
	require.Equal(t, "concurrent acknowledgement", wnp.Status.AcknowledgedViolations[0].Reason)
	require.Empty(t, syncer.violationTraces)
}

func wnpWithActiveTraceRecord() (*securityv1alpha1.WorkloadNetworkPolicy, securityv1alpha1.ViolationRecord) {
	wnp := newTestWNP("trace-policy", "ns1")
	record := ackTestViolation(wnp.Name)
	record.Occurrences = 1
	record.FirstObservedTimestamp = record.Timestamp
	wnp.Status = securityv1alpha1.WorkloadNetworkPolicyStatus{
		Violations: []securityv1alpha1.ViolationRecord{record}, ViolationCount: 1, ActiveViolationCount: 1,
	}
	return wnp, record
}
