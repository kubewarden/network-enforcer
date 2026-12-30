package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/telemetry"
	"github.com/kubewarden/network-enforcer/internal/violation"
	"github.com/kubewarden/network-enforcer/internal/workload"
)

func TestStatusSyncPolicySpans(t *testing.T) {
	t.Parallel()

	for _, multiple := range []bool{false, true} {
		name := "one policy write"
		if multiple {
			name = "multiple policy writes with maintenance and no-op"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			frontend := newTargetedWNP("frontend-egress", "frontend", networkingv1.PolicyTypeEgress)
			frontend.Annotations = wnpWithAckAnnotation(frontend.Name).Annotations
			obs := statusSyncObservation("frontend")
			policies := []client.Object{frontend}
			observations := []violation.Observation{obs, obs, statusSyncObservation("orphan")}
			correlated := 1
			if multiple {
				maintenance := newTestWNP(frontend.Name, "ns2")
				maintenance.Generation = 1
				policies = append(policies,
					newTargetedWNP("backend-egress", "backend", networkingv1.PolicyTypeEgress),
					maintenance, newTestWNP("idle", "ns2"))
				observations = append(observations, statusSyncObservation("backend"))
				correlated++
			}

			sync := newTestWorkloadNetworkStatusSync(statusSyncTraceClient(policies...).Build())
			recorder := recordStatusSyncSpans(t, sync)
			for _, observation := range observations {
				sync.violationBuffer.Record(observation)
			}
			require.NoError(t, sync.sync(t.Context()))

			root, children := statusSyncSpans(t, recorder)
			requireStatusSyncCounts(t, root, len(policies), len(observations), correlated)
			require.Equal(t, codes.Unset, root.Status().Code)
			require.Empty(t, root.Events())
			child := children[frontend.NamespacedName()]
			requirePolicySpan(t, child, frontend.Namespace, frontend.Name, 2, 1, true)
			requireStatusSyncAck(t, sync, child, 1)
			if multiple {
				require.Len(t, children, 3)
				backend := client.ObjectKey{Namespace: attributionTestNS, Name: "backend-egress"}
				maintenance := client.ObjectKey{Namespace: "ns2", Name: frontend.Name}
				requirePolicySpan(t, children[backend], backend.Namespace, backend.Name, 1, 0, true)
				requirePolicySpan(t, children[maintenance], maintenance.Namespace, maintenance.Name, 0, 0, true)
			} else {
				require.Len(t, children, 1)
			}
			for _, child := range children {
				require.Equal(t, codes.Unset, child.Status().Code)
				require.Empty(t, child.Events())
			}
		})
	}
}

func TestStatusSyncPolicySpanFailuresAndRetries(t *testing.T) {
	t.Parallel()

	writeErr := errors.New("simulated patch failure")
	readErr := errors.New("simulated read failure")
	cases := []struct {
		name        string
		failure     statusSyncPolicyFailure
		wantCalls   []string
		wantError   string
		wantCommit  bool
		wantRetries int
	}{
		{
			name: "status patch failure", failure: statusSyncPolicyFailure{statusErr: writeErr},
			wantCalls: []string{"read", "status"}, wantError: "failed to patch WorkloadNetworkPolicy status",
		},
		{
			name: "annotation patch failure", failure: statusSyncPolicyFailure{annotationErr: writeErr},
			wantCalls: []string{"read", "status", "annotations"}, wantCommit: true,
			wantError: "failed to patch WorkloadNetworkPolicy annotations",
		},
		{
			name: "conflict recovered", failure: statusSyncPolicyFailure{conflicts: 1},
			wantCalls: []string{"read", "status", "read", "status", "annotations"}, wantCommit: true, wantRetries: 1,
		},
		{
			name: "conflicts exhausted", failure: statusSyncPolicyFailure{conflicts: maxStatusPatchAttempts},
			wantCalls: []string{"read", "status", "read", "status", "read", "status"},
			wantError: "failed to patch WorkloadNetworkPolicy status", wantRetries: 2,
		},
		{
			name: "retry read failure", failure: statusSyncPolicyFailure{conflicts: 1, retryReadErr: readErr},
			wantCalls: []string{"read", "status", "read"},
			wantError: "failed to read WorkloadNetworkPolicy", wantRetries: 1,
		},
		{
			name: "first read failure", failure: statusSyncPolicyFailure{firstReadErr: readErr},
			wantCalls: []string{"read"}, wantError: "failed to read WorkloadNetworkPolicy",
		},
		{
			name: "policy disappears after conflict", failure: statusSyncPolicyFailure{
				conflicts: 1,
				retryReadErr: apierrors.NewNotFound(
					schema.GroupResource{Resource: "workloadnetworkpolicies"},
					"frontend",
				),
			},
			wantCalls: []string{"read", "status", "read"}, wantRetries: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			frontend := newTargetedWNP("frontend-egress", "frontend", networkingv1.PolicyTypeEgress)
			frontend.Annotations = wnpWithAckAnnotation(frontend.Name).Annotations
			var calls []statusSyncPolicyCall
			fakeClient := statusSyncTraceClient(frontend).
				WithInterceptorFuncs(tc.failure.interceptors(t, frontend.NamespacedName(), &calls)).Build()
			sync := newTestWorkloadNetworkStatusSync(fakeClient)
			recorder := recordStatusSyncSpans(t, sync)
			var logs bytes.Buffer
			sync.logger = statusSyncTraceLogger(&logs)
			sync.violationBuffer.Record(statusSyncObservation("frontend"))

			require.NoError(t, sync.sync(t.Context()))

			root, children := statusSyncSpans(t, recorder)
			requireStatusSyncCounts(t, root, 1, 1, 1)
			child := children[frontend.NamespacedName()]
			ack := 0
			if tc.wantCommit {
				ack = 1
			}
			if len(tc.wantCalls) == 1 {
				require.Empty(t, children)
			} else {
				require.Len(t, children, 1)
				requirePolicySpan(t, child, frontend.Namespace, frontend.Name, 1, ack, tc.wantCommit)
				requireStatusSyncSpanOutcome(t, child, tc.wantError)
			}
			requireStatusSyncAck(t, sync, child, ack)
			requireStatusSyncSpanOutcome(t, root, tc.wantError)
			requireStatusSyncPolicyCalls(t, calls, tc.wantCalls, root, child)
			requireStatusSyncPolicyLogs(t, &logs, root, child, tc.wantError, tc.wantRetries, tc.wantCommit)
		})
	}
}

func TestStatusSyncPolicyCancellation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		shutdown bool
	}{
		{name: "active tick continues after policy failure"},
		{name: "shutdown stops after first policy", shutdown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			first := newTestWNP("first", "ns1")
			second := newTestWNP("second", "ns1")
			first.Generation, second.Generation = 1, 1
			var attempted []client.ObjectKey
			fakeClient := statusSyncTraceClient(first, second).WithInterceptorFuncs(interceptor.Funcs{
				SubResourcePatch: func(
					ctx context.Context, c client.Client, subresource string, obj client.Object, patch client.Patch,
					opts ...client.SubResourcePatchOption,
				) error {
					attempted = append(attempted, client.ObjectKeyFromObject(obj))
					if len(attempted) == 1 {
						if tc.shutdown {
							cancel()
						}
						return context.Canceled
					}
					return c.SubResource(subresource).Patch(ctx, obj, patch, opts...)
				},
			}).Build()
			sync := newTestWorkloadNetworkStatusSync(fakeClient)
			recorder := recordStatusSyncSpans(t, sync)
			var logs bytes.Buffer
			sync.logger = statusSyncTraceLogger(&logs)

			require.NoError(t, sync.sync(ctx))

			root, children := statusSyncSpans(t, recorder)
			requireStatusSyncCounts(t, root, 2, 0, 0)
			if tc.shutdown {
				require.Len(t, attempted, 1)
				require.Len(t, children, 1)
				failed := attempted[0]
				requirePolicySpan(t, children[failed], failed.Namespace, failed.Name, 0, 0, false)
				requireStatusSyncSpanOutcome(t, children[failed], "")
				requireStatusSyncSpanOutcome(t, root, "")
				records := statusSyncLogRecords(t, &logs)
				require.Len(t, records, 1)
				require.Equal(t, "INFO", records[0]["level"])
				require.Equal(t, "Stopped status sync during shutdown", records[0]["msg"])
				requireStatusSyncLogContext(t, root, records[0])
				return
			}

			require.ElementsMatch(t, []client.ObjectKey{first.NamespacedName(), second.NamespacedName()}, attempted)
			require.Len(t, children, 2)
			requireStatusSyncSpanOutcome(t, root, context.Canceled.Error())
			failed, succeeded := attempted[0], attempted[1]
			requirePolicySpan(t, children[failed], failed.Namespace, failed.Name, 0, 0, false)
			requireStatusSyncSpanOutcome(t, children[failed], context.Canceled.Error())
			requirePolicySpan(t, children[succeeded], succeeded.Namespace, succeeded.Name, 0, 0, true)
			requireStatusSyncSpanOutcome(t, children[succeeded], "")
		})
	}
}

func TestStatusSyncListFailures(t *testing.T) {
	t.Parallel()

	for _, ownershipListFails := range []bool{false, true} {
		name := "list policies"
		wantError := "failed to list WorkloadNetworkPolicies"
		if ownershipListFails {
			name = "build ownership index"
			wantError = "failed to build ownership index: failed to list NetworkPolicies"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			listErr := errors.New("simulated list failure")
			var listContexts []trace.SpanContext
			fakeClient := statusSyncTraceClient(newTestWNP("listed", "ns1")).WithInterceptorFuncs(interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					span := trace.SpanFromContext(ctx)
					require.True(t, span.IsRecording())
					listContexts = append(listContexts, span.SpanContext())
					if _, isOwnershipList := list.(*networkingv1.NetworkPolicyList); isOwnershipList == ownershipListFails {
						return listErr
					}
					return c.List(ctx, list, opts...)
				},
			}).Build()
			sync := newTestWorkloadNetworkStatusSync(fakeClient)
			recorder := recordStatusSyncSpans(t, sync)
			var logs bytes.Buffer
			sync.logger = statusSyncTraceLogger(&logs)
			sync.violationBuffer.Record(statusSyncObservation("frontend"))

			err := sync.sync(t.Context())
			require.ErrorIs(t, err, listErr)
			require.ErrorContains(t, err, wantError)
			require.Len(t, sync.violationBuffer.Drain(), 1)

			root, children := statusSyncSpans(t, recorder)
			require.Empty(t, children)
			requireStatusSyncSpanOutcome(t, root, err.Error())
			if ownershipListFails {
				require.Equal(
					t,
					[]attribute.KeyValue{attribute.Int("network_enforcer.status_sync.listed_policy_count", 1)},
					root.Attributes(),
				)
				require.Len(t, listContexts, 2)
			} else {
				require.Empty(t, root.Attributes())
				require.Len(t, listContexts, 1)
			}
			for _, sc := range listContexts {
				require.True(t, root.SpanContext().Equal(sc))
			}
			records := statusSyncLogRecords(t, &logs)
			require.Len(t, records, 1)
			require.Equal(t, "Failed to sync", records[0]["msg"])
			requireStatusSyncLogContext(t, root, records[0])
			require.Contains(t, records[0]["err"], err.Error())
		})
	}
}

func TestStatusSyncListCancellationDuringShutdown(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fakeClient := statusSyncTraceClient().WithInterceptorFuncs(interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			cancel()
			return context.Canceled
		},
	}).Build()
	sync := newTestWorkloadNetworkStatusSync(fakeClient)
	recorder := recordStatusSyncSpans(t, sync)
	var logs bytes.Buffer
	sync.logger = statusSyncTraceLogger(&logs)

	require.ErrorIs(t, sync.sync(ctx), context.Canceled)

	root, children := statusSyncSpans(t, recorder)
	require.Empty(t, children)
	requireStatusSyncSpanOutcome(t, root, "")
	records := statusSyncLogRecords(t, &logs)
	require.Len(t, records, 1)
	require.Equal(t, "INFO", records[0]["level"])
	require.Equal(t, "Stopped status sync during shutdown", records[0]["msg"])
	requireStatusSyncLogContext(t, root, records[0])
}

func TestStatusSyncCorrelationLookupFailure(t *testing.T) {
	t.Parallel()

	lookupErr := errors.New("simulated target lookup failure")
	fakeClient := statusSyncTraceClient().WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if (&client.ListOptions{}).ApplyOptions(opts).FieldSelector != nil {
				return lookupErr
			}
			return c.List(ctx, list, opts...)
		},
	}).Build()
	sync := newTestWorkloadNetworkStatusSync(fakeClient)
	recorder := recordStatusSyncSpans(t, sync)
	var logs bytes.Buffer
	sync.logger = statusSyncTraceLogger(&logs)
	for range 2 {
		sync.violationBuffer.Record(statusSyncObservation("frontend"))
	}

	require.NoError(t, sync.sync(t.Context()))

	root, children := statusSyncSpans(t, recorder)
	require.Empty(t, children)
	requireStatusSyncCounts(t, root, 0, 2, 0)
	require.Equal(t, codes.Error, root.Status().Code)
	require.Empty(t, root.Events())
	errorLogs := 0
	for _, record := range statusSyncLogRecords(t, &logs) {
		requireStatusSyncLogContext(t, root, record)
		if record["level"] == "ERROR" {
			errorLogs++
			require.Equal(t, "Failed to look up WorkloadNetworkPolicy by targetRef", record["msg"])
			require.Contains(t, record["err"], lookupErr.Error())
		}
	}
	require.Equal(t, 2, errorLogs)
}

func statusSyncTraceClient(objects ...client.Object) *fake.ClientBuilder {
	wnp := &securityv1alpha1.WorkloadNetworkPolicy{}
	return fake.NewClientBuilder().WithScheme(newTestScheme()).WithStatusSubresource(wnp).
		WithIndex(wnp, workload.WNPTargetIndexField, workload.IndexWNPByTarget).WithObjects(objects...)
}

func statusSyncObservation(subject string) violation.Observation {
	return newAttributionObservation(networkingv1.PolicyTypeEgress, deploymentRef(subject), offClusterPeer(), "")
}

func recordStatusSyncSpans(t *testing.T, syncer *WorkloadNetworkPolicyStatusSync) *tracetest.SpanRecorder {
	t.Helper()
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sdktrace.AlwaysSample()), sdktrace.WithSpanProcessor(recorder),
	)
	t.Cleanup(func() { require.NoError(t, provider.Shutdown(context.Background())) })
	syncer.tracerProvider = provider
	return recorder
}

func statusSyncSpans(
	t *testing.T,
	recorder *tracetest.SpanRecorder,
) (sdktrace.ReadOnlySpan, map[client.ObjectKey]sdktrace.ReadOnlySpan) {
	t.Helper()
	var root sdktrace.ReadOnlySpan
	children := make(map[client.ObjectKey]sdktrace.ReadOnlySpan)
	for _, span := range recorder.Ended() {
		require.Equal(t, "github.com/kubewarden/network-enforcer/internal/controller", span.InstrumentationScope().Name)
		switch span.Name() {
		case "status-sync":
			require.Nil(t, root, "a tick must end exactly one root span")
			root = span
		case "status-sync.policy":
			attrs := attribute.NewSet(span.Attributes()...)
			name, hasName := attrs.Value("network_enforcer.status_sync.policy.name")
			namespace, hasNamespace := attrs.Value("network_enforcer.status_sync.policy.namespace")
			require.True(t, hasName && hasNamespace)
			key := client.ObjectKey{Namespace: namespace.AsString(), Name: name.AsString()}
			require.NotContains(t, children, key, "a policy must end at most one span per tick")
			children[key] = span
		default:
			t.Fatalf("unexpected span: %s", span.Name())
		}
	}
	require.NotNil(t, root)
	require.False(t, root.Parent().IsValid())
	for _, child := range children {
		require.True(t, root.SpanContext().Equal(child.Parent()))
		require.Equal(t, root.SpanContext().TraceID(), child.SpanContext().TraceID())
		require.False(t, child.EndTime().After(root.EndTime()))
	}
	return root, children
}

func requireStatusSyncCounts(t *testing.T, root sdktrace.ReadOnlySpan, listed, drained, correlated int) {
	t.Helper()
	require.ElementsMatch(t, []attribute.KeyValue{
		attribute.Int("network_enforcer.status_sync.listed_policy_count", listed),
		attribute.Int("network_enforcer.status_sync.drained_observation_count", drained),
		attribute.Int("network_enforcer.status_sync.correlated_policy_count", correlated),
	}, root.Attributes())
}

func requirePolicySpan(
	t *testing.T,
	span sdktrace.ReadOnlySpan,
	namespace, name string,
	incoming, ack int,
	committed bool,
) {
	t.Helper()
	require.NotNil(t, span, "expected child for %s/%s", namespace, name)
	require.ElementsMatch(t, []attribute.KeyValue{
		attribute.String("network_enforcer.status_sync.policy.namespace", namespace),
		attribute.String("network_enforcer.status_sync.policy.name", name),
		attribute.Int("network_enforcer.status_sync.incoming_violation_count", incoming),
		attribute.Int("network_enforcer.status_sync.acknowledged_violation_count", ack),
		attribute.Bool("network_enforcer.status_sync.status_committed", committed),
	}, span.Attributes())
}

func requireStatusSyncAck(t *testing.T, sync *WorkloadNetworkPolicyStatusSync, span sdktrace.ReadOnlySpan, count int) {
	t.Helper()
	logger := sync.getOtelLogger()
	require.Equal(t, count, logger.Count())
	if count != 0 {
		require.Equal(t, eventNamePolicyViolationAcknowledged, logger.captured.EventName())
		require.True(t, logger.spanRecording)
		require.True(t, logger.spanContext.Equal(span.SpanContext()))
	}
}

func requireStatusSyncSpanOutcome(t *testing.T, span sdktrace.ReadOnlySpan, wantError string) {
	t.Helper()
	if wantError == "" {
		require.Equal(t, codes.Unset, span.Status().Code)
		require.Empty(t, span.Events())
		return
	}
	require.Equal(t, codes.Error, span.Status().Code)
	require.Len(t, span.Events(), 1)
	event := span.Events()[0]
	require.Equal(t, "exception", event.Name)
	attrs := attribute.NewSet(event.Attributes...)
	message, ok := attrs.Value("exception.message")
	require.True(t, ok)
	require.Contains(t, message.AsString(), wantError)
}

type statusSyncPolicyFailure struct {
	conflicts                                            int
	firstReadErr, retryReadErr, statusErr, annotationErr error
}

type statusSyncPolicyCall struct {
	operation string
	span      trace.SpanContext
}

func (f statusSyncPolicyFailure) interceptors(
	t *testing.T, key client.ObjectKey, calls *[]statusSyncPolicyCall,
) interceptor.Funcs {
	t.Helper()
	capture := func(ctx context.Context, operation string) {
		span := trace.SpanFromContext(ctx)
		require.True(t, span.IsRecording(), "%s should have a live span", operation)
		*calls = append(*calls, statusSyncPolicyCall{operation: operation, span: span.SpanContext()})
	}
	return interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, k client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if k != key {
				return c.Get(ctx, k, obj, opts...)
			}
			capture(ctx, "read")
			if len(*calls) == 1 && f.firstReadErr != nil {
				return f.firstReadErr
			}
			if len(*calls) > 1 && f.retryReadErr != nil {
				return f.retryReadErr
			}
			return c.Get(ctx, k, obj, opts...)
		},
		SubResourcePatch: func(
			ctx context.Context, c client.Client, subresource string, obj client.Object, patch client.Patch,
			opts ...client.SubResourcePatchOption,
		) error {
			if client.ObjectKeyFromObject(obj) != key {
				return c.SubResource(subresource).Patch(ctx, obj, patch, opts...)
			}
			capture(ctx, subresource)
			if f.conflicts > 0 {
				f.conflicts--
				resource := schema.GroupResource{
					Group:    securityv1alpha1.GroupVersion.Group,
					Resource: "workloadnetworkpolicies",
				}
				return apierrors.NewConflict(resource, key.Name, errors.New("simulated status conflict"))
			}
			if f.statusErr != nil {
				return f.statusErr
			}
			return c.SubResource(subresource).Patch(ctx, obj, patch, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if client.ObjectKeyFromObject(obj) == key {
				capture(ctx, "annotations")
				if f.annotationErr != nil {
					return f.annotationErr
				}
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
	}
}

func requireStatusSyncPolicyCalls(
	t *testing.T, calls []statusSyncPolicyCall, wantCalls []string, root, child sdktrace.ReadOnlySpan,
) {
	t.Helper()
	require.Len(t, calls, len(wantCalls))
	for i, call := range calls {
		require.Equal(t, wantCalls[i], call.operation)
		expected := root
		if i > 0 {
			expected = child
		}
		require.True(t, expected.SpanContext().Equal(call.span), "wrong span for call %d (%s)", i, call.operation)
	}
}

func statusSyncTraceLogger(out io.Writer) *slog.Logger {
	return slog.New(
		telemetry.NewTraceContextHandler(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug})),
	)
}

func statusSyncLogRecords(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	dec := json.NewDecoder(logs)
	var records []map[string]any
	for dec.More() {
		var record map[string]any
		require.NoError(t, dec.Decode(&record))
		records = append(records, record)
	}
	return records
}

func requireStatusSyncLogContext(t *testing.T, span sdktrace.ReadOnlySpan, record map[string]any) {
	t.Helper()
	require.Equal(t, span.SpanContext().TraceID().String(), record["trace_id"])
	require.Equal(t, span.SpanContext().SpanID().String(), record["span_id"])
}

func requireStatusSyncPolicyLogs(
	t *testing.T,
	logs *bytes.Buffer,
	root, child sdktrace.ReadOnlySpan,
	wantError string,
	wantRetries int,
	wantCommit bool,
) {
	t.Helper()
	const policyError = "Failed to process WorkloadNetworkPolicy"
	var updates, retries, failures int
	for _, record := range statusSyncLogRecords(t, logs) {
		switch record["msg"] {
		case policyError:
			failures++
			requireStatusSyncLogContext(t, root, record)
			require.Contains(t, record["err"], wantError)
		case "WorkloadNetworkPolicy status changed concurrently, retrying from a fresh read":
			retries++
			requireStatusSyncLogContext(t, child, record)
		case "Updated WorkloadNetworkPolicy status":
			if child != nil && record["span_id"] == child.SpanContext().SpanID().String() {
				updates++
				requireStatusSyncLogContext(t, child, record)
			}
		}
	}
	require.Equal(t, wantRetries, retries)
	if wantCommit {
		require.Equal(t, 1, updates)
	} else {
		require.Zero(t, updates)
	}
	if wantError != "" {
		require.Equal(t, 1, failures)
		require.Equal(t, policyError, root.Status().Description)
	} else {
		require.Zero(t, failures)
	}
}
