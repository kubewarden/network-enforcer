package controller

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/testutil"
	"github.com/kubewarden/network-enforcer/internal/types"
)

type annotationFailingClient struct{ client.Client }

func (annotationFailingClient) Patch(context.Context, client.Object, client.Patch, ...client.PatchOption) error {
	return errors.New("simulated annotation patch failure")
}

func TestStatusSyncRecordsOnlyCommittedViolationBatches(t *testing.T) {
	t.Parallel()
	for _, tc := range []statusMetricsCase{
		{name: "status committed and acknowledged", wantPatches: 1, wantCount: 2},
		{name: "conflict then success", conflicts: 1, wantPatches: 2, wantCount: 2},
		{name: "conflicts exhausted", conflicts: maxStatusPatchAttempts, wantPatches: maxStatusPatchAttempts, wantErr: "failed to patch WorkloadNetworkPolicy status"},
		{name: "annotation failure after commit", failAnnotations: true, wantPatches: 1, wantCount: 2, wantErr: "simulated annotation patch failure"},
		{name: "missing", missing: true},
		{name: "recreated", recreated: true},
		{name: "idle no patch", empty: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.run(t)
		})
	}
}

type statusMetricsCase struct {
	name                                       string
	conflicts                                  int
	missing, recreated, empty, failAnnotations bool
	wantPatches                                int
	wantCount                                  int64
	wantErr                                    string
}

func (tc statusMetricsCase) run(t *testing.T) {
	t.Helper()
	wnp := wnpWithAckAnnotation("ack-policy")
	wnp.UID = "current"
	if tc.empty {
		wnp.Annotations = nil
	}
	builder := fake.NewClientBuilder().WithScheme(newTestScheme()).WithStatusSubresource(wnp)
	if !tc.missing {
		builder.WithObjects(wnp)
	}
	inner := builder.Build()
	recorder := &statusPatchRecorder{Client: inner, conflicts: tc.conflicts}
	var statusClient client.Client = recorder
	if tc.failAnnotations {
		statusClient = annotationFailingClient{Client: recorder}
	}
	instruments, reader := testutil.NewMetricInstruments(t, types.ProviderCilium)
	syncer, err := NewWorkloadNetworkPolicyStatusSync(
		statusClient,
		inner,
		slog.New(slog.DiscardHandler),
		&WorkloadNetworkPolicyStatusSyncConfig{
			UpdateInterval: time.Minute, Provider: types.ProviderCilium, Instruments: instruments,
		},
	)
	require.NoError(t, err)
	listed := wnp.DeepCopy()
	if tc.recreated {
		listed.UID = "previous"
	}
	var batch []securityv1alpha1.ViolationRecord
	if !tc.empty {
		batch = []securityv1alpha1.ViolationRecord{ackTestViolation(wnp.Name), ackTestViolation(wnp.Name)}
	}
	err = syncer.processWorkloadNetworkPolicy(t.Context(), listed, violationBatch{records: batch})
	if tc.wantErr == "" {
		require.NoError(t, err)
	} else {
		require.ErrorContains(t, err, tc.wantErr)
	}
	require.Equal(t, tc.wantPatches, recorder.statusPatches)
	testutil.AssertCounter(
		t,
		reader,
		"network_enforcer_violations_recorded_total",
		tc.wantCount,
		attribute.String("provider", "cilium"),
	)
	if tc.wantCount > 0 {
		var stored securityv1alpha1.WorkloadNetworkPolicy
		require.NoError(t, inner.Get(t.Context(), wnp.NamespacedName(), &stored))
		require.Zero(t, stored.Status.ActiveViolationCount)
	}
}
