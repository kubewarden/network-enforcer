package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/types"
)

func edgeProposal(
	name string,
	direction networkingv1.PolicyType,
	spec securityv1alpha1.PolicyBackendSpec,
) *securityv1alpha1.WorkloadNetworkPolicyProposal {
	return &securityv1alpha1.WorkloadNetworkPolicyProposal{
		Name: name, Namespace: "default",
		Spec: securityv1alpha1.WorkloadNetworkPolicyProposalSpec{
			PolicyBackendSpec: spec,
			WorkloadTargetingSpec: securityv1alpha1.WorkloadTargetingSpec{
				Direction: direction,
				TargetRef: securityv1alpha1.WorkloadTargetRef{
					Kind: securityv1alpha1.WorkloadKindDeployment,
					Name: "server",
				},
			},
		},
	}
}

func assertEdgeCount(t *testing.T, reader client.Reader, provider types.Provider, count int64) {
	t.Helper()
	got, err := CountLearnedEdges(t.Context(), reader, provider)
	require.NoError(t, err)
	require.Equal(t, count, got)
}

func TestCountLearnedEdgesKubernetes(t *testing.T) {
	t.Parallel()
	peer := networkingv1.NetworkPolicyPeer{
		PodSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"app": "client", "group": "db"},
			MatchExpressions: []metav1.LabelSelectorRequirement{
				{Key: "tier", Operator: metav1.LabelSelectorOpIn, Values: []string{"a", "b"}},
				{Key: "owner", Operator: metav1.LabelSelectorOpExists},
			},
		},
		NamespaceSelector: &metav1.LabelSelector{},
	}
	reordered := peer.DeepCopy()
	expressions := reordered.PodSelector.MatchExpressions
	expressions[0].Values = []string{"b", "a", "b"}
	expressions[0], expressions[1] = expressions[1], expressions[0]
	ip := networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{
		CIDR: "10.0.0.0/8", Except: []string{"10.2.0.0/16", "10.1.0.0/16"},
	}}
	ipReordered := networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{
		CIDR: "10.0.0.1/8", Except: []string{"10.1.0.0/16", "10.2.0.0/16"},
	}}
	tcp, udp := corev1.ProtocolTCP, corev1.ProtocolUDP
	number, name := intstr.FromInt32(80), intstr.FromString("http")
	ports := []networkingv1.NetworkPolicyPort{
		{Port: &number}, {Port: &number, Protocol: &tcp}, {Port: &number, Protocol: &udp},
		{Port: &name}, {Port: &number, EndPort: new(int32(90))}, {},
	}
	ingress := edgeProposal("ingress", networkingv1.PolicyTypeIngress, securityv1alpha1.PolicyBackendSpec{
		Backend: securityv1alpha1.PolicyBackendKubernetes,
		Kubernetes: &networkingv1.NetworkPolicySpec{
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{From: []networkingv1.NetworkPolicyPeer{peer, *reordered, ip, ipReordered}, Ports: ports},
				{}, {From: []networkingv1.NetworkPolicyPeer{{}}},
			},
			Egress: []networkingv1.NetworkPolicyEgressRule{{}},
		},
	})
	egress := edgeProposal("egress", networkingv1.PolicyTypeEgress, securityv1alpha1.PolicyBackendSpec{
		Backend: securityv1alpha1.PolicyBackendKubernetes,
		Kubernetes: &networkingv1.NetworkPolicySpec{Egress: []networkingv1.NetworkPolicyEgressRule{
			{}, {Ports: []networkingv1.NetworkPolicyPort{{}}},
		}},
	})
	duplicate := ingress.DeepCopy()
	duplicate.Name = "duplicate"
	foreign := edgeProposal("foreign", networkingv1.PolicyTypeIngress, securityv1alpha1.PolicyBackendSpec{
		Backend: securityv1alpha1.PolicyBackendIstio,
		Istio: &securityv1alpha1.IstioAuthorizationPolicySpec{
			Rules: []securityv1alpha1.IstioAuthorizationPolicyRule{{}},
		},
	})
	reader := fake.NewClientBuilder().
		WithScheme(newTestScheme()).
		WithObjects(ingress, egress, duplicate, foreign).
		Build()
	assertEdgeCount(t, reader, types.ProviderCilium, 13)
	assertEdgeCount(t, reader, types.ProviderCalico, 13)
	assertEdgeCount(t, reader, types.ProviderIstio, 1)
	require.Equal(t, []string{"b", "a", "b"}, expressions[1].Values)
}

func TestCountLearnedEdgesIstioProposalLifecycle(t *testing.T) {
	t.Parallel()
	proposal := edgeProposal("learned", networkingv1.PolicyTypeIngress, securityv1alpha1.PolicyBackendSpec{
		Backend: securityv1alpha1.PolicyBackendIstio,
		Istio: &securityv1alpha1.IstioAuthorizationPolicySpec{Rules: []securityv1alpha1.IstioAuthorizationPolicyRule{
			{
				From: []securityv1alpha1.IstioFrom{
					{Source: securityv1alpha1.IstioSource{Principals: []string{"a", "b"}}},
					{Source: securityv1alpha1.IstioSource{Principals: []string{"*", "a"}}},
				},
				To: []securityv1alpha1.IstioTo{
					{Operation: securityv1alpha1.IstioOperation{Ports: []string{"80", "443"}}},
					{Operation: securityv1alpha1.IstioOperation{Ports: []string{"080"}}},
				},
			},
			{}, {From: []securityv1alpha1.IstioFrom{{}}, To: []securityv1alpha1.IstioTo{{}}},
		}},
	})
	reader := fake.NewClientBuilder().WithScheme(newTestScheme()).Build()
	assertEdgeCount(t, reader, types.ProviderIstio, 0)
	require.NoError(t, reader.Create(t.Context(), proposal))
	assertEdgeCount(t, reader, types.ProviderIstio, 7)
	assertEdgeCount(t, reader, types.ProviderIstio, 7)

	other := proposal.DeepCopy()
	other.ResourceVersion = ""
	other.Namespace = "other"
	require.NoError(t, reader.Create(t.Context(), other))
	assertEdgeCount(t, reader, types.ProviderIstio, 14)
	proposal.Spec.Istio.Rules = proposal.Spec.Istio.Rules[:1]
	require.NoError(t, reader.Update(t.Context(), proposal))
	assertEdgeCount(t, reader, types.ProviderIstio, 13)
	require.NoError(t, reader.Delete(t.Context(), other))
	assertEdgeCount(t, reader, types.ProviderIstio, 6)
	require.NoError(t, reader.Delete(t.Context(), proposal))
	assertEdgeCount(t, reader, types.ProviderIstio, 0)
}

func TestCountLearnedEdgesBoundsWorkAndSize(t *testing.T) {
	t.Parallel()
	proposal := edgeProposal("bounded", networkingv1.PolicyTypeIngress, securityv1alpha1.PolicyBackendSpec{
		Backend: securityv1alpha1.PolicyBackendIstio,
		Istio: &securityv1alpha1.IstioAuthorizationPolicySpec{Rules: []securityv1alpha1.IstioAuthorizationPolicyRule{
			{
				From: []securityv1alpha1.IstioFrom{
					{Source: securityv1alpha1.IstioSource{Principals: []string{"a", "b"}}},
				},
				To: []securityv1alpha1.IstioTo{
					{Operation: securityv1alpha1.IstioOperation{Ports: []string{"80", "443"}}},
				},
			},
		}},
	})
	reader := fake.NewClientBuilder().WithScheme(newTestScheme()).WithObjects(proposal).Build()
	_, err := countLearnedEdges(t.Context(), reader, types.ProviderIstio, 3, 100)
	require.ErrorContains(t, err, "learned edge limit")
	_, err = countLearnedEdges(t.Context(), reader, types.ProviderIstio, 100, 3)
	require.ErrorContains(t, err, "learned edge work limit")
	count, err := countLearnedEdges(t.Context(), reader, types.ProviderIstio, 4, 4)
	require.NoError(t, err)
	require.Equal(t, int64(4), count)
}

func TestCountLearnedEdgesErrors(t *testing.T) {
	t.Parallel()
	reader := fake.NewClientBuilder().WithScheme(newTestScheme()).Build()
	_, err := CountLearnedEdges(t.Context(), reader, types.Provider("unknown"))
	require.ErrorContains(t, err, "unsupported learned edge provider")
	_, err = CountLearnedEdges(t.Context(), failingListReader{err: errors.New("list failed")}, types.ProviderCilium)
	require.ErrorContains(t, err, "listing policy proposals")
}

type failingListReader struct {
	client.Reader

	err error
}

func (r failingListReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return r.err
}

func TestCountLearnedEdgesNilSpecsAndFallbacks(t *testing.T) {
	t.Parallel()
	nilKubernetes := edgeProposal("nil-kubernetes", networkingv1.PolicyTypeIngress, securityv1alpha1.PolicyBackendSpec{
		Backend: securityv1alpha1.PolicyBackendKubernetes,
	})
	nilIstio := edgeProposal("nil-istio", networkingv1.PolicyTypeIngress, securityv1alpha1.PolicyBackendSpec{
		Backend: securityv1alpha1.PolicyBackendIstio,
	})
	invalidCIDR := edgeProposal("invalid-cidr", networkingv1.PolicyTypeIngress, securityv1alpha1.PolicyBackendSpec{
		Backend: securityv1alpha1.PolicyBackendKubernetes,
		Kubernetes: &networkingv1.NetworkPolicySpec{Ingress: []networkingv1.NetworkPolicyIngressRule{{
			From: []networkingv1.NetworkPolicyPeer{{
				IPBlock: &networkingv1.IPBlock{CIDR: "not-a-cidr", Except: []string{"also-bad"}},
			}},
		}}},
	})
	istioPorts := edgeProposal("istio-ports", networkingv1.PolicyTypeIngress, securityv1alpha1.PolicyBackendSpec{
		Backend: securityv1alpha1.PolicyBackendIstio,
		Istio: &securityv1alpha1.IstioAuthorizationPolicySpec{Rules: []securityv1alpha1.IstioAuthorizationPolicyRule{{
			To: []securityv1alpha1.IstioTo{{
				Operation: securityv1alpha1.IstioOperation{Ports: []string{"80-90", "80-bad"}},
			}},
		}}},
	})
	reader := fake.NewClientBuilder().
		WithScheme(newTestScheme()).
		WithObjects(nilKubernetes, nilIstio, invalidCIDR, istioPorts).
		Build()
	assertEdgeCount(t, reader, types.ProviderCilium, 1)
	assertEdgeCount(t, reader, types.ProviderIstio, 2)
}

func TestCountLearnedEdgesKubernetesLimitErrors(t *testing.T) {
	t.Parallel()
	peer := networkingv1.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{}}
	portValue := intstr.FromInt32(80)
	port := networkingv1.NetworkPolicyPort{Port: &portValue}
	cases := []struct {
		name string
		spec *networkingv1.NetworkPolicySpec
	}{
		{
			name: "ingress without ports",
			spec: &networkingv1.NetworkPolicySpec{Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{peer},
			}}},
		},
		{
			name: "ingress with ports",
			spec: &networkingv1.NetworkPolicySpec{Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{peer}, Ports: []networkingv1.NetworkPolicyPort{port},
			}}},
		},
		{
			name: "egress",
			spec: &networkingv1.NetworkPolicySpec{Egress: []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{peer},
			}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			direction := networkingv1.PolicyTypeIngress
			if tc.name == "egress" {
				direction = networkingv1.PolicyTypeEgress
			}
			proposal := edgeProposal("limited", direction, securityv1alpha1.PolicyBackendSpec{
				Backend:    securityv1alpha1.PolicyBackendKubernetes,
				Kubernetes: tc.spec,
			})
			reader := fake.NewClientBuilder().WithScheme(newTestScheme()).WithObjects(proposal).Build()
			_, err := countLearnedEdges(t.Context(), reader, types.ProviderCilium, 0, 100)
			require.ErrorContains(t, err, "normalizing proposal")
			require.ErrorContains(t, err, "learned edge limit")
		})
	}
}
