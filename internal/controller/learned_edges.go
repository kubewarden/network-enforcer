package controller

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/types"
)

const (
	learnedEdgeListTimeout = 5 * time.Second
	maxLearnedEdges        = 100_000
	maxLearnedEdgeWork     = 1_000_000
)

type learnedEdge struct {
	namespace string
	target    securityv1alpha1.WorkloadTargetRef
	direction networkingv1.PolicyType
	peer      string
	protocol  corev1.Protocol
	port      string
}

type learnedEdgeCollector struct {
	edges    map[learnedEdge]struct{}
	maxEdges int
	maxWork  int
	work     int
}

func (c *learnedEdgeCollector) add(edge learnedEdge) error {
	c.work++
	if c.work > c.maxWork {
		return fmt.Errorf("learned edge work limit %d exceeded", c.maxWork)
	}
	if _, exists := c.edges[edge]; exists {
		return nil
	}
	if len(c.edges) >= c.maxEdges {
		return fmt.Errorf("learned edge limit %d exceeded", c.maxEdges)
	}
	c.edges[edge] = struct{}{}
	return nil
}

func CountLearnedEdges(ctx context.Context, reader client.Reader, provider types.Provider) (int64, error) {
	return countLearnedEdges(ctx, reader, provider, maxLearnedEdges, maxLearnedEdgeWork)
}

func countLearnedEdges(
	ctx context.Context,
	reader client.Reader,
	provider types.Provider,
	maxEdges int,
	maxWork int,
) (int64, error) {
	var backend securityv1alpha1.PolicyBackend
	switch provider {
	case types.ProviderIstio:
		backend = securityv1alpha1.PolicyBackendIstio
	case types.ProviderCilium, types.ProviderCalico:
		backend = securityv1alpha1.PolicyBackendKubernetes
	default:
		return 0, fmt.Errorf("unsupported learned edge provider %q", provider)
	}

	listCtx, cancel := context.WithTimeout(ctx, learnedEdgeListTimeout)
	defer cancel()
	var proposals securityv1alpha1.WorkloadNetworkPolicyProposalList
	if err := reader.List(listCtx, &proposals); err != nil {
		return 0, fmt.Errorf("listing policy proposals: %w", err)
	}

	collector := &learnedEdgeCollector{
		edges:    make(map[learnedEdge]struct{}),
		maxEdges: maxEdges,
		maxWork:  maxWork,
	}
	for n := range proposals.Items {
		proposal := &proposals.Items[n]
		if proposal.Spec.Backend != backend {
			continue
		}
		target := learnedEdge{
			namespace: proposal.Namespace,
			target:    proposal.Spec.TargetRef,
			direction: proposal.Spec.Direction,
		}
		switch backend {
		case securityv1alpha1.PolicyBackendIstio:
			if err := addIstioLearnedEdges(collector, target, proposal.Spec.Istio); err != nil {
				return 0, fmt.Errorf("normalizing proposal %s: %w", proposal.NamespacedName(), err)
			}
		case securityv1alpha1.PolicyBackendKubernetes:
			if err := addKubernetesLearnedEdges(collector, target, proposal.Spec.Kubernetes); err != nil {
				return 0, fmt.Errorf("normalizing proposal %s: %w", proposal.NamespacedName(), err)
			}
		}
	}
	return int64(len(collector.edges)), nil
}

func addKubernetesLearnedEdges(
	collector *learnedEdgeCollector,
	target learnedEdge,
	spec *networkingv1.NetworkPolicySpec,
) error {
	if spec == nil {
		return nil
	}
	switch target.direction {
	case networkingv1.PolicyTypeIngress:
		for _, rule := range spec.Ingress {
			if err := addKubernetesLearnedRule(collector, target, rule.From, rule.Ports); err != nil {
				return err
			}
		}
	case networkingv1.PolicyTypeEgress:
		for _, rule := range spec.Egress {
			if err := addKubernetesLearnedRule(collector, target, rule.To, rule.Ports); err != nil {
				return err
			}
		}
	}
	return nil
}

func addKubernetesLearnedRule(
	collector *learnedEdgeCollector,
	edge learnedEdge,
	peers []networkingv1.NetworkPolicyPeer,
	ports []networkingv1.NetworkPolicyPort,
) error {
	if len(peers) == 0 {
		peers = []networkingv1.NetworkPolicyPeer{{}}
	}
	for _, peer := range peers {
		key, err := canonicalPeer(peer)
		if err != nil {
			return err
		}
		edge.peer = key
		if len(ports) == 0 {
			edge.protocol, edge.port = "", ""
			if addErr := collector.add(edge); addErr != nil {
				return addErr
			}
		}
		for _, port := range ports {
			edge.protocol = corev1.ProtocolTCP
			if port.Protocol != nil {
				edge.protocol = *port.Protocol
			}
			edge.port = canonicalKubernetesPort(port)
			if addErr := collector.add(edge); addErr != nil {
				return addErr
			}
		}
	}
	return nil
}

func canonicalKubernetesPort(port networkingv1.NetworkPolicyPort) string {
	if port.Port == nil {
		return ""
	}
	if port.EndPort != nil {
		return fmt.Sprintf("%s-%d", port.Port.String(), *port.EndPort)
	}
	if port.Port.Type == intstr.String {
		return "name:" + port.Port.StrVal
	}
	return port.Port.String()
}

func canonicalPeer(peer networkingv1.NetworkPolicyPeer) (string, error) {
	peer.PodSelector = canonicalSelector(peer.PodSelector)
	peer.NamespaceSelector = canonicalSelector(peer.NamespaceSelector)
	if peer.IPBlock != nil {
		peer.IPBlock = peer.IPBlock.DeepCopy()
		peer.IPBlock.CIDR = canonicalCIDR(peer.IPBlock.CIDR)
		for i, except := range peer.IPBlock.Except {
			peer.IPBlock.Except[i] = canonicalCIDR(except)
		}
		slices.Sort(peer.IPBlock.Except)
		peer.IPBlock.Except = slices.Compact(peer.IPBlock.Except)
	}
	data, err := json.Marshal(peer)
	return string(data), err
}

func canonicalSelector(selector *metav1.LabelSelector) *metav1.LabelSelector {
	if selector == nil {
		return nil
	}
	selector = selector.DeepCopy()
	for i := range selector.MatchExpressions {
		values := selector.MatchExpressions[i].Values
		slices.Sort(values)
		selector.MatchExpressions[i].Values = slices.Compact(values)
	}
	compare := func(a, b metav1.LabelSelectorRequirement) int {
		return cmp.Or(
			cmp.Compare(a.Key, b.Key),
			cmp.Compare(a.Operator, b.Operator),
			slices.Compare(a.Values, b.Values),
		)
	}
	slices.SortFunc(selector.MatchExpressions, compare)
	selector.MatchExpressions = slices.CompactFunc(
		selector.MatchExpressions,
		func(a, b metav1.LabelSelectorRequirement) bool {
			return compare(a, b) == 0
		},
	)
	return selector
}

func canonicalCIDR(value string) string {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked().String()
	}
	return value
}

func addIstioLearnedEdges(
	collector *learnedEdgeCollector,
	edge learnedEdge,
	spec *securityv1alpha1.IstioAuthorizationPolicySpec,
) error {
	if spec == nil {
		return nil
	}
	edge.direction = networkingv1.PolicyTypeIngress
	for _, rule := range spec.Rules {
		if err := visitIstioRuleEdges(rule, func(principal, port string) error {
			edge.peer, edge.port = principal, port
			return collector.add(edge)
		}); err != nil {
			return err
		}
	}
	return nil
}

func visitIstioRuleEdges(
	rule securityv1alpha1.IstioAuthorizationPolicyRule,
	visit func(principal, port string) error,
) error {
	from, to := rule.From, rule.To
	if len(from) == 0 {
		from = []securityv1alpha1.IstioFrom{{}}
	}
	if len(to) == 0 {
		to = []securityv1alpha1.IstioTo{{}}
	}
	for _, source := range from {
		for _, principal := range learnedValues(source.Source.Principals) {
			for _, destination := range to {
				for _, port := range learnedValues(destination.Operation.Ports) {
					if err := visit(principal, canonicalIstioPort(port)); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func learnedValues(values []string) []string {
	if len(values) == 0 {
		return []string{""}
	}
	return values
}

func canonicalIstioPort(port string) string {
	first, last, isRange := strings.Cut(port, "-")
	start, err := strconv.ParseUint(first, 10, 16)
	if err != nil {
		return port
	}
	if !isRange {
		return strconv.FormatUint(start, 10)
	}
	end, err := strconv.ParseUint(last, 10, 16)
	if err != nil {
		return port
	}
	return fmt.Sprintf("%d-%d", start, end)
}
