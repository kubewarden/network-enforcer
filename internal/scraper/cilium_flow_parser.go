package scraper

import (
	"context"
	"errors"
	"fmt"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	hubbleObserver "github.com/cilium/cilium/api/v1/observer"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"

	securityv1alpha1 "github.com/kubewarden/network-enforcer/api/v1alpha1"
	"github.com/kubewarden/network-enforcer/internal/types"
	"github.com/kubewarden/network-enforcer/internal/violation"
	"github.com/kubewarden/network-enforcer/internal/workload"
)

func convertCiliumKindToSecurityWorkloadKind(kind string) securityv1alpha1.WorkloadKind {
	// Today Cilium is following the same naming we use ("Deployment", "StatefulSet", "DaemonSet")
	// so no need of extra conversion for types.
	return securityv1alpha1.WorkloadKind(kind)
}

func handleNoWorkload(endpoint *hubbleObserver.Endpoint) (*securityv1alpha1.WorkloadRef, error) {
	// Here we have 2 possible cases
	// 1. the endpoint is a pod but hubble is not able to resolve the workload.
	// 2. the endpoint is not a pod but the local node.
	if endpoint.GetPodName() != "" {
		// This is an example where the pod is part of a deployment
		// but hubble is not able to resolve it. We return the pod here as
		// workload and we will try the resolution later.
		//
		// "destination": {
		// 	"identity": 24995,
		// 	"cluster_name": "default",
		// 	"namespace": "kube-system",
		// 	"labels": [
		// 		"k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name=kube-system",
		// 		"k8s:io.cilium.k8s.policy.cluster=default",
		// 		"k8s:io.cilium.k8s.policy.serviceaccount=coredns",
		// 		"k8s:io.kubernetes.pod.namespace=kube-system",
		// 		"k8s:k8s-app=kube-dns"
		// 	],
		// 	"pod_name": "coredns-7d764666f9-hjbxq"
		// },
		return &securityv1alpha1.WorkloadRef{
			Namespace: endpoint.GetNamespace(),
			OwnerName: endpoint.GetPodName(),
			OwnerKind: securityv1alpha1.WorkloadKindPod,
		}, nil
	}

	// in case of host connections or connections to the api server we usually don't have a workload associated.
	// Learning skips those cases; a violation keeps such a peer by its IP.
	// Examples:
	// "source":{"identity":1,"labels":["reserved:host"]}
	// "source":{"identity":1,"labels":["reserved:host","reserved:kube-apiserver"]}
	return nil, errEndpointHasNoWorkload
}

func fromEndpointToWorkloadRef(endpoint *hubbleObserver.Endpoint) (*securityv1alpha1.WorkloadRef, error) {
	if endpoint == nil {
		return nil, errors.New("endpoint is nil")
	}

	if len(endpoint.GetWorkloads()) == 0 {
		return handleNoWorkload(endpoint)
	}

	if len(endpoint.GetWorkloads()) > 1 {
		return nil, fmt.Errorf("endpoint should have only one workload, got %d. workloads: %v",
			len(endpoint.GetWorkloads()), endpoint.GetWorkloads())
	}

	parsedWorkload := endpoint.GetWorkloads()[0]

	return &securityv1alpha1.WorkloadRef{
		Namespace: endpoint.GetNamespace(),
		OwnerName: parsedWorkload.GetName(),
		OwnerKind: convertCiliumKindToSecurityWorkloadKind(parsedWorkload.GetKind()),
		Identity:  "", // we don't need it for Cilium
		// we will compute the selector only if the workload is supported.
	}, nil
}

func discardFlow(flowInfo *flowpb.Flow) bool {
	isReply := flowInfo.GetIsReply()
	// For now we ignore reply flows, as they are not relevant for learning traffic for k8s network policies.
	// We intentionally do not filter on TraceReason or TCP flags: we report
	// each Hubble forwarded event as observed. Multiple events can belong to
	// the same TCP session (e.g. SYN, ESTABLISHED ACK/PSH, FIN), so
	// violationCount may overcount relative to unique sessions.
	//
	// In flows with `DROPPED` verdict, `is_reply` field is `nil` so we shouldn't drop them.
	// We should just drop when the field is there and it is true.
	return isReply != nil && isReply.GetValue()
}

func violationTimestamp(flow *flowpb.Flow) metav1.Time {
	if ts := flow.GetTime(); ts != nil {
		return metav1.NewTime(ts.AsTime())
	}
	return metav1.Now()
}

func extractPortAndProtocol(flowInfo *flowpb.Flow) (int32, corev1.Protocol, error) {
	layer4 := flowInfo.GetL4()
	if layer4 == nil {
		return 0, "", errors.New("found flow with nil layer4")
	}
	var rawPort uint32
	var proto corev1.Protocol
	switch layer4.GetProtocol().(type) {
	case *flowpb.Layer4_TCP:
		proto = corev1.ProtocolTCP
		rawPort = layer4.GetTCP().GetDestinationPort()
	case *flowpb.Layer4_UDP:
		proto = corev1.ProtocolUDP
		rawPort = layer4.GetUDP().GetDestinationPort()
	default:
		return 0, "", fmt.Errorf("%w: %T", errUnsupportedProtocol, layer4.GetProtocol())
	}
	dstPort, err := portToInt32(rawPort)
	if err != nil {
		return 0, "", err
	}
	return dstPort, proto, nil
}

func shouldSkipWorkload(workload *securityv1alpha1.WorkloadRef) bool {
	// we keep also pods here because we will handle them later
	return !workload.IsSupported() && workload.OwnerKind != securityv1alpha1.WorkloadKindPod
}

// ciliumWorkloadRef parses a flow endpoint. skip reports that the endpoint has
// no supported workload (none at all, e.g. reserved:world, or an unsupported
// kind); ref is then nil when the endpoint has no workload.
func ciliumWorkloadRef(endpoint *hubbleObserver.Endpoint) (*securityv1alpha1.WorkloadRef, bool, error) {
	ref, err := fromEndpointToWorkloadRef(endpoint)
	if errors.Is(err, errEndpointHasNoWorkload) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	return ref, shouldSkipWorkload(ref), nil
}

// ciliumViolationEndpoints applies the violation rule to a dropped flow's
// endpoints: the subject (source for egress, destination for ingress) must be a
// workload, while a peer without one (e.g. reserved:world) is kept by its IP so
// violations with an off-cluster peer are still recorded. It reports false when
// the subject is not a workload.
func ciliumViolationEndpoints(
	flow *flowpb.Flow,
	direction networkingv1.PolicyType,
	source *securityv1alpha1.WorkloadRef, skipSource bool,
	dest *securityv1alpha1.WorkloadRef, skipDest bool,
) (*securityv1alpha1.WorkloadRef, *securityv1alpha1.WorkloadRef, bool) {
	if direction == networkingv1.PolicyTypeEgress {
		if dest == nil {
			dest = &securityv1alpha1.WorkloadRef{OwnerName: flow.GetIP().GetDestination()}
		}
		return source, dest, !skipSource
	}
	if source == nil {
		source = &securityv1alpha1.WorkloadRef{OwnerName: flow.GetIP().GetSource()}
	}
	return source, dest, !skipDest
}

func parseCiliumFlowResponse(flow *flowpb.Flow) processFlowResult {
	if discardFlow(flow) {
		return processFlowSkip()
	}

	dstPort, proto, err := extractPortAndProtocol(flow)
	if err != nil {
		if errors.Is(err, errUnsupportedProtocol) {
			return processFlowSkip()
		}
		return processFlowError(err)
	}

	sourceWorkload, skipSource, err := ciliumWorkloadRef(flow.GetSource())
	if err != nil {
		return processFlowError(fmt.Errorf("cannot get source workload: %w", err))
	}
	destWorkload, skipDest, err := ciliumWorkloadRef(flow.GetDestination())
	if err != nil {
		return processFlowError(fmt.Errorf("cannot get destination workload: %w", err))
	}

	if flow.GetVerdict() == hubbleObserver.Verdict_DROPPED {
		// Dropped doesn't necessarily mean a policy dropped the traffic, there could be
		// other reasons (e.g. invalid IPV6 extension header). So we need to check the
		// drop reason. In case of drops not related to a policy, we skip the flow for now.
		//
		// `DropReason_POLICY_DENY` -> a policy explicitly denied the traffic.
		// `DropReason_POLICY_DENIED` -> the packet was implicitly dropped because there were no policies allowing it.
		if flow.GetDropReasonDesc() != hubbleObserver.DropReason_POLICY_DENIED &&
			flow.GetDropReasonDesc() != hubbleObserver.DropReason_POLICY_DENY {
			return processFlowSkip()
		}

		// we need the direction to determine if the violation happens at the source or destination
		var direction networkingv1.PolicyType
		switch flow.GetTrafficDirection() {
		case hubbleObserver.TrafficDirection_TRAFFIC_DIRECTION_UNKNOWN:
			return processFlowError(errors.New("found violation flow with unknown traffic direction"))
		case hubbleObserver.TrafficDirection_INGRESS:
			direction = networkingv1.PolicyTypeIngress
		case hubbleObserver.TrafficDirection_EGRESS:
			direction = networkingv1.PolicyTypeEgress
		}

		source, dest, ok := ciliumViolationEndpoints(
			flow, direction, sourceWorkload, skipSource, destWorkload, skipDest)
		if !ok {
			return processFlowSkip()
		}

		observation := violation.Observation{
			Provider:  securityv1alpha1.PolicyBackendKubernetes,
			Direction: direction,
			Timestamp: violationTimestamp(flow),
			Source:    *source,
			Dest:      *dest,
			Protocol:  proto,
			DstPort:   dstPort,
			Action:    securityv1alpha1.WorkloadNetworkPolicyModeProtect,
			// for now our policy are of ALLOW type so we never have a
			// correlation cilium-side. We will try to resolve the denying
			// policy later on in the flow
			DenyingPolicyNamespace: "",
			DenyingPolicyName:      "",
		}
		return processFlowRecordViolation(observation)
	}

	if skipSource || skipDest {
		return processFlowSkip()
	}
	return processFlowEnqueue(types.LearningEvent{
		Source:   sourceWorkload,
		Dest:     destWorkload,
		DstPort:  dstPort,
		Protocol: proto,
		Backend:  securityv1alpha1.PolicyBackendKubernetes,
	})
}

func (s *CiliumScraper) resolve(ctx context.Context, ref *securityv1alpha1.WorkloadRef) error {
	if ref.OwnerKind == securityv1alpha1.WorkloadKindPod {
		return s.resolvePod(ctx, ref)
	}
	return completeSelector(ctx, s.Client, ref)
}

func (s *CiliumScraper) resolvePod(ctx context.Context, ref *securityv1alpha1.WorkloadRef) error {
	resolved, err := workload.Get(ctx, s.Client, k8stypes.NamespacedName{
		Namespace: ref.Namespace,
		Name:      ref.OwnerName,
	})
	if err != nil {
		return fmt.Errorf("failed to resolve pod %q to workload: %w", ref.OwnerName, err)
	}
	// it is possible that here we have still a pod as kind if the pod was a standalone pod
	// in this case we skip.
	if !resolved.IsSupported() {
		return errSkipWorkload
	}
	*ref = resolved
	return nil
}

func (s *CiliumScraper) processFlow(
	ctx context.Context,
	flow *hubbleObserver.GetFlowsResponse,
) processFlowResult {
	if flow == nil {
		return processFlowError(errors.New("found nil flow"))
	}

	switch flow.GetResponseTypes().(type) {
	case *hubbleObserver.GetFlowsResponse_Flow:
		flowResponse := flow.GetFlow()
		if flowResponse == nil {
			return processFlowError(errors.New("found nil response flow"))
		}
		s.Instruments.RecordFlow(ctx, types.ProviderCilium)
		return resolveParsedFlow(
			ctx,
			s.resolve,
			s.Client,
			parseCiliumFlowResponse(flowResponse),
		)
	case *hubbleObserver.GetFlowsResponse_LostEvents:
		flowLost := flow.GetLostEvents()
		if flowLost == nil {
			return processFlowError(errors.New("found nil flow lost event"))
		}
		s.Logger.WarnContext(ctx, "Hubble lost events",
			"count", flowLost.GetNumEventsLost(),
			"source", flowLost.GetSource(),
		)
		return processFlowSkip()
	case *hubbleObserver.GetFlowsResponse_NodeStatus:
		return processFlowSkip()
	default:
		return processFlowSkip()
	}
}
