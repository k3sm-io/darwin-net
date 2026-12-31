/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package netpol

import (
	"net/netip"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// The cluster DNS service as a destination: its port, and the port names its
// Service and the stock DNS deployment declare.
const (
	dnsPort        = 53
	dnsPortNameUDP = "dns"
	dnsPortNameTCP = "dns-tcp"
)

// maxPort is the highest valid TCP, UDP or SCTP port.
const maxPort = 65535

// State is the cluster view a verdict is taken against. The evaluator only reads
// it, so one State may serve concurrent calls.
type State struct {
	// Policies holds every NetworkPolicy that may select a queried pod. Policies
	// of other namespaces are ignored, and so are nil entries.
	Policies []*networkingv1.NetworkPolicy
	// Namespaces holds the Namespace objects whose labels namespaceSelector reads.
	// A peer whose namespace is missing here matches no namespaceSelector.
	Namespaces []*corev1.Namespace
	// ClusterRanges holds the pod and Service address ranges. No ipBlock matches a
	// PeerOutside or PeerNode address inside one of them. When it is empty or holds
	// an invalid prefix, no such address can be told from a cluster address, and
	// ipBlock matches none of them.
	ClusterRanges []netip.Prefix
}

// PeerKind says what one end of a connection is.
type PeerKind uint8

const (
	// PeerUnknown is the zero value: an end nobody classified. It is always denied.
	PeerUnknown PeerKind = iota
	// PeerPod is a pod, given in Peer.Pod with its namespace and name set.
	PeerPod
	// PeerOutside is an address outside the cluster, given in Peer.Addr. An
	// unspecified, loopback, link-local, multicast or broadcast address is denied.
	PeerOutside
	// PeerNode is an address of a cluster node, given in Peer.Addr. The addresses
	// denied for PeerOutside are denied here too.
	PeerNode
	// PeerDNS is the cluster DNS service, with its Service address in Peer.Addr and
	// its Service labels in Peer.Labels. It is a destination only.
	PeerDNS
	// PeerAPIServer is the apiserver, with its advertised endpoint address in
	// Peer.Addr. It is a destination only: a connection the apiserver opens comes
	// from a node address.
	PeerAPIServer
)

// Peer is one end of a connection.
type Peer struct {
	// Kind says which of the fields below apply.
	Kind PeerKind
	// Pod is the pod, for PeerPod.
	Pod *corev1.Pod
	// Addr is the address, for every kind except PeerPod.
	Addr netip.Addr
	// Labels are the DNS Service's labels, for PeerDNS.
	Labels map[string]string
}

// Query is one connection to judge.
type Query struct {
	// Source is the end that opens the connection.
	Source Peer
	// Destination is the end that accepts it, after any Service translation.
	Destination Peer
	// Port is the destination port, after any Service translation.
	Port uint16
	// Protocol is the transport protocol: TCP, UDP or SCTP.
	Protocol corev1.Protocol
}

// Ingress reports whether the policies that select the destination pod allow q
// in. It is false when the destination is not a pod, or when q is malformed.
func Ingress(s State, q Query) bool {
	return s.allows(networkingv1.PolicyTypeIngress, q)
}

// Egress reports whether the policies that select the source pod allow q out. It
// is false when the source is not a pod, or when q is malformed.
func Egress(s State, q Query) bool {
	return s.allows(networkingv1.PolicyTypeEgress, q)
}

// allows takes the verdict for one direction: allowed unless a policy selects
// the pod, then allowed only by a matching rule of a selecting policy.
func (s State) allows(dir networkingv1.PolicyType, q Query) bool {
	subject, other := q.Destination, q.Source
	if dir == networkingv1.PolicyTypeEgress {
		subject, other = q.Source, q.Destination
	}
	if subject.Kind != PeerPod || !q.wellFormed() {
		return false
	}
	if other.Kind == PeerPod && samePod(subject.Pod, other.Pod) {
		return true
	}

	restricted := false
	for _, pol := range s.Policies {
		if pol == nil || pol.Namespace != subject.Pod.Namespace {
			continue
		}
		selected, err := selects(&pol.Spec.PodSelector, subject.Pod.Labels)
		if err != nil {
			// Which pods the policy restricts is unknown, so it restricts them all.
			restricted = true
			continue
		}
		if !selected {
			continue
		}
		restricts, grants := covers(&pol.Spec, dir)
		if grants && s.ruleMatches(pol, dir, other, q) {
			return true
		}
		restricted = restricted || restricts
	}
	return !restricted
}

// wellFormed reports whether q describes a connection the evaluator can judge.
func (q Query) wellFormed() bool {
	switch q.Protocol {
	case corev1.ProtocolTCP, corev1.ProtocolUDP, corev1.ProtocolSCTP:
	default:
		return false
	}
	if q.Port == 0 {
		return false
	}

	switch q.Source.Kind {
	case PeerPod:
		if !identified(q.Source.Pod) {
			return false
		}
	case PeerOutside, PeerNode:
		if !unicast(q.Source.Addr) {
			return false
		}
	default:
		return false
	}

	switch q.Destination.Kind {
	case PeerPod:
		return identified(q.Destination.Pod)
	case PeerOutside, PeerNode:
		return unicast(q.Destination.Addr)
	case PeerAPIServer:
		return q.Destination.Addr.IsValid()
	case PeerDNS:
		return q.Destination.Addr.IsValid() && q.Port == dnsPort && q.Protocol != corev1.ProtocolSCTP
	default:
		return false
	}
}

// identified reports whether p names a pod. A half-filled object, such as a failed
// lookup leaves behind, would match no policy and so look unrestricted.
func identified(p *corev1.Pod) bool {
	return p != nil && p.Namespace != "" && p.Name != ""
}

// unicast reports whether addr can be another host's address. Unspecified,
// loopback, link-local, multicast and limited broadcast addresses cannot, and the
// first two reach the node's own listeners when the node dials them.
func unicast(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsValid() && !addr.IsUnspecified() && !addr.IsLoopback() &&
		!addr.IsLinkLocalUnicast() && !addr.IsMulticast() &&
		addr != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// samePod reports whether a and b are one pod instance.
func samePod(a, b *corev1.Pod) bool {
	return a.UID != "" && a.UID == b.UID && a.Name == b.Name && a.Namespace == b.Namespace
}

// covers reports whether a policy restricts the pods it selects in dir, and
// whether its rules for dir count. An absent policyTypes means Ingress, plus
// Egress when the policy has an egress rule. An unrecognized entry restricts
// both directions and brings no rule into effect.
func covers(spec *networkingv1.NetworkPolicySpec, dir networkingv1.PolicyType) (restricts, grants bool) {
	if len(spec.PolicyTypes) == 0 {
		in := dir == networkingv1.PolicyTypeIngress || len(spec.Egress) > 0
		return in, in
	}
	for _, t := range spec.PolicyTypes {
		switch t {
		case dir:
			return true, true
		case networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress:
		default:
			restricts = true
		}
	}
	return restricts, false
}

// ruleMatches reports whether any of pol's rules for dir matches both the peer at
// the other end and the port.
func (s State) ruleMatches(pol *networkingv1.NetworkPolicy, dir networkingv1.PolicyType, other Peer, q Query) bool {
	if dir == networkingv1.PolicyTypeEgress {
		for i := range pol.Spec.Egress {
			r := &pol.Spec.Egress[i]
			if portsMatch(r.Ports, q) && s.peersMatch(pol.Namespace, r.To, other) {
				return true
			}
		}
		return false
	}
	for i := range pol.Spec.Ingress {
		r := &pol.Spec.Ingress[i]
		if portsMatch(r.Ports, q) && s.peersMatch(pol.Namespace, r.From, other) {
			return true
		}
	}
	return false
}

// portsMatch reports whether an entry of ports matches q. An empty list matches
// every port of every protocol.
func portsMatch(ports []networkingv1.NetworkPolicyPort, q Query) bool {
	if len(ports) == 0 {
		return true
	}
	for i := range ports {
		if portMatches(&ports[i], q) {
			return true
		}
	}
	return false
}

// portMatches reports whether one ports entry matches q. An absent protocol means
// TCP, and an absent port means every port of the protocol. A combination the API
// rejects matches nothing.
func portMatches(p *networkingv1.NetworkPolicyPort, q Query) bool {
	proto := corev1.ProtocolTCP
	if p.Protocol != nil {
		proto = *p.Protocol
	}
	if proto != q.Protocol {
		return false
	}
	if p.Port == nil {
		return p.EndPort == nil
	}
	switch p.Port.Type {
	case intstr.Int:
		low, high := p.Port.IntVal, p.Port.IntVal
		if p.EndPort != nil {
			high = *p.EndPort
		}
		port := int32(q.Port)
		return low >= 1 && high <= maxPort && low <= port && port <= high
	case intstr.String:
		return p.EndPort == nil && servesNamedPort(q.Destination, p.Port.StrVal, q)
	default:
		return false
	}
}

// servesNamedPort reports whether dst declares a port called name with q's
// protocol and number. The name is always the destination's: the selected pod's
// in an ingress rule, the peer's in an egress rule. An address declares no names.
func servesNamedPort(dst Peer, name string, q Query) bool {
	if name == "" {
		return false
	}
	switch dst.Kind {
	case PeerPod:
		spec := &dst.Pod.Spec
		for i := range spec.Containers {
			if declaresPort(&spec.Containers[i], name, q) {
				return true
			}
		}
		for i := range spec.InitContainers {
			// Only a restartable init container runs beside the pod's containers.
			c := &spec.InitContainers[i]
			if c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways && declaresPort(c, name, q) {
				return true
			}
		}
		return false
	case PeerDNS:
		return (name == dnsPortNameUDP && q.Protocol == corev1.ProtocolUDP) ||
			(name == dnsPortNameTCP && q.Protocol == corev1.ProtocolTCP)
	default:
		return false
	}
}

// declaresPort reports whether c declares a port called name with q's protocol
// and number.
func declaresPort(c *corev1.Container, name string, q Query) bool {
	for i := range c.Ports {
		p := &c.Ports[i]
		proto := p.Protocol
		if proto == "" {
			proto = corev1.ProtocolTCP
		}
		if p.Name == name && proto == q.Protocol && p.ContainerPort == int32(q.Port) {
			return true
		}
	}
	return false
}

// peersMatch reports whether an entry of peers, taken from a policy in
// policyNamespace, matches other. An empty list matches every peer.
func (s State) peersMatch(policyNamespace string, peers []networkingv1.NetworkPolicyPeer, other Peer) bool {
	if len(peers) == 0 {
		return true
	}
	for i := range peers {
		if s.peerMatches(policyNamespace, &peers[i], other) {
			return true
		}
	}
	return false
}

// peerMatches reports whether one from or to entry matches other. An entry that
// names no known construct, or ipBlock together with a selector, matches nothing.
func (s State) peerMatches(policyNamespace string, peer *networkingv1.NetworkPolicyPeer, other Peer) bool {
	if peer.IPBlock != nil {
		return peer.PodSelector == nil && peer.NamespaceSelector == nil && s.ipBlockMatches(peer.IPBlock, other)
	}
	if peer.PodSelector == nil && peer.NamespaceSelector == nil {
		return false
	}

	var namespace string
	var podLabels map[string]string
	switch other.Kind {
	case PeerPod:
		namespace, podLabels = other.Pod.Namespace, other.Pod.Labels
	case PeerDNS:
		namespace, podLabels = metav1.NamespaceSystem, other.Labels
	default:
		return false
	}

	if peer.NamespaceSelector == nil {
		if namespace != policyNamespace {
			return false
		}
	} else {
		nsLabels, known := s.namespaceLabels(namespace)
		if !known {
			return false
		}
		if ok, err := selects(peer.NamespaceSelector, nsLabels); err != nil || !ok {
			return false
		}
	}
	if peer.PodSelector == nil {
		return true
	}
	ok, err := selects(peer.PodSelector, podLabels)
	return err == nil && ok
}

// namespaceLabels returns the labels of the named namespace, and whether its
// object is known.
func (s State) namespaceLabels(name string) (map[string]string, bool) {
	for _, ns := range s.Namespaces {
		if ns != nil && ns.Name == name {
			return ns.Labels, true
		}
	}
	return nil, false
}

// ipBlockMatches reports whether block contains other's address and no except
// entry does. A pod never matches, nor does an outside or node address inside a
// cluster range. A CIDR or except entry that does not parse voids the block.
func (s State) ipBlockMatches(block *networkingv1.IPBlock, other Peer) bool {
	addr := other.Addr.Unmap()
	switch other.Kind {
	case PeerOutside, PeerNode:
		if !s.outsideCluster(addr) {
			return false
		}
	case PeerDNS, PeerAPIServer:
	default:
		return false
	}

	cidr, ok := parseCIDR(block.CIDR)
	if !ok || !cidr.Contains(addr) {
		return false
	}
	for _, e := range block.Except {
		except, ok := parseCIDR(e)
		if !ok || except.Contains(addr) {
			return false
		}
	}
	return true
}

// outsideCluster reports whether addr is known to lie outside every cluster range.
func (s State) outsideCluster(addr netip.Addr) bool {
	for _, r := range s.ClusterRanges {
		if !usable(r) || r.Contains(addr) {
			return false
		}
	}
	return len(s.ClusterRanges) > 0
}

// parseCIDR parses an ipBlock CIDR. Host bits may be set, as the API allows.
func parseCIDR(cidr string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(cidr)
	return p, err == nil && usable(p)
}

// usable reports whether p can be compared with an unmapped address. An
// IPv4-mapped IPv6 prefix contains no such address, so as an except entry or a
// cluster range it would silently exclude nothing.
func usable(p netip.Prefix) bool {
	return p.IsValid() && !p.Addr().Is4In6()
}

// selects reports whether sel matches set. An empty selector matches everything.
func selects(sel *metav1.LabelSelector, set map[string]string) (bool, error) {
	parsed, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil {
		return false, err
	}
	return parsed.Matches(labels.Set(set)), nil
}
