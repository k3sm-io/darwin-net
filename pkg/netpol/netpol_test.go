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
	"encoding/json"
	"net/netip"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const (
	tcp  = corev1.ProtocolTCP
	udp  = corev1.ProtocolUDP
	sctp = corev1.ProtocolSCTP

	typeIngress = networkingv1.PolicyTypeIngress
	typeEgress  = networkingv1.PolicyTypeEgress
)

func ptr[T any](v T) *T { return &v }

// testPod builds a pod whose app label is its name.
func testPod(namespace, name string, ports ...corev1.ContainerPort) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
			UID:       types.UID(namespace + "-" + name),
			Labels:    map[string]string{"app": name},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "main", Ports: ports}}},
	}
}

// testNamespace builds a namespace with the name label the apiserver sets and a
// team label equal to its name.
func testNamespace(name string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   name,
		Labels: map[string]string{corev1.LabelMetadataName: name, "team": name},
	}}
}

func podPeer(p *corev1.Pod) Peer { return Peer{Kind: PeerPod, Pod: p} }

func addrPeer(kind PeerKind, addr string) Peer {
	return Peer{Kind: kind, Addr: netip.MustParseAddr(addr)}
}

// cluster is a State with the standard namespaces and ranges.
func cluster(policies ...*networkingv1.NetworkPolicy) State {
	return State{
		Policies:   policies,
		Namespaces: []*corev1.Namespace{testNamespace("web"), testNamespace("db"), testNamespace("kube-system")},
		ClusterRanges: []netip.Prefix{
			netip.MustParsePrefix("10.42.0.0/16"),
			netip.MustParsePrefix("10.43.0.0/16"),
		},
	}
}

// policy builds a policy in namespace that selects every pod there.
func policy(namespace string, spec networkingv1.NetworkPolicySpec) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "test"},
		Spec:       spec,
	}
}

// ingressPolicy is an ingress-only policy on every pod in web.
func ingressPolicy(rules ...networkingv1.NetworkPolicyIngressRule) *networkingv1.NetworkPolicy {
	return policy("web", networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{typeIngress}, Ingress: rules})
}

// egressPolicy is an egress-only policy on every pod in web.
func egressPolicy(rules ...networkingv1.NetworkPolicyEgressRule) *networkingv1.NetworkPolicy {
	return policy("web", networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{typeEgress}, Egress: rules})
}

func from(peers ...networkingv1.NetworkPolicyPeer) networkingv1.NetworkPolicyIngressRule {
	return networkingv1.NetworkPolicyIngressRule{From: peers}
}

func to(peers ...networkingv1.NetworkPolicyPeer) networkingv1.NetworkPolicyEgressRule {
	return networkingv1.NetworkPolicyEgressRule{To: peers}
}

func inPorts(ports ...networkingv1.NetworkPolicyPort) networkingv1.NetworkPolicyIngressRule {
	return networkingv1.NetworkPolicyIngressRule{Ports: ports}
}

func outPorts(ports ...networkingv1.NetworkPolicyPort) networkingv1.NetworkPolicyEgressRule {
	return networkingv1.NetworkPolicyEgressRule{Ports: ports}
}

func labelsAre(key, value string) *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchLabels: map[string]string{key: value}}
}

func pods(sel *metav1.LabelSelector) networkingv1.NetworkPolicyPeer {
	return networkingv1.NetworkPolicyPeer{PodSelector: sel}
}

func namespaces(sel *metav1.LabelSelector) networkingv1.NetworkPolicyPeer {
	return networkingv1.NetworkPolicyPeer{NamespaceSelector: sel}
}

func ipBlock(cidr string, except ...string) networkingv1.NetworkPolicyPeer {
	return networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: cidr, Except: except}}
}

func numPort(proto corev1.Protocol, port int32) networkingv1.NetworkPolicyPort {
	return networkingv1.NetworkPolicyPort{Protocol: &proto, Port: ptr(intstr.FromInt32(port))}
}

func portRange(proto corev1.Protocol, low, high int32) networkingv1.NetworkPolicyPort {
	p := numPort(proto, low)
	p.EndPort = &high
	return p
}

func namedPort(proto corev1.Protocol, name string) networkingv1.NetworkPolicyPort {
	return networkingv1.NetworkPolicyPort{Protocol: &proto, Port: ptr(intstr.FromString(name))}
}

// decoded parses a policy from JSON the way an API client does: unknown fields
// are dropped without an error.
func decoded(t *testing.T, manifest string) *networkingv1.NetworkPolicy {
	t.Helper()
	var p networkingv1.NetworkPolicy
	if err := json.Unmarshal([]byte(manifest), &p); err != nil {
		t.Fatalf("decode policy: %v", err)
	}
	return &p
}

func TestVerdictTable(t *testing.T) {
	t.Parallel()

	// server and client are the usual subjects; both are in web.
	server := testPod("web", "server",
		corev1.ContainerPort{Name: "http", ContainerPort: 8080},
		corev1.ContainerPort{Name: "stats", ContainerPort: 8125, Protocol: udp},
		corev1.ContainerPort{ContainerPort: 7000},
	)
	server.Spec.InitContainers = []corev1.Container{
		{
			Name:          "sidecar",
			RestartPolicy: ptr(corev1.ContainerRestartPolicyAlways),
			Ports:         []corev1.ContainerPort{{Name: "proxy", ContainerPort: 15001}},
		},
		{Name: "setup", Ports: []corev1.ContainerPort{{Name: "setup", ContainerPort: 15002}}},
	}
	client := testPod("web", "client")
	postgres := testPod("db", "postgres", corev1.ContainerPort{Name: "sql", ContainerPort: 5432})
	replica := testPod("db", "replica", corev1.ContainerPort{Name: "sql", ContainerPort: 6432})
	dbClient := testPod("db", "client")
	orphan := testPod("gone", "client")
	replaced := testPod("web", "server")
	replaced.UID = "an-earlier-instance"
	otherName := testPod("web", "other")
	otherName.UID = server.UID
	otherNamespace := testPod("db", "server")
	otherNamespace.UID = server.UID
	noUID := testPod("web", "no-uid")
	noUID.UID = ""
	noNamespace := testPod("", "client")
	noName := testPod("web", "")

	const (
		outsideIP = "203.0.113.10"
		nodeIP    = "192.168.1.20"
		dnsVIP    = "10.43.0.10"
	)
	outside := addrPeer(PeerOutside, outsideIP)
	node := addrPeer(PeerNode, nodeIP)
	apiserver := addrPeer(PeerAPIServer, "192.168.1.10")
	dns := addrPeer(PeerDNS, dnsVIP)
	dns.Labels = map[string]string{"k8s-app": "kube-dns", "kubernetes.io/name": "CoreDNS"}

	conn := func(src, dst Peer, proto corev1.Protocol, port uint16) Query {
		return Query{Source: src, Destination: dst, Port: port, Protocol: proto}
	}
	// in is a TCP connection to server:8080, out one from client.
	in := func(src Peer) Query { return conn(src, podPeer(server), tcp, 8080) }
	inPort := func(proto corev1.Protocol, port uint16) Query {
		return conn(podPeer(client), podPeer(server), proto, port)
	}
	out := func(dst Peer, proto corev1.Protocol, port uint16) Query {
		return conn(podPeer(client), dst, proto, port)
	}

	everyone := &metav1.LabelSelector{}
	badSelector := &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: "app", Operator: "Resembles", Values: []string{"client"}},
	}}
	allowDNS := decoded(t, `{
		"metadata": {"name": "allow-dns", "namespace": "web"},
		"spec": {
			"podSelector": {},
			"policyTypes": ["Egress"],
			"egress": [{
				"to": [{
					"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
					"podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}
				}],
				"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]
			}]
		}
	}`)

	type check struct {
		name    string
		verdict func(State, Query) bool
		query   Query
		want    bool
	}
	tests := []struct {
		name   string
		state  State
		checks []check
	}{
		{
			name:  "no policy allows both directions",
			state: cluster(),
			checks: []check{
				{"ingress from a pod", Ingress, in(podPeer(client)), true},
				{"ingress from outside", Ingress, in(outside), true},
				{"egress to a pod", Egress, out(podPeer(postgres), tcp, 5432), true},
				{"egress to outside", Egress, out(outside, tcp, 443), true},
				{"egress to DNS", Egress, out(dns, udp, 53), true},
				{"egress to the apiserver", Egress, out(apiserver, tcp, 6443), true},
			},
		},
		{
			name: "a policy restricts only the pods it selects",
			state: cluster(nil, policy("web", networkingv1.NetworkPolicySpec{
				PodSelector: *labelsAre("app", "server"),
				PolicyTypes: []networkingv1.PolicyType{typeIngress},
			})),
			checks: []check{
				{"selected pod", Ingress, in(podPeer(client)), false},
				{"unselected pod in the namespace", Ingress, conn(podPeer(server), podPeer(client), tcp, 80), true},
				{"same labels in another namespace", Ingress, conn(podPeer(client), podPeer(testPod("db", "server")), tcp, 80), true},
			},
		},
		{
			name: "matchExpressions select pods",
			state: cluster(policy("web", networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
					{Key: "app", Operator: metav1.LabelSelectorOpNotIn, Values: []string{"client"}},
				}},
				PolicyTypes: []networkingv1.PolicyType{typeIngress},
			})),
			checks: []check{
				{"selected by NotIn", Ingress, in(podPeer(client)), false},
				{"excluded by NotIn", Ingress, conn(podPeer(server), podPeer(client), tcp, 80), true},
			},
		},
		{
			name:  "absent policyTypes without egress rules means ingress only",
			state: cluster(policy("web", networkingv1.NetworkPolicySpec{Egress: []networkingv1.NetworkPolicyEgressRule{}})),
			checks: []check{
				{"ingress restricted", Ingress, in(podPeer(client)), false},
				{"egress open", Egress, out(outside, tcp, 443), true},
			},
		},
		{
			name: "absent policyTypes with an egress rule means both",
			state: cluster(policy("web", networkingv1.NetworkPolicySpec{
				Egress: []networkingv1.NetworkPolicyEgressRule{to(pods(everyone))},
			})),
			checks: []check{
				{"ingress restricted", Ingress, in(podPeer(client)), false},
				{"egress rule applies", Egress, out(podPeer(server), tcp, 8080), true},
				{"egress restricted", Egress, out(outside, tcp, 443), false},
			},
		},
		{
			name:  "policyTypes Egress leaves ingress open",
			state: cluster(egressPolicy()),
			checks: []check{
				{"ingress open", Ingress, in(podPeer(client)), true},
				{"egress restricted", Egress, out(podPeer(server), tcp, 8080), false},
			},
		},
		{
			name: "rules for a direction policyTypes omits are ignored",
			state: cluster(policy("web", networkingv1.NetworkPolicySpec{
				PolicyTypes: []networkingv1.PolicyType{typeIngress},
				Egress:      []networkingv1.NetworkPolicyEgressRule{to(pods(everyone))},
			})),
			checks: []check{
				{"egress stays open", Egress, out(outside, tcp, 443), true},
			},
		},
		{
			name: "both policyTypes without rules deny everything",
			state: cluster(policy("web", networkingv1.NetworkPolicySpec{
				PolicyTypes: []networkingv1.PolicyType{typeIngress, typeEgress},
			})),
			checks: []check{
				{"ingress from a pod", Ingress, in(podPeer(client)), false},
				{"ingress from a node", Ingress, in(node), false},
				{"egress to a pod", Egress, out(podPeer(server), tcp, 8080), false},
				{"egress to DNS", Egress, out(dns, udp, 53), false},
				{"egress to the apiserver", Egress, out(apiserver, tcp, 6443), false},
			},
		},
		{
			name: "the allows of several policies add up",
			state: cluster(
				ingressPolicy(),
				ingressPolicy(from(pods(labelsAre("app", "client")))),
				ingressPolicy(from(namespaces(labelsAre("team", "db")))),
			),
			checks: []check{
				{"allowed by the second", Ingress, in(podPeer(client)), true},
				{"allowed by the third", Ingress, in(podPeer(postgres)), true},
				{"allowed by none", Ingress, in(outside), false},
			},
		},
		{
			name: "from and ports of one rule must both match",
			state: cluster(ingressPolicy(
				networkingv1.NetworkPolicyIngressRule{
					From:  []networkingv1.NetworkPolicyPeer{pods(labelsAre("app", "client"))},
					Ports: []networkingv1.NetworkPolicyPort{numPort(tcp, 8080)},
				},
				networkingv1.NetworkPolicyIngressRule{
					From:  []networkingv1.NetworkPolicyPeer{namespaces(labelsAre("team", "db"))},
					Ports: []networkingv1.NetworkPolicyPort{numPort(tcp, 9090)},
				},
			)),
			checks: []check{
				{"both match", Ingress, in(podPeer(client)), true},
				{"peer of one rule with the port of another", Ingress, inPort(tcp, 9090), false},
				{"port of one rule with the peer of another", Ingress, in(podPeer(postgres)), false},
			},
		},
		{
			name:  "an empty ingress list allows nothing",
			state: cluster(ingressPolicy([]networkingv1.NetworkPolicyIngressRule{}...)),
			checks: []check{
				{"pod", Ingress, in(podPeer(client)), false},
				{"outside", Ingress, in(outside), false},
			},
		},
		{
			name:  "one empty ingress rule allows everything",
			state: cluster(ingressPolicy(networkingv1.NetworkPolicyIngressRule{})),
			checks: []check{
				{"pod", Ingress, in(podPeer(postgres)), true},
				{"outside", Ingress, in(outside), true},
				{"node", Ingress, in(node), true},
				{"any protocol", Ingress, inPort(sctp, 1), true},
			},
		},
		{
			name:  "an empty egress list allows nothing",
			state: cluster(egressPolicy([]networkingv1.NetworkPolicyEgressRule{}...)),
			checks: []check{
				{"pod", Egress, out(podPeer(server), tcp, 8080), false},
				{"outside", Egress, out(outside, tcp, 443), false},
			},
		},
		{
			name:  "one empty egress rule allows everything",
			state: cluster(egressPolicy(networkingv1.NetworkPolicyEgressRule{})),
			checks: []check{
				{"pod", Egress, out(podPeer(postgres), tcp, 5432), true},
				{"outside", Egress, out(outside, udp, 443), true},
				{"node", Egress, out(node, tcp, 22), true},
				{"DNS", Egress, out(dns, udp, 53), true},
				{"apiserver", Egress, out(apiserver, tcp, 6443), true},
			},
		},
		{
			name: "absent and empty from match every peer",
			state: cluster(ingressPolicy(
				networkingv1.NetworkPolicyIngressRule{Ports: []networkingv1.NetworkPolicyPort{numPort(tcp, 8080)}},
				networkingv1.NetworkPolicyIngressRule{
					From:  []networkingv1.NetworkPolicyPeer{},
					Ports: []networkingv1.NetworkPolicyPort{numPort(tcp, 9090)},
				},
			)),
			checks: []check{
				{"absent, pod", Ingress, in(podPeer(postgres)), true},
				{"absent, outside", Ingress, in(outside), true},
				{"empty, pod", Ingress, inPort(tcp, 9090), true},
				{"empty, outside", Ingress, conn(outside, podPeer(server), tcp, 9090), true},
				{"port still applies", Ingress, inPort(tcp, 9091), false},
			},
		},
		{
			name: "absent and empty to match every peer",
			state: cluster(egressPolicy(
				networkingv1.NetworkPolicyEgressRule{Ports: []networkingv1.NetworkPolicyPort{numPort(tcp, 443)}},
				networkingv1.NetworkPolicyEgressRule{
					To:    []networkingv1.NetworkPolicyPeer{},
					Ports: []networkingv1.NetworkPolicyPort{numPort(tcp, 5432)},
				},
			)),
			checks: []check{
				{"absent, outside", Egress, out(outside, tcp, 443), true},
				{"absent, apiserver", Egress, out(apiserver, tcp, 443), true},
				{"empty, pod", Egress, out(podPeer(postgres), tcp, 5432), true},
				{"port still applies", Egress, out(outside, tcp, 80), false},
			},
		},
		{
			name:  "podSelector alone matches in the policy's namespace",
			state: cluster(ingressPolicy(from(pods(labelsAre("app", "client"))))),
			checks: []check{
				{"matching pod", Ingress, in(podPeer(client)), true},
				{"same labels in another namespace", Ingress, in(podPeer(dbClient)), false},
				{"other labels", Ingress, in(podPeer(testPod("web", "batch"))), false},
				{"outside", Ingress, in(outside), false},
				{"node", Ingress, in(node), false},
			},
		},
		{
			name:  "an empty podSelector matches every pod in the policy's namespace",
			state: cluster(ingressPolicy(from(pods(everyone)))),
			checks: []check{
				{"same namespace", Ingress, in(podPeer(client)), true},
				{"another namespace", Ingress, in(podPeer(dbClient)), false},
			},
		},
		{
			name:  "namespaceSelector alone matches every pod in the namespace",
			state: cluster(ingressPolicy(from(namespaces(labelsAre("team", "db"))))),
			checks: []check{
				{"one pod", Ingress, in(podPeer(postgres)), true},
				{"another pod", Ingress, in(podPeer(dbClient)), true},
				{"the policy's own namespace", Ingress, in(podPeer(client)), false},
			},
		},
		{
			name:  "an empty namespaceSelector matches every known namespace",
			state: cluster(ingressPolicy(from(namespaces(everyone)))),
			checks: []check{
				{"own namespace", Ingress, in(podPeer(client)), true},
				{"another namespace", Ingress, in(podPeer(postgres)), true},
				{"namespace object missing", Ingress, in(podPeer(orphan)), false},
				{"outside", Ingress, in(outside), false},
			},
		},
		{
			name: "podSelector and namespaceSelector in one entry must both match",
			state: cluster(ingressPolicy(from(networkingv1.NetworkPolicyPeer{
				PodSelector:       labelsAre("app", "client"),
				NamespaceSelector: labelsAre("team", "db"),
			}))),
			checks: []check{
				{"both", Ingress, in(podPeer(dbClient)), true},
				{"namespace only", Ingress, in(podPeer(postgres)), false},
				{"pod only", Ingress, in(podPeer(client)), false},
			},
		},
		{
			name: "podSelector and namespaceSelector in two entries are alternatives",
			state: cluster(ingressPolicy(from(
				pods(labelsAre("app", "client")),
				namespaces(labelsAre("team", "db")),
			))),
			checks: []check{
				{"namespace only", Ingress, in(podPeer(postgres)), true},
				{"pod only", Ingress, in(podPeer(client)), true},
				{"neither", Ingress, in(podPeer(testPod("web", "batch"))), false},
			},
		},
		{
			name: "egress selectors match the destination pod",
			state: cluster(egressPolicy(to(networkingv1.NetworkPolicyPeer{
				PodSelector:       labelsAre("app", "postgres"),
				NamespaceSelector: labelsAre("team", "db"),
			}))),
			checks: []check{
				{"matching pod", Egress, out(podPeer(postgres), tcp, 5432), true},
				{"other pod", Egress, out(podPeer(replica), tcp, 6432), false},
			},
		},
		{
			name:  "a numeric port matches exactly",
			state: cluster(ingressPolicy(inPorts(numPort(tcp, 8080), numPort(tcp, 9090)))),
			checks: []check{
				{"first", Ingress, inPort(tcp, 8080), true},
				{"second", Ingress, inPort(tcp, 9090), true},
				{"other", Ingress, inPort(tcp, 8081), false},
			},
		},
		{
			name:  "endPort is inclusive",
			state: cluster(egressPolicy(outPorts(portRange(tcp, 32000, 32768)))),
			checks: []check{
				{"below", Egress, out(outside, tcp, 31999), false},
				{"first", Egress, out(outside, tcp, 32000), true},
				{"last", Egress, out(outside, tcp, 32768), true},
				{"above", Egress, out(outside, tcp, 32769), false},
				{"other protocol", Egress, out(outside, udp, 32000), false},
			},
		},
		{
			name: "an invalid port entry matches nothing",
			state: cluster(ingressPolicy(inPorts(
				portRange(tcp, 8080, 8000),
				portRange(tcp, 8080, 70000),
				numPort(tcp, 0),
				portRange(tcp, 0, 9000),
				networkingv1.NetworkPolicyPort{EndPort: ptr(int32(9000))},
				networkingv1.NetworkPolicyPort{Port: ptr(intstr.FromString("http")), EndPort: ptr(int32(9000))},
				networkingv1.NetworkPolicyPort{Port: &intstr.IntOrString{Type: 7, IntVal: 8080}},
				numPort("ICMP", 8080),
				namedPort(tcp, ""),
			))),
			checks: []check{
				{"declared port", Ingress, inPort(tcp, 8080), false},
				{"unnamed container port", Ingress, inPort(tcp, 7000), false},
			},
		},
		{
			name: "a named port in an ingress rule is the selected pod's",
			state: cluster(ingressPolicy(inPorts(
				namedPort(tcp, "http"), namedPort(udp, "stats"), namedPort(tcp, "proxy"), namedPort(tcp, "setup"),
			))),
			checks: []check{
				{"resolves", Ingress, inPort(tcp, 8080), true},
				{"other number", Ingress, inPort(tcp, 80), false},
				{"UDP name", Ingress, inPort(udp, 8125), true},
				{"right number, wrong protocol", Ingress, inPort(tcp, 8125), false},
				{"restartable init container", Ingress, inPort(tcp, 15001), true},
				{"ordinary init container", Ingress, inPort(tcp, 15002), false},
				{"pod without the name", Ingress, conn(podPeer(server), podPeer(client), tcp, 8080), false},
			},
		},
		{
			name:  "a named port in an egress rule is each destination pod's",
			state: cluster(egressPolicy(outPorts(namedPort(tcp, "sql"), namedPort(tcp, "http")))),
			checks: []check{
				{"first destination", Egress, out(podPeer(postgres), tcp, 5432), true},
				{"second destination, its own number", Egress, out(podPeer(replica), tcp, 6432), true},
				{"number of another destination", Egress, out(podPeer(replica), tcp, 5432), false},
				{"name declared by the source only", Egress, conn(podPeer(server), podPeer(client), tcp, 8080), false},
				{"outside address", Egress, out(outside, tcp, 5432), false},
				{"apiserver", Egress, out(apiserver, tcp, 5432), false},
			},
		},
		{
			name:  "an absent protocol means TCP",
			state: cluster(ingressPolicy(inPorts(networkingv1.NetworkPolicyPort{Port: ptr(intstr.FromInt32(8080))}))),
			checks: []check{
				{"TCP", Ingress, inPort(tcp, 8080), true},
				{"UDP", Ingress, inPort(udp, 8080), false},
				{"SCTP", Ingress, inPort(sctp, 8080), false},
			},
		},
		{
			name:  "a protocol without a port matches every port of it",
			state: cluster(ingressPolicy(inPorts(networkingv1.NetworkPolicyPort{Protocol: ptr(udp)}))),
			checks: []check{
				{"UDP", Ingress, inPort(udp, 40000), true},
				{"TCP", Ingress, inPort(tcp, 40000), false},
			},
		},
		{
			name:  "UDP and SCTP rules match their own protocol",
			state: cluster(ingressPolicy(inPorts(numPort(udp, 8125), numPort(sctp, 3868)))),
			checks: []check{
				{"UDP", Ingress, inPort(udp, 8125), true},
				{"SCTP", Ingress, inPort(sctp, 3868), true},
				{"TCP on the UDP port", Ingress, inPort(tcp, 8125), false},
				{"UDP on the SCTP port", Ingress, inPort(udp, 3868), false},
			},
		},
		{
			name:  "ipBlock with except matches an outside destination",
			state: cluster(egressPolicy(to(ipBlock("203.0.113.0/24", "203.0.113.64/26", "203.0.113.200/32")))),
			checks: []check{
				{"inside", Egress, out(outside, tcp, 443), true},
				{"IPv4-mapped form", Egress, out(addrPeer(PeerOutside, "::ffff:"+outsideIP), tcp, 443), true},
				{"in the first except", Egress, out(addrPeer(PeerOutside, "203.0.113.65"), tcp, 443), false},
				{"in the second except", Egress, out(addrPeer(PeerOutside, "203.0.113.200"), tcp, 443), false},
				{"mapped form in an except", Egress, out(addrPeer(PeerOutside, "::ffff:203.0.113.65"), tcp, 443), false},
				{"not in the block", Egress, out(addrPeer(PeerOutside, "198.51.100.1"), tcp, 443), false},
			},
		},
		{
			name: "an except applies to its own ipBlock only",
			state: cluster(egressPolicy(to(
				ipBlock("203.0.113.0/24", "203.0.113.10/32"),
				ipBlock("203.0.113.10/32"),
			))),
			checks: []check{
				{"admitted by the other block", Egress, out(outside, tcp, 443), true},
			},
		},
		{
			name:  "ipBlock matches IPv6 by family",
			state: cluster(egressPolicy(to(ipBlock("2001:db8::/32", "2001:db8:1::/48")))),
			checks: []check{
				{"inside", Egress, out(addrPeer(PeerOutside, "2001:db8::1"), tcp, 443), true},
				{"in the except", Egress, out(addrPeer(PeerOutside, "2001:db8:1::1"), tcp, 443), false},
				{"IPv4 address", Egress, out(outside, tcp, 443), false},
			},
		},
		{
			name:  "0.0.0.0/0 admits outside addresses and no pod or Service",
			state: cluster(egressPolicy(to(ipBlock("0.0.0.0/0")))),
			checks: []check{
				{"outside", Egress, out(outside, tcp, 443), true},
				{"pod in the namespace", Egress, out(podPeer(server), tcp, 8080), false},
				{"pod in another namespace", Egress, out(podPeer(postgres), tcp, 5432), false},
				{"unclaimed pod-range address", Egress, out(addrPeer(PeerOutside, "10.42.3.4"), tcp, 80), false},
				{"unclaimed Service-range address", Egress, out(addrPeer(PeerOutside, "10.43.9.9"), tcp, 80), false},
				{"node address in a cluster range", Egress, out(addrPeer(PeerNode, "10.42.0.1"), tcp, 80), false},
				{"IPv6 outside address", Egress, out(addrPeer(PeerOutside, "2001:db8::1"), tcp, 443), false},
			},
		},
		{
			name:  "0.0.0.0/0 with except admits outside addresses and no pod or Service",
			state: cluster(egressPolicy(to(ipBlock("0.0.0.0/0", "169.254.169.254/32", "198.51.100.0/24")))),
			checks: []check{
				{"outside", Egress, out(outside, tcp, 443), true},
				{"excepted", Egress, out(addrPeer(PeerOutside, "198.51.100.1"), tcp, 80), false},
				{"excepted metadata address", Egress, out(addrPeer(PeerOutside, "169.254.169.254"), tcp, 80), false},
				{"pod", Egress, out(podPeer(server), tcp, 8080), false},
				{"unclaimed Service-range address", Egress, out(addrPeer(PeerOutside, "10.43.9.9"), tcp, 80), false},
			},
		},
		{
			name:  "0.0.0.0/0 as a source admits no pod",
			state: cluster(ingressPolicy(from(ipBlock("0.0.0.0/0")))),
			checks: []check{
				{"outside", Ingress, in(outside), true},
				{"pod", Ingress, in(podPeer(client)), false},
			},
		},
		{
			name:  "ipBlock matches an ingress source",
			state: cluster(ingressPolicy(from(ipBlock("203.0.113.0/24", "203.0.113.64/26")))),
			checks: []check{
				{"inside", Ingress, in(outside), true},
				{"in the except", Ingress, in(addrPeer(PeerOutside, "203.0.113.65")), false},
				{"not in the block", Ingress, in(node), false},
			},
		},
		{
			name: "a node address is matched by ipBlock",
			state: cluster(
				ingressPolicy(from(ipBlock("192.168.1.0/24"), namespaces(everyone))),
				egressPolicy(to(ipBlock("192.168.1.0/24"))),
			),
			checks: []check{
				{"source", Ingress, in(node), true},
				{"destination", Egress, out(node, tcp, 22), true},
				{"source not in the block", Ingress, in(addrPeer(PeerNode, "192.168.2.20")), false},
			},
		},
		{
			name: "ipBlock matches no address when the cluster ranges are unusable",
			state: State{
				Policies:   []*networkingv1.NetworkPolicy{egressPolicy(to(ipBlock("0.0.0.0/0")))},
				Namespaces: cluster().Namespaces,
			},
			checks: []check{
				{"outside", Egress, out(outside, tcp, 443), false},
				{"apiserver", Egress, out(apiserver, tcp, 6443), true},
			},
		},
		{
			name: "an IPv4-mapped or invalid cluster range is unusable",
			state: State{
				Policies:      []*networkingv1.NetworkPolicy{egressPolicy(to(ipBlock("0.0.0.0/0")))},
				ClusterRanges: []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr("::ffff:10.42.0.0"), 112), {}},
			},
			checks: []check{
				{"address in the mapped range", Egress, out(addrPeer(PeerOutside, "10.42.3.4"), tcp, 80), false},
			},
		},
		{
			name:  "ipBlock matches the DNS address",
			state: cluster(egressPolicy(to(ipBlock("10.43.0.0/16", "10.43.0.128/25")))),
			checks: []check{
				{"UDP", Egress, out(dns, udp, 53), true},
				{"TCP", Egress, out(dns, tcp, 53), true},
				{"another Service address", Egress, out(addrPeer(PeerOutside, "10.43.0.11"), tcp, 53), false},
			},
		},
		{
			name:  "except excludes the DNS address",
			state: cluster(egressPolicy(to(ipBlock("0.0.0.0/0", "10.43.0.0/16")))),
			checks: []check{
				{"DNS", Egress, out(dns, udp, 53), false},
			},
		},
		{
			name:  "ipBlock matches the apiserver endpoint",
			state: cluster(egressPolicy(to(ipBlock("192.168.1.10/32")))),
			checks: []check{
				{"apiserver", Egress, out(apiserver, tcp, 6443), true},
				{"another node", Egress, out(node, tcp, 6443), false},
			},
		},
		{
			name:  "selectors never match an address",
			state: cluster(egressPolicy(to(namespaces(everyone), pods(everyone)))),
			checks: []check{
				{"apiserver", Egress, out(apiserver, tcp, 6443), false},
				{"outside", Egress, out(outside, tcp, 443), false},
				{"node", Egress, out(node, tcp, 22), false},
			},
		},
		{
			name:  "the stock allow-DNS policy matches the DNS peer",
			state: cluster(allowDNS),
			checks: []check{
				{"UDP", Egress, out(dns, udp, 53), true},
				{"TCP", Egress, out(dns, tcp, 53), true},
				{"outside resolver", Egress, out(outside, udp, 53), false},
				{"pod outside kube-system", Egress, out(podPeer(server), udp, 53), false},
			},
		},
		{
			name: "the DNS peer is a pod in kube-system",
			state: cluster(
				egressPolicy(to(pods(labelsAre("k8s-app", "kube-dns")))),
				egressPolicy(to(networkingv1.NetworkPolicyPeer{
					PodSelector:       labelsAre("k8s-app", "other"),
					NamespaceSelector: everyone,
				})),
			),
			checks: []check{
				{"not in the policy's namespace, other labels", Egress, out(dns, udp, 53), false},
			},
		},
		{
			name:  "the DNS peer declares the stock port names",
			state: cluster(egressPolicy(outPorts(namedPort(udp, "dns"), namedPort(tcp, "dns-tcp")))),
			checks: []check{
				{"UDP", Egress, out(dns, udp, 53), true},
				{"TCP", Egress, out(dns, tcp, 53), true},
			},
		},
		{
			name:  "a DNS rule for one protocol leaves the other denied",
			state: cluster(egressPolicy(outPorts(numPort(udp, 53), namedPort(tcp, "dns")))),
			checks: []check{
				{"UDP", Egress, out(dns, udp, 53), true},
				{"TCP", Egress, out(dns, tcp, 53), false},
			},
		},
		{
			name: "a peer selector that does not parse matches nothing",
			state: cluster(ingressPolicy(
				from(pods(badSelector)),
				from(namespaces(badSelector)),
				from(networkingv1.NetworkPolicyPeer{PodSelector: badSelector, NamespaceSelector: everyone}),
				from(networkingv1.NetworkPolicyPeer{PodSelector: everyone, NamespaceSelector: badSelector}),
				from(pods(labelsAre("app", "postgres")), pods(labelsAre("not a key", "x"))),
			)),
			checks: []check{
				{"pod", Ingress, in(podPeer(client)), false},
			},
		},
		{
			name:  "a clause that does not parse leaves its neighbors in effect",
			state: cluster(ingressPolicy(from(pods(badSelector), pods(labelsAre("app", "client"))))),
			checks: []check{
				{"valid neighbor", Ingress, in(podPeer(client)), true},
			},
		},
		{
			name: "a policy podSelector that does not parse restricts its namespace",
			state: cluster(policy("web", networkingv1.NetworkPolicySpec{
				PodSelector: *badSelector,
				Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
			})),
			checks: []check{
				{"ingress", Ingress, in(podPeer(client)), false},
				{"egress", Egress, out(outside, tcp, 443), false},
				{"another namespace", Ingress, conn(podPeer(client), podPeer(postgres), tcp, 5432), true},
			},
		},
		{
			name: "an unknown policyTypes entry restricts both directions",
			state: cluster(policy("web", networkingv1.NetworkPolicySpec{
				PolicyTypes: []networkingv1.PolicyType{"Forward", typeIngress},
				Ingress:     []networkingv1.NetworkPolicyIngressRule{{}},
				Egress:      []networkingv1.NetworkPolicyEgressRule{{}},
			})),
			checks: []check{
				{"named direction keeps its rules", Ingress, in(podPeer(client)), true},
				{"unnamed direction is denied", Egress, out(outside, tcp, 443), false},
			},
		},
		{
			name: "an unknown kind of peer matches nothing",
			state: cluster(decoded(t, `{
				"metadata": {"name": "future", "namespace": "web"},
				"spec": {"podSelector": {}, "ingress": [{"from": [{"serviceSelector": {}}]}]}
			}`)),
			checks: []check{
				{"pod", Ingress, in(podPeer(client)), false},
				{"outside", Ingress, in(outside), false},
			},
		},
		{
			name: "ipBlock beside a selector matches nothing",
			state: cluster(ingressPolicy(from(networkingv1.NetworkPolicyPeer{
				PodSelector: everyone,
				IPBlock:     &networkingv1.IPBlock{CIDR: "0.0.0.0/0"},
			}))),
			checks: []check{
				{"pod", Ingress, in(podPeer(client)), false},
				{"outside", Ingress, in(outside), false},
			},
		},
		{
			name: "an ipBlock that does not parse matches nothing",
			state: cluster(egressPolicy(to(
				ipBlock(""),
				ipBlock(outsideIP),
				ipBlock("203.0.113.0/33"),
				ipBlock("0.0.0.0/0", "not-a-cidr"),
				ipBlock("0.0.0.0/0", "::ffff:203.0.113.0/120"),
			))),
			checks: []check{
				{"outside", Egress, out(outside, tcp, 443), false},
			},
		},
		{
			name: "a pod always reaches itself",
			state: cluster(policy("web", networkingv1.NetworkPolicySpec{
				PolicyTypes: []networkingv1.PolicyType{typeIngress, typeEgress},
			})),
			checks: []check{
				{"ingress", Ingress, in(podPeer(server)), true},
				{"egress", Egress, conn(podPeer(server), podPeer(server), tcp, 8080), true},
				{"an earlier instance of the name", Ingress, in(podPeer(replaced)), false},
			},
		},
		{
			name:  "a malformed query is denied without any policy",
			state: cluster(),
			checks: []check{
				{"unclassified source", Ingress, in(Peer{}), false},
				{"unclassified destination", Egress, out(Peer{}, tcp, 80), false},
				{"ingress to an address", Ingress, out(outside, tcp, 443), false},
				{"egress from an address", Egress, in(outside), false},
				{"pod peer without a pod", Ingress, in(Peer{Kind: PeerPod}), false},
				{"selected pod missing", Egress, conn(Peer{Kind: PeerPod}, outside, tcp, 443), false},
				{"address peer without an address", Egress, out(Peer{Kind: PeerOutside}, tcp, 443), false},
				{"DNS as a source", Ingress, in(dns), false},
				{"DNS on another port", Egress, out(dns, tcp, 80), false},
				{"DNS over SCTP", Egress, out(dns, sctp, 53), false},
				{"apiserver as a source", Ingress, in(apiserver), false},
				{"port zero", Ingress, inPort(tcp, 0), false},
				{"no protocol", Ingress, inPort("", 8080), false},
				{"unknown protocol", Ingress, inPort("ICMP", 8080), false},
			},
		},
		{
			name:  "a pod without a namespace or name is denied without any policy",
			state: cluster(),
			checks: []check{
				{"ingress from a pod without a namespace", Ingress, in(podPeer(noNamespace)), false},
				{"ingress from a pod without a name", Ingress, in(podPeer(noName)), false},
				{"ingress to a pod without a namespace", Ingress, conn(podPeer(client), podPeer(noNamespace), tcp, 80), false},
				{"ingress to a pod without a name", Ingress, conn(podPeer(client), podPeer(noName), tcp, 80), false},
				{"egress from a pod without a namespace", Egress, conn(podPeer(noNamespace), outside, tcp, 443), false},
				{"egress from a pod without a name", Egress, conn(podPeer(noName), outside, tcp, 443), false},
				{"egress to a pod without a namespace", Egress, out(podPeer(noNamespace), tcp, 80), false},
				{"egress to a pod without a name", Egress, out(podPeer(noName), tcp, 80), false},
				{"egress from an empty pod", Egress, conn(podPeer(&corev1.Pod{}), outside, tcp, 443), false},
			},
		},
		{
			name:  "0.0.0.0/0 and ::/0 admit no special-purpose outside destination",
			state: cluster(egressPolicy(to(ipBlock("0.0.0.0/0"), ipBlock("::/0")))),
			checks: []check{
				{"ordinary address", Egress, out(outside, tcp, 443), true},
				{"ordinary IPv6 address", Egress, out(addrPeer(PeerOutside, "2001:db8::1"), tcp, 443), true},
				{"unspecified", Egress, out(addrPeer(PeerOutside, "0.0.0.0"), tcp, 443), false},
				{"loopback", Egress, out(addrPeer(PeerOutside, "127.0.0.1"), tcp, 443), false},
				{"mapped loopback", Egress, out(addrPeer(PeerOutside, "::ffff:127.0.0.1"), tcp, 443), false},
				{"link-local", Egress, out(addrPeer(PeerOutside, "169.254.169.254"), tcp, 443), false},
				{"multicast", Egress, out(addrPeer(PeerOutside, "224.0.0.251"), tcp, 443), false},
				{"broadcast", Egress, out(addrPeer(PeerOutside, "255.255.255.255"), tcp, 443), false},
				{"IPv6 unspecified", Egress, out(addrPeer(PeerOutside, "::"), tcp, 443), false},
				{"IPv6 loopback", Egress, out(addrPeer(PeerOutside, "::1"), tcp, 443), false},
				{"IPv6 link-local", Egress, out(addrPeer(PeerOutside, "fe80::1"), tcp, 443), false},
				{"IPv6 multicast", Egress, out(addrPeer(PeerOutside, "ff02::1"), tcp, 443), false},
			},
		},
		{
			name:  "0.0.0.0/0 and ::/0 admit no special-purpose node destination",
			state: cluster(egressPolicy(to(ipBlock("0.0.0.0/0"), ipBlock("::/0")))),
			checks: []check{
				{"ordinary address", Egress, out(node, tcp, 443), true},
				{"unspecified", Egress, out(addrPeer(PeerNode, "0.0.0.0"), tcp, 443), false},
				{"loopback", Egress, out(addrPeer(PeerNode, "127.0.0.1"), tcp, 443), false},
				{"mapped loopback", Egress, out(addrPeer(PeerNode, "::ffff:127.0.0.1"), tcp, 443), false},
				{"link-local", Egress, out(addrPeer(PeerNode, "169.254.169.254"), tcp, 443), false},
				{"multicast", Egress, out(addrPeer(PeerNode, "224.0.0.251"), tcp, 443), false},
				{"broadcast", Egress, out(addrPeer(PeerNode, "255.255.255.255"), tcp, 443), false},
				{"IPv6 unspecified", Egress, out(addrPeer(PeerNode, "::"), tcp, 443), false},
				{"IPv6 loopback", Egress, out(addrPeer(PeerNode, "::1"), tcp, 443), false},
				{"IPv6 link-local", Egress, out(addrPeer(PeerNode, "fe80::1"), tcp, 443), false},
				{"IPv6 multicast", Egress, out(addrPeer(PeerNode, "ff02::1"), tcp, 443), false},
			},
		},
		{
			name:  "0.0.0.0/0 and ::/0 admit no special-purpose source",
			state: cluster(ingressPolicy(from(ipBlock("0.0.0.0/0"), ipBlock("::/0")))),
			checks: []check{
				{"ordinary address", Ingress, in(outside), true},
				{"unspecified", Ingress, in(addrPeer(PeerOutside, "0.0.0.0")), false},
				{"loopback", Ingress, in(addrPeer(PeerOutside, "127.0.0.1")), false},
				{"mapped loopback", Ingress, in(addrPeer(PeerOutside, "::ffff:127.0.0.1")), false},
				{"link-local", Ingress, in(addrPeer(PeerOutside, "169.254.169.254")), false},
				{"multicast", Ingress, in(addrPeer(PeerOutside, "224.0.0.251")), false},
				{"broadcast", Ingress, in(addrPeer(PeerOutside, "255.255.255.255")), false},
				{"IPv6 unspecified", Ingress, in(addrPeer(PeerOutside, "::")), false},
				{"IPv6 loopback", Ingress, in(addrPeer(PeerOutside, "::1")), false},
				{"IPv6 link-local", Ingress, in(addrPeer(PeerOutside, "fe80::1")), false},
				{"IPv6 multicast", Ingress, in(addrPeer(PeerOutside, "ff02::1")), false},
			},
		},
		{
			name:  "a special-purpose address is denied without any policy",
			state: cluster(),
			checks: []check{
				{"unspecified", Egress, out(addrPeer(PeerOutside, "0.0.0.0"), tcp, 443), false},
				{"loopback", Egress, out(addrPeer(PeerOutside, "127.0.0.1"), tcp, 443), false},
				{"mapped loopback", Egress, out(addrPeer(PeerOutside, "::ffff:127.0.0.1"), tcp, 443), false},
				{"link-local", Egress, out(addrPeer(PeerOutside, "169.254.169.254"), tcp, 443), false},
				{"multicast", Egress, out(addrPeer(PeerOutside, "224.0.0.251"), tcp, 443), false},
				{"broadcast", Egress, out(addrPeer(PeerOutside, "255.255.255.255"), tcp, 443), false},
				{"IPv6 unspecified", Egress, out(addrPeer(PeerOutside, "::"), tcp, 443), false},
				{"IPv6 loopback", Egress, out(addrPeer(PeerOutside, "::1"), tcp, 443), false},
				{"IPv6 link-local", Egress, out(addrPeer(PeerOutside, "fe80::1"), tcp, 443), false},
				{"IPv6 multicast", Egress, out(addrPeer(PeerOutside, "ff02::1"), tcp, 443), false},
				{"node source, loopback", Ingress, in(addrPeer(PeerNode, "127.0.0.1")), false},
			},
		},
		{
			name:  "pods that differ in one identity field are not the same pod",
			state: cluster(ingressPolicy()),
			checks: []check{
				{"identical", Ingress, in(podPeer(server)), true},
				{"other name", Ingress, in(podPeer(otherName)), false},
				{"other namespace", Ingress, in(podPeer(otherNamespace)), false},
				{"other UID", Ingress, in(podPeer(replaced)), false},
				{"no UID on either side", Ingress, conn(podPeer(noUID), podPeer(noUID), tcp, 80), false},
			},
		},
		{
			name: "the DNS peer is denied when its namespace does not match",
			state: cluster(egressPolicy(to(networkingv1.NetworkPolicyPeer{
				PodSelector:       labelsAre("k8s-app", "kube-dns"),
				NamespaceSelector: labelsAre("team", "db"),
			}))),
			checks: []check{
				{"UDP", Egress, out(dns, udp, 53), false},
			},
		},
		{
			name:  "the DNS peer is denied when the kube-system object is missing",
			state: State{Policies: []*networkingv1.NetworkPolicy{allowDNS}, Namespaces: []*corev1.Namespace{testNamespace("web")}},
			checks: []check{
				{"UDP", Egress, out(dns, udp, 53), false},
			},
		},
		{
			name: "a field that decoding dropped widens access as documented",
			state: cluster(decoded(t, `{
				"metadata": {"name": "misspelled-except", "namespace": "web"},
				"spec": {
					"podSelector": {},
					"policyTypes": ["Egress"],
					"egress": [{"to": [{"ipBlock": {"cidr": "203.0.113.0/24", "excepts": ["203.0.113.10/32"]}}]}]
				}
			}`), decoded(t, `{
				"metadata": {"name": "misspelled-matchlabels", "namespace": "web"},
				"spec": {
					"podSelector": {},
					"policyTypes": ["Ingress"],
					"ingress": [{"from": [{"podSelector": {"matchLabel": {"app": "nobody"}}}]}]
				}
			}`)),
			checks: []check{
				{"misspelled except admits the excluded address", Egress, out(outside, tcp, 443), true},
				{"misspelled matchLabels selects every pod", Ingress, in(podPeer(client)), true},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for _, c := range tt.checks {
				if got := c.verdict(tt.state, c.query); got != c.want {
					t.Errorf("%s: allowed = %v, want %v", c.name, got, c.want)
				}
			}
		})
	}
}
