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

package proxy

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	netv1 "k3sm.io/apis/net/v1"
)

// refusedWarns returns the refused-endpoint Warns recorded so far.
func refusedWarns(h *captureHandler) []slog.Record {
	var out []slog.Record
	for _, r := range h.warns() {
		if r.Message == "service endpoints refused: a loopback, unspecified, link-local, multicast or broadcast address is not a routable backend" {
			out = append(out, r)
		}
	}
	return out
}

// TestAdmitEndpointRefusesLoopbackSliceAddress pins the proxy's own guard on
// backend addresses, along the production path from an EndpointSlice through the
// Watcher and the per-VIP worker into the routing table: a slice naming a
// loopback, unspecified, link-local, multicast or broadcast address contributes no
// backend, a pod address does, and the static apiserver backend is admitted on loopback because
// of its source. The slices here are typed IPv4 whatever they carry, since the
// translate layer drops IPv6 slices before admission and would hide the guard.
func TestAdmitEndpointRefusesLoopbackSliceAddress(t *testing.T) {
	t.Parallel()
	const vip = "10.43.0.1"
	static := map[string][]netv1.Endpoint{
		"default/kubernetes": {{IP: "127.0.0.1", Port: 6444, Ready: true}},
	}
	tests := []struct {
		name    string
		svc     string
		addrs   []string
		static  map[string][]netv1.Endpoint
		want    []string // backends in the table
		refused string   // the Warn's addresses attribute; empty means no Warn
	}{
		{name: "IPv4 loopback", svc: "web", addrs: []string{"127.0.0.1"}, refused: "[127.0.0.1:8080]"},
		{name: "IPv4 loopback outside .1", svc: "web", addrs: []string{"127.0.0.53"}, refused: "[127.0.0.53:8080]"},
		{name: "IPv6 loopback", svc: "web", addrs: []string{"::1"}, refused: "[[::1]:8080]"},
		{name: "IPv4-mapped loopback", svc: "web", addrs: []string{"::ffff:127.0.0.1"}, refused: "[[::ffff:127.0.0.1]:8080]"},
		{name: "IPv4 unspecified", svc: "web", addrs: []string{"0.0.0.0"}, refused: "[0.0.0.0:8080]"},
		{name: "IPv6 unspecified", svc: "web", addrs: []string{"::"}, refused: "[[::]:8080]"},
		{name: "IPv4 link-local", svc: "web", addrs: []string{"169.254.1.1"}, refused: "[169.254.1.1:8080]"},
		{name: "IPv6 link-local", svc: "web", addrs: []string{"fe80::1"}, refused: "[[fe80::1]:8080]"},
		{name: "IPv4 link-local multicast", svc: "web", addrs: []string{"224.0.0.1"}, refused: "[224.0.0.1:8080]"},
		{name: "IPv6 link-local multicast", svc: "web", addrs: []string{"ff02::1"}, refused: "[[ff02::1]:8080]"},
		{name: "IPv4 multicast", svc: "web", addrs: []string{"239.1.2.3"}, refused: "[239.1.2.3:8080]"},
		{name: "IPv6 site-local multicast", svc: "web", addrs: []string{"ff05::2"}, refused: "[[ff05::2]:8080]"},
		{name: "IPv4 limited broadcast", svc: "web", addrs: []string{"255.255.255.255"}, refused: "[255.255.255.255:8080]"},
		{name: "IPv4-mapped limited broadcast", svc: "web", addrs: []string{"::ffff:255.255.255.255"}, refused: "[[::ffff:255.255.255.255]:8080]"},
		{name: "zoned IPv6 loopback", svc: "web", addrs: []string{"::1%lo0"}, refused: "[[::1%lo0]:8080]"},
		{name: "zoned IPv6 unspecified", svc: "web", addrs: []string{"::%lo0"}, refused: "[[::%lo0]:8080]"},
		{name: "zoned IPv6 link-local", svc: "web", addrs: []string{"fe80::1%en0"}, refused: "[[fe80::1%en0]:8080]"},
		{name: "ordinary pod address", svc: "web", addrs: []string{"100.64.0.5"}, want: []string{"100.64.0.5:8080"}},
		{
			name: "one good and one refused keeps the good one", svc: "web",
			addrs: []string{"127.0.0.1", "100.64.0.5"},
			want:  []string{"100.64.0.5:8080"}, refused: "[127.0.0.1:8080]",
		},
		{
			name: "static apiserver backend on loopback", svc: "kubernetes", static: static,
			want: []string{"127.0.0.1:6444"},
		},
		{
			// The exemption is the source, not the Service name.
			name: "a slice for the kubernetes Service is not exempt", svc: "kubernetes",
			addrs: []string{"127.0.0.1"}, refused: "[127.0.0.1:8080]",
		},
		{
			// Nor does a pin on one Service exempt another's slices.
			name: "a slice beside a static backend is not exempt", svc: "web", static: static,
			addrs: []string{"127.0.0.1"}, refused: "[127.0.0.1:8080]",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := &captureHandler{}
			log := slog.New(h)
			p := New(NewRoutingTable(netip.Prefix{}),
				withAliasManager(newNoopAliasManager()),
				withBinder(newRecordingBinder()),
				WithLogger(log))
			startProxy(t, p)
			w := NewWatcher(fake.NewSimpleClientset(), p, log, WithStaticBackends(tc.static))

			svc := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: tc.svc},
				Spec: corev1.ServiceSpec{
					Type: corev1.ServiceTypeClusterIP, ClusterIP: vip,
					Ports: []corev1.ServicePort{{Name: "http", Port: 80, Protocol: corev1.ProtocolTCP}},
				},
			}
			ready := true
			sl := &discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "default", Name: tc.svc + "-a",
					Labels: map[string]string{discoveryv1.LabelServiceName: tc.svc},
				},
				AddressType: discoveryv1.AddressTypeIPv4,
				Ports:       []discoveryv1.EndpointPort{{Name: ptrStr("http"), Port: ptrInt32(8080)}},
			}
			for _, a := range tc.addrs {
				sl.Endpoints = append(sl.Endpoints, discoveryv1.Endpoint{
					Addresses:  []string{a},
					Conditions: discoveryv1.EndpointConditions{Ready: &ready},
				})
			}
			sls := []*discoveryv1.EndpointSlice{sl}

			// Delivered twice: the second, identical delivery must not log again.
			for range 2 {
				w.applyService(svc, sls)
			}
			if err := p.barrier(context.Background()); err != nil {
				t.Fatalf("barrier: %v", err)
			}

			states := p.VIPStates()
			if len(states) != 1 {
				t.Fatalf("VIPStates() has %d entries, want 1: %+v", len(states), states)
			}
			if !slices.Equal(states[0].Backends, tc.want) {
				t.Errorf("table backends = %v, want %v", states[0].Backends, tc.want)
			}
			if d := DiffBackendSets(APIBackendSets([]*corev1.Service{svc}, sls, tc.static), BackendSets(states)); len(d) != 0 {
				t.Errorf("APIBackendSets and the table disagree: %+v", d)
			}

			warns := refusedWarns(h)
			if tc.refused == "" {
				if len(warns) != 0 {
					t.Errorf("%d refusal Warns, want none", len(warns))
				}
				return
			}
			if len(warns) != 1 {
				t.Fatalf("%d refusal Warns over two identical deliveries, want 1", len(warns))
			}
			if got, _ := attr(warns[0], "service"); got != "default/"+tc.svc {
				t.Errorf("Warn service = %q, want %q", got, "default/"+tc.svc)
			}
			if got, _ := attr(warns[0], "addresses"); got != tc.refused {
				t.Errorf("Warn addresses = %q, want %q", got, tc.refused)
			}
		})
	}
}

// TestRefusedEndpointWarnsOncePerChange pins when a refusal is logged: when the
// key's refused set changes, not when the same endpoints are installed again in
// another order or when only the admitted backends move.
func TestRefusedEndpointWarnsOncePerChange(t *testing.T) {
	t.Parallel()
	h := &captureHandler{}
	tbl := NewRoutingTable(netip.Prefix{})
	tbl.log = slog.New(h)
	key := PortKey{ClusterIP: "10.43.0.72", Port: 80, Protocol: netv1.ProtocolTCP}
	ep := func(ip string) netv1.Endpoint { return netv1.Endpoint{IP: ip, Port: 8080, Ready: true} }
	pod, pod2, lo, ll := ep("100.64.0.5"), ep("100.64.0.6"), ep("127.0.0.1"), ep("169.254.1.1")
	steps := []struct {
		name  string
		eps   []netv1.Endpoint
		warns int // cumulative
	}{
		{"nothing refused", []netv1.Endpoint{pod}, 0},
		{"first refusal", []netv1.Endpoint{pod, lo}, 1},
		{"same set reordered", []netv1.Endpoint{lo, pod, lo}, 1},
		{"only the admitted set moves", []netv1.Endpoint{lo, pod2}, 1},
		{"a second address is refused", []netv1.Endpoint{pod, ll, lo}, 2},
		{"refusals clear", []netv1.Endpoint{pod}, 2},
		{"refused again", []netv1.Endpoint{pod, lo}, 3},
	}
	for _, s := range steps {
		tbl.installEndpoints(key, serviceRef{"default", "web"}, s.eps, trafficCluster, affinityConfig{}, endpointsFromSlices)
		if n := len(refusedWarns(h)); n != s.warns {
			t.Errorf("%s: %d refusal Warns so far, want %d", s.name, n, s.warns)
		}
	}
}

// TestRefusedEndpointWarnIsBounded pins the size of one refusal Warn: it lists the
// first maxRefusedLogged addresses and carries the full count, while a change past
// the listed ones still counts as a change.
func TestRefusedEndpointWarnIsBounded(t *testing.T) {
	t.Parallel()
	h := &captureHandler{}
	tbl := NewRoutingTable(netip.Prefix{})
	tbl.log = slog.New(h)
	key := PortKey{ClusterIP: "10.43.0.73", Port: 80, Protocol: netv1.ProtocolTCP}
	var eps []netv1.Endpoint
	for i := range 10 {
		// Ports of one width, so the string order of the set is the numeric one.
		eps = append(eps, netv1.Endpoint{IP: "127.0.0.1", Port: int32(8000 + i), Ready: true})
	}
	const first8 = "[127.0.0.1:8000 127.0.0.1:8001 127.0.0.1:8002 127.0.0.1:8003 " +
		"127.0.0.1:8004 127.0.0.1:8005 127.0.0.1:8006 127.0.0.1:8007]"
	for i, want := range []struct {
		n     int
		count string
	}{{9, "9"}, {10, "10"}} {
		tbl.installEndpoints(key, serviceRef{"default", "web"}, eps[:want.n], trafficCluster, affinityConfig{}, endpointsFromSlices)
		warns := refusedWarns(h)
		if len(warns) != i+1 {
			t.Fatalf("%d refused: %d Warns so far, want %d", want.n, len(warns), i+1)
		}
		if got, _ := attr(warns[i], "addresses"); got != first8 {
			t.Errorf("%d refused: Warn addresses = %q, want %q", want.n, got, first8)
		}
		if got, _ := attr(warns[i], "refused"); got != want.count {
			t.Errorf("%d refused: Warn refused = %q, want %q", want.n, got, want.count)
		}
	}
}
