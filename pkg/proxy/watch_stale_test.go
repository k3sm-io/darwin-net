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
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	netv1 "k3sm.io/apis/net/v1"
)

// openAddrs returns the addresses of the bound listeners not closed yet, sorted.
func (b *recordingBinder) openAddrs() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []string{}
	for _, l := range b.ls {
		select {
		case <-l.done:
		default:
			out = append(out, l.address)
		}
	}
	slices.Sort(out)
	return out
}

// staleRig is a running Watcher over a fake API and in-memory listeners, with
// the anti-entropy pass off, so only watch events change the routing table.
type staleRig struct {
	client *fake.Clientset
	proxy  *Proxy
	table  *RoutingTable
	binder *recordingBinder
	alias  *noopAliasManager
}

// newStaleRig starts the rig over objs and returns once they are installed and
// an update made through client is certain to be delivered as a watch event.
func newStaleRig(t *testing.T, objs ...runtime.Object) *staleRig {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	r := &staleRig{
		client: fake.NewSimpleClientset(objs...),
		table:  NewRoutingTable(netip.Prefix{}),
		binder: newRecordingBinder(),
		alias:  newNoopAliasManager(),
	}
	r.proxy = New(r.table, withAliasManager(r.alias), withBinder(r.binder), WithLogger(log))
	startProxy(t, r.proxy)
	w := NewWatcher(r.client, r.proxy, log, WithAntiEntropyInterval(0))
	gate := watchGate(r.client, "services", "endpointslices")
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { defer close(runDone); _ = w.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-runDone })
	gate.wait(t)
	waitSynced(t, w, true)
	return r
}

// svcPort is one TCP Service port.
func svcPort(name string, port int32) corev1.ServicePort {
	return corev1.ServicePort{Name: name, Port: port, Protocol: corev1.ProtocolTCP}
}

// staleService is orderService's default/web with the given ports.
func staleService(ports ...corev1.ServicePort) *corev1.Service {
	svc := orderService(orderVIP, orderPort)
	svc.Spec.Ports = ports
	return svc
}

// TestRemovedServicePortDropsItsListener pins that a Service change takes away
// every port the Service no longer has: the listener closes, the routing entry
// goes, and the ports that stay keep serving on the VIP.
func TestRemovedServicePortDropsItsListener(t *testing.T) {
	t.Parallel()
	before := func() *corev1.Service { return staleService(svcPort("http", 80), svcPort("https", 443)) }
	external := staleService()
	external.Spec.Type = corev1.ServiceTypeExternalName
	external.Spec.ClusterIP = ""
	external.Spec.ExternalName = "web.example.com"
	tests := []struct {
		name string
		// after is the updated Service; nil deletes it.
		after *corev1.Service
		gone  []int32
		want  []int32
	}{
		{name: "port removed", after: staleService(svcPort("https", 443)), gone: []int32{80}, want: []int32{443}},
		{name: "port renumbered", after: staleService(svcPort("http", 81), svcPort("https", 443)), gone: []int32{80}, want: []int32{443, 81}},
		{name: "Service no longer served", after: external, gone: []int32{80, 443}},
		{name: "Service deleted", gone: []int32{80, 443}},
	}
	tcpKey := func(port int32) PortKey {
		return PortKey{ClusterIP: orderVIP, Port: port, Protocol: netv1.ProtocolTCP}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			sl := orderSlice("10.42.0.5", 8080)
			https, target := "https", int32(8443)
			sl.Ports = append(sl.Ports, discoveryv1.EndpointPort{Name: &https, Port: &target})
			r := newStaleRig(t, before(), sl)
			for _, port := range []int32{80, 443} {
				waitBackends(t, r.table, tcpKey(port), 1)
			}

			ctx := context.Background()
			svcs := r.client.CoreV1().Services("default")
			var err error
			if tt.after == nil {
				err = svcs.Delete(ctx, "web", metav1.DeleteOptions{})
			} else {
				_, err = svcs.Update(ctx, tt.after, metav1.UpdateOptions{})
			}
			if err != nil {
				t.Fatalf("change the Service: %v", err)
			}

			for _, port := range tt.gone {
				waitNoWorker(t, r.proxy, tcpKey(port))
				if n := r.table.Len(tcpKey(port)); n != 0 {
					t.Errorf("port %d still has %d backends, want 0", port, n)
				}
			}
			wantOpen := []string{}
			for _, port := range tt.want {
				waitBackends(t, r.table, tcpKey(port), 1)
				wantOpen = append(wantOpen, netip.AddrPortFrom(netip.MustParseAddr(orderVIP), uint16(port)).String())
			}
			// A worker opens its listener after it installs the backends; the barrier
			// returns once both are done.
			if err := r.proxy.barrier(ctx); err != nil {
				t.Fatalf("barrier: %v", err)
			}
			slices.Sort(wantOpen)
			if got := r.binder.openAddrs(); !slices.Equal(got, wantOpen) {
				t.Errorf("open listeners = %v, want %v", got, wantOpen)
			}
			if n := r.alias.removes(netip.MustParseAddr(orderVIP)); (n == 0) != (len(tt.want) > 0) {
				t.Errorf("the VIP alias was removed %d times with %d ports left", n, len(tt.want))
			}
		})
	}
}

// TestRelabelledSliceLeavesItsOldService pins that an EndpointSlice moved off a
// Service by its service-name label takes its backends with it.
func TestRelabelledSliceLeavesItsOldService(t *testing.T) {
	t.Parallel()
	const apiVIP = "10.43.0.51"
	webKey := PortKey{ClusterIP: orderVIP, Port: orderPort, Protocol: netv1.ProtocolTCP}
	apiKey := PortKey{ClusterIP: apiVIP, Port: orderPort, Protocol: netv1.ProtocolTCP}
	tests := []struct {
		name    string
		labels  map[string]string
		wantAPI int
	}{
		{name: "relabelled to another Service", labels: map[string]string{discoveryv1.LabelServiceName: "api"}, wantAPI: 1},
		{name: "relabelled to a Service that does not exist", labels: map[string]string{discoveryv1.LabelServiceName: "none"}},
		{name: "label removed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := orderService(apiVIP, orderPort)
			api.Name = "api"
			r := newStaleRig(t, orderService(orderVIP, orderPort), api, orderSlice("10.42.0.5", 8080))
			waitBackends(t, r.table, webKey, 1)
			waitBackends(t, r.table, apiKey, 0)

			moved := orderSlice("10.42.0.5", 8080)
			moved.Labels = tt.labels
			if _, err := r.client.DiscoveryV1().EndpointSlices("default").Update(context.Background(), moved, metav1.UpdateOptions{}); err != nil {
				t.Fatalf("update slice: %v", err)
			}
			waitBackends(t, r.table, webKey, 0)
			waitBackends(t, r.table, apiKey, tt.wantAPI)
		})
	}
}

// TestAntiEntropyRemovesUnexplainedKeys pins the backstop: a pass that finds the
// store in agreement with the API removes the routed ports no Service in the
// store explains, and nothing else.
func TestAntiEntropyRemovesUnexplainedKeys(t *testing.T) {
	t.Parallel()
	webKey := PortKey{ClusterIP: orderVIP, Port: orderPort, Protocol: netv1.ProtocolTCP}
	oldKey := PortKey{ClusterIP: orderVIP, Port: 81, Protocol: netv1.ProtocolTCP}
	web := serviceRef{Namespace: "default", Name: "web"}
	tests := []struct {
		name string
		// owner and key are the entry installed beside default/web's own port.
		owner    serviceRef
		key      PortKey
		wantKept bool
	}{
		{name: "port its Service no longer has", owner: web, key: oldKey},
		{name: "port of a Service that is gone", owner: serviceRef{Namespace: "default", Name: "gone"}, key: oldKey},
		{name: "port installed without a Service name stays", key: oldKey, wantKept: true},
		{name: "port a current Service took over goes back to it", owner: serviceRef{Namespace: "default", Name: "gone"}, key: webKey, wantKept: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			svc, sl := orderService(orderVIP, orderPort), orderSlice("10.42.0.5", 8080)
			lister := fixedLister{svcs: []corev1.Service{*svc.DeepCopy()}, slices: []discoveryv1.EndpointSlice{*sl.DeepCopy()}}
			w, tbl := seededWatcher(t, fake.NewSimpleClientset(), lister, &captureHandler{}, svc, sl)
			eps := []netv1.Endpoint{{IP: "10.42.0.9", Port: 8081, Ready: true}}
			port := &netv1.ServicePort{Port: tt.key.Port, Protocol: tt.key.Protocol}
			if err := w.proxy.reconcileServicePort(tt.owner, tt.key.ClusterIP, port, trafficCluster, affinityConfig{}, eps, endpointsFromSlices); err != nil {
				t.Fatalf("install the entry: %v", err)
			}
			if err := w.proxy.barrier(ctx); err != nil {
				t.Fatalf("barrier: %v", err)
			}

			if w.antiEntropyPass(ctx) {
				t.Fatal("the store diverges from the list; the fixture is wrong")
			}
			if err := w.proxy.barrier(ctx); err != nil {
				t.Fatalf("barrier: %v", err)
			}

			if !tt.wantKept {
				waitNoWorker(t, w.proxy, tt.key)
			}
			if n, want := tbl.Len(tt.key), map[bool]int{true: 1, false: 0}[tt.wantKept]; n != want {
				t.Errorf("%s has %d backends after the pass, want %d", tt.key, n, want)
			}
			got := tbl.Backends(webKey)
			if len(got) != 1 || got[0].Addr().String() != "10.42.0.5:8080" {
				t.Errorf("default/web routes to %v, want its own backend 10.42.0.5:8080", got)
			}
		})
	}
}

// portWorkerOf returns the live worker for key, or nil. A port that was torn down
// and opened again has another one.
func portWorkerOf(p *Proxy, key PortKey) *portWorker {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.workers[key]
}

// TestAntiEntropyComparesPortsWithoutBackends pins that a pass notices a served
// port only one view has even when it has no Ready backend: a stale one is torn
// down, and the route of a live Service the store lacks is left alone.
func TestAntiEntropyComparesPortsWithoutBackends(t *testing.T) {
	t.Parallel()
	tcpKey := func(port int32) PortKey {
		return PortKey{ClusterIP: orderVIP, Port: port, Protocol: netv1.ProtocolTCP}
	}
	tests := []struct {
		name string
		// stored is what the store and the routing table hold.
		stored *corev1.Service
		// lost takes the Service out of the store, but not out of the table.
		lost bool
		gone []int32
		// portIn is the view the divergence Warn names.
		portIn string
	}{
		{name: "the store still lists a removed port", stored: staleService(svcPort("http", 80), svcPort("old", 81)), gone: []int32{81}, portIn: "store only"},
		{name: "the store lacks a live Service", stored: staleService(svcPort("http", 80)), lost: true, portIn: "API only"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			current := staleService(svcPort("http", 80))
			h := &captureHandler{}
			w, _ := seededWatcher(t, fake.NewSimpleClientset(current.DeepCopy()), fixedLister{svcs: []corev1.Service{*current}}, h, tt.stored)
			if err := w.proxy.barrier(ctx); err != nil {
				t.Fatalf("barrier: %v", err)
			}
			if tt.lost {
				if err := w.informers().svcs.GetStore().Delete(tt.stored); err != nil {
					t.Fatalf("drop the Service from the store: %v", err)
				}
			}
			kept := portWorkerOf(w.proxy, tcpKey(80))
			if kept == nil {
				t.Fatal("port 80 has no worker; the fixture is wrong")
			}

			if !w.antiEntropyPass(ctx) {
				t.Error("a port only one view has was not reported as a divergence")
			}
			if warns := h.warns(); len(warns) == 0 {
				t.Error("the divergence was not logged")
			} else if got, _ := attr(warns[0], "portIn"); got != tt.portIn {
				t.Errorf("the divergence Warn has portIn = %q, want %q", got, tt.portIn)
			}
			if err := w.proxy.barrier(ctx); err != nil {
				t.Fatalf("barrier: %v", err)
			}
			for _, port := range tt.gone {
				waitNoWorker(t, w.proxy, tcpKey(port))
			}
			if portWorkerOf(w.proxy, tcpKey(80)) != kept {
				t.Error("the live Service's port 80 was torn down")
			}
			if w.antiEntropyPass(ctx) {
				t.Error("the relisted store still diverges")
			}
			if portWorkerOf(w.proxy, tcpKey(80)) != kept {
				t.Error("the live Service's port 80 was torn down by the following pass")
			}
		})
	}
}

// TestRelistDropsPortsTheNewStoreLacks pins that replacing the informers settles
// an update the old set never saw: a port of a Service both stores hold goes when
// only the old one has it.
func TestRelistDropsPortsTheNewStoreLacks(t *testing.T) {
	t.Parallel()
	stored := staleService(svcPort("http", 80), svcPort("old", 81))
	w, _ := seededWatcher(t, fake.NewSimpleClientset(staleService(svcPort("http", 80))), fixedLister{}, &captureHandler{}, stored)
	if !w.relist(context.Background()) {
		t.Fatal("relist did not swap")
	}
	waitNoWorker(t, w.proxy, PortKey{ClusterIP: orderVIP, Port: 81, Protocol: netv1.ProtocolTCP})
	if portWorkerOf(w.proxy, PortKey{ClusterIP: orderVIP, Port: 80, Protocol: netv1.ProtocolTCP}) == nil {
		t.Error("the port both stores hold was torn down")
	}
}

// TestClusterIPMovesBetweenServices drives the Service handlers over a ClusterIP
// that one Service gives up and another takes, in both event orders: the address
// ends with its new owner's backends either way.
func TestClusterIPMovesBetweenServices(t *testing.T) {
	t.Parallel()
	vipKey := PortKey{ClusterIP: orderVIP, Port: orderPort, Protocol: netv1.ProtocolTCP}
	tests := []struct {
		name string
		// deleted deletes the old owner; otherwise it moves to another ClusterIP.
		deleted bool
		// takerFirst delivers the new owner's event before the old owner's, as an
		// informer that re-lists after a gap can.
		takerFirst bool
	}{
		{name: "old owner moved, then taken"},
		{name: "taken, then old owner moved", takerFirst: true},
		{name: "old owner deleted, then taken", deleted: true},
		{name: "taken, then old owner deleted", deleted: true, takerFirst: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			web := orderService(orderVIP, orderPort)
			apiSlice := orderSlice("10.42.0.6", 8080)
			apiSlice.Name = "api-abc"
			apiSlice.Labels = map[string]string{discoveryv1.LabelServiceName: "api"}
			w, tbl := seededWatcher(t, fake.NewSimpleClientset(), fixedLister{}, &captureHandler{}, web, orderSlice("10.42.0.5", 8080), apiSlice)
			waitBackends(t, tbl, vipKey, 1)

			// The store holds the outcome before either handler runs.
			api := orderService(orderVIP, orderPort)
			api.Name = "api"
			moved := orderService("10.43.0.52", orderPort)
			store := w.informers().svcs.GetStore()
			if err := store.Add(api); err != nil {
				t.Fatalf("store api: %v", err)
			}
			release := func() { w.onServiceUpdate(web, moved) }
			err := store.Update(moved)
			if tt.deleted {
				release = func() { w.onServiceDelete(web) }
				err = store.Delete(web)
			}
			if err != nil {
				t.Fatalf("change web in the store: %v", err)
			}

			if tt.takerFirst {
				w.onService(api)
				release()
			} else {
				release()
				w.onService(api)
			}
			if err := w.proxy.barrier(context.Background()); err != nil {
				t.Fatalf("barrier: %v", err)
			}
			if got := tbl.Backends(vipKey); len(got) != 1 || got[0].Addr().String() != "10.42.0.6:8080" {
				t.Errorf("%s routes to %v, want its new owner's backend 10.42.0.6:8080", vipKey, got)
			}
		})
	}
}
