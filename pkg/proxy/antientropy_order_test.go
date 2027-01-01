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
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/client-go/kubernetes/fake"

	netv1 "k3sm.io/apis/net/v1"
)

// TestUnboundNodePortIsNotADivergence pins the rule that a nodePort counts as
// served once its worker was asked for it: while another process holds the port the
// anti-entropy pass stays clean and delivers nothing, and the worker's own retry
// binds it when it is free. It runs in a synctest bubble, so the retry passes in
// virtual time.
func TestUnboundNodePortIsNotADivergence(t *testing.T) {
	t.Parallel()
	const address = ":30080"
	tests := []struct {
		name string
		// openFirst opens the port without a nodePort before it asks for one.
		openFirst bool
	}{
		{name: "asked for when the port opens"},
		{name: "added to an open port", openFirst: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				key := PortKey{ClusterIP: orderVIP, Port: orderPort, Protocol: netv1.ProtocolTCP}
				nodePorts := &exclusiveNodePorts{held: make(map[string]*fakeListener)}
				holder, err := nodePorts.listen("tcp4", address)
				if err != nil {
					t.Fatalf("hold the nodePort: %v", err)
				}
				var attempts atomic.Int64
				listen := func(network, address string) (net.Listener, error) {
					attempts.Add(1)
					return nodePorts.listen(network, address)
				}
				px := New(NewRoutingTable(netip.Prefix{}), withAliasManager(newNoopAliasManager()), withBinder(newRecordingBinder()),
					withListenNodePort(listen), WithLogger(slog.New(slog.DiscardHandler)))
				ctx, cancel := context.WithCancel(context.Background())
				runDone := make(chan struct{})
				go func() { defer close(runDone); _ = px.Run(ctx) }()
				defer func() { cancel(); <-runDone }()

				port := svcPort("http", orderPort)
				port.NodePort = 30080
				svc, sl := staleService(port), orderSlice("10.42.0.5", 8080)
				lister := fixedLister{svcs: []corev1.Service{*svc.DeepCopy()}, slices: []discoveryv1.EndpointSlice{*sl.DeepCopy()}}
				h := &captureHandler{}
				w := NewWatcher(fake.NewSimpleClientset(), px, slog.New(h), withLiveLister(lister), withConfirmDelay(0))
				if err := w.informers().svcs.GetStore().Add(svc); err != nil {
					t.Fatalf("seed service: %v", err)
				}
				if err := w.informers().slices.GetStore().Add(sl); err != nil {
					t.Fatalf("seed slice: %v", err)
				}
				if tt.openFirst {
					w.reconcileService(staleService(svcPort("http", orderPort)))
					synctest.Wait()
				}
				w.reconcileService(svc)
				synctest.Wait()
				tried := attempts.Load()
				if tried == 0 {
					t.Fatal("the worker never tried to bind the nodePort; the fixture is wrong")
				}
				if got := px.nodePorts()[key]; got != 30080 {
					t.Errorf("the proxy reports nodePort %d while it cannot bind it, want 30080", got)
				}

				if w.antiEntropyPass(ctx) {
					t.Error("a nodePort its worker is still trying to bind was reported as a divergence")
				}
				synctest.Wait()
				if n := attempts.Load(); n != tried {
					t.Errorf("the pass made the worker try %d more binds, want 0", n-tried)
				}
				if n := len(h.warns()); n != 0 {
					t.Errorf("the pass logged %d Warns, want 0", n)
				}

				if err := holder.Close(); err != nil {
					t.Fatalf("release the nodePort: %v", err)
				}
				<-time.NewTimer(openRetryMax).C
				synctest.Wait()
				if nodePorts.open()[address] == nil {
					t.Error("the worker did not bind the nodePort after it was released")
				}
				if w.antiEntropyPass(ctx) {
					t.Error("the bound nodePort was reported as a divergence")
				}
			})
		})
	}
}

// TestDropUnexplainedKeepsAPortEitherViewExplains pins both views dropUnexplained
// asks before it removes a routed port: the live list the pass read covers a
// Service that has left the store since, and the store one the list lacks.
func TestDropUnexplainedKeepsAPortEitherViewExplains(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name            string
		inLive, inStore bool
		wantKept        bool
	}{
		{name: "the live list alone has the Service", inLive: true, wantKept: true},
		{name: "the store alone has the Service", inStore: true, wantKept: true},
		{name: "neither has the Service"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			key := PortKey{ClusterIP: orderVIP, Port: orderPort, Protocol: netv1.ProtocolTCP}
			svc := orderService(orderVIP, orderPort)
			w, tbl := seededWatcher(t, fake.NewSimpleClientset(), fixedLister{}, &captureHandler{}, svc, orderSlice("10.42.0.5", 8080))
			assertRoutesTo(t, w, tbl, key, "10.42.0.5:8080", "before the check")
			worker := portWorkerOf(w.proxy, key)
			live := newServiceView()
			if tt.inLive {
				live.addService(svc.DeepCopy())
			}
			if !tt.inStore {
				if err := w.informers().svcs.GetStore().Delete(svc); err != nil {
					t.Fatalf("drop the Service from the store: %v", err)
				}
			}

			w.dropUnexplained(live)

			if !tt.wantKept {
				waitNoWorker(t, w.proxy, key)
				return
			}
			assertRoutesTo(t, w, tbl, key, "10.42.0.5:8080", "after the check")
			if portWorkerOf(w.proxy, key) != worker {
				t.Error("the port was torn down")
			}
		})
	}
}

// TestRepairReleasesANodePortBeforeAnotherServiceBindsIt pins the order within one
// repair: the teardown that releases a nodePort is sent before the Service that now
// has it is applied, whichever of the two comes first by name. The two ports'
// workers are stand-ins that share one channel, which records the order the repair
// sends in; the real ones run side by side.
func TestRepairReleasesANodePortBeforeAnotherServiceBindsIt(t *testing.T) {
	t.Parallel()
	const nodePort = 30080
	withNodePort := func(name, vip string) *corev1.Service {
		svc := orderService(vip, orderPort)
		svc.Name = name
		svc.Spec.Ports[0].NodePort = nodePort
		return svc
	}
	for _, releaser := range []string{"a-old", "z-old"} {
		t.Run("released by "+releaser+", bound by m-new", func(t *testing.T) {
			t.Parallel()
			released, bound := withNodePort(releaser, orderVIP), withNodePort("m-new", "10.43.0.51")
			// The proxy is never run: only the stand-ins below receive its events.
			px := New(NewRoutingTable(netip.Prefix{}), withAliasManager(newNoopAliasManager()), withBinder(newRecordingBinder()),
				WithLogger(slog.New(slog.DiscardHandler)))
			events := make(chan portEvent, 16)
			for _, svc := range []*corev1.Service{released, bound} {
				key := PortKey{ClusterIP: svc.Spec.ClusterIP, Port: orderPort, Protocol: netv1.ProtocolTCP}
				px.workers[key] = &portWorker{key: key, ch: events, stop: make(chan struct{}), done: make(chan struct{})}
			}
			w := NewWatcher(fake.NewSimpleClientset(), px, slog.New(slog.DiscardHandler))
			if err := w.informers().svcs.GetStore().Add(released); err != nil {
				t.Fatalf("seed service: %v", err)
			}
			live := newServiceView()
			live.addService(bound)

			w.repairDiverging(live, w.divergences(live, storeView(w.informers())))

			if n := len(events); n != 2 {
				t.Fatalf("the repair sent %d events, want a teardown and an apply", n)
			}
			if ev := <-events; ev.port != nil {
				t.Errorf("the first event applies %s on nodePort %d, want the teardown that releases it", ev.svc.Name, ev.port.NodePort)
			}
			if ev := <-events; ev.port == nil {
				t.Error("the second event is a teardown, want the apply of m-new")
			} else if ev.svc.Name != "m-new" || ev.port.NodePort != nodePort {
				t.Errorf("the second event applies %s on nodePort %d, want m-new on %d", ev.svc.Name, ev.port.NodePort, nodePort)
			}
		})
	}
}
