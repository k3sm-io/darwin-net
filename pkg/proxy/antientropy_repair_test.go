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
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	netv1 "k3sm.io/apis/net/v1"
)

// apiOutage makes every LIST and WATCH through client fail while the returned
// switch is true, so no informer over it can sync.
func apiOutage(client *fake.Clientset) *atomic.Bool {
	down := new(atomic.Bool)
	errDown := errors.New("the API server is down")
	client.PrependReactor("list", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		return down.Load(), nil, errDown
	})
	client.PrependWatchReactor("*", func(k8stesting.Action) (bool, watch.Interface, error) {
		return down.Load(), nil, errDown
	})
	return down
}

// passWithFailingRelist runs one anti-entropy pass whose relist cannot succeed:
// the API is down and ctx is already done, so the wait for the replacement
// informers ends at once instead of after relistSyncTimeout. The pass's own lists
// must come from a lister that ignores ctx (fixedLister).
func passWithFailingRelist(w *Watcher, down *atomic.Bool) bool {
	down.Store(true)
	defer down.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return w.antiEntropyPass(ctx)
}

// TestRepairOfAStaleServiceSparesTheLiveOwner pins a repair of two Services that
// name one port: the store still holds the deleted one, without a Ready backend,
// while the API has given its ClusterIP to another. Whichever is repaired first
// (the pass goes by name), the port's listener is never closed and it ends with
// the live owner's backend. A relist that fails is tried again by the next pass
// of the same episode.
func TestRepairOfAStaleServiceSparesTheLiveOwner(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// stale is the deleted Service's name; the live owner is "m-live".
		stale string
		// relistFails makes the first pass's relist fail.
		relistFails bool
	}{
		{name: "stale repaired first, relist succeeds", stale: "a-stale"},
		{name: "stale repaired first, relist fails", stale: "a-stale", relistFails: true},
		{name: "live owner repaired first, relist succeeds", stale: "z-stale"},
		{name: "live owner repaired first, relist fails", stale: "z-stale", relistFails: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			key := PortKey{ClusterIP: orderVIP, Port: orderPort, Protocol: netv1.ProtocolTCP}
			stale := orderService(orderVIP, orderPort)
			stale.Name = tt.stale
			owner := orderService(orderVIP, orderPort)
			owner.Name = "m-live"
			sl := orderSlice("10.42.0.6", 8080)
			sl.Name = "m-live-abc"
			sl.Labels = map[string]string{discoveryv1.LabelServiceName: "m-live"}

			client := fake.NewSimpleClientset(owner.DeepCopy(), sl.DeepCopy())
			down := apiOutage(client)
			lister := fixedLister{svcs: []corev1.Service{*owner}, slices: []discoveryv1.EndpointSlice{*sl}}
			w, tbl := seededWatcher(t, client, lister, &captureHandler{}, stale)
			binder, ok := w.proxy.binder.(*recordingBinder)
			if !ok {
				t.Fatalf("the proxy binds through a %T, want the in-memory binder", w.proxy.binder)
			}
			first := binder.waitBound(t, 1)

			// check asserts the port is the live owner's and was open throughout.
			check := func(when string) {
				t.Helper()
				if err := w.proxy.barrier(ctx); err != nil {
					t.Fatalf("barrier: %v", err)
				}
				if got := tbl.Backends(key); len(got) != 1 || got[0].Addr().String() != "10.42.0.6:8080" {
					t.Errorf("%s: %s routes to %v, want the live owner's backend 10.42.0.6:8080", when, key, got)
				}
				if isClosed(first) {
					t.Errorf("%s: the live owner's listener was closed", when)
				}
				if n := binder.count(); n != 1 {
					t.Errorf("%s: the port was bound %d times, want 1", when, n)
				}
			}

			if tt.relistFails {
				if !passWithFailingRelist(w, down) {
					t.Fatal("the stale Service was not reported as a divergence")
				}
				check("after the pass whose relist failed")
				if n := w.relists.Load(); n != 0 {
					t.Fatalf("relists = %d with the API down, want 0", n)
				}
			}
			if !w.antiEntropyPass(ctx) {
				t.Fatal("the stale Service was not reported as a divergence")
			}
			check("after the pass that relisted")
			if n := w.relists.Load(); n != 1 {
				t.Errorf("relists = %d, want 1", n)
			}
			if w.antiEntropyPass(ctx) {
				t.Error("the relisted store still diverges")
			}
			check("after the clean pass")
		})
	}
}

// TestAntiEntropyRepairsALostNodePortChange pins that a nodePort change whose
// watch event was lost reaches the proxy through an anti-entropy pass: the old
// NodePort listener is closed, the new one is open, and the ClusterIP listener is
// not disturbed. The first pass's relist fails, so the repair alone must do it, and
// while the store still has the old value the next pass must not bring it back.
func TestAntiEntropyRepairsALostNodePortChange(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// before and after are the port's nodePort around the change, 0 for none.
		before, after int32
		// storeHasIt puts the change in the store: only the proxy missed it.
		storeHasIt bool
	}{
		{name: "changed", before: 30080, after: 30081},
		{name: "withdrawn", before: 30080},
		{name: "added", after: 30080},
		{name: "changed, and only the proxy missed it", before: 30080, after: 30081, storeHasIt: true},
		{name: "withdrawn, and only the proxy missed it", before: 30080, storeHasIt: true},
	}
	// listeners is the NodePort listeners a port with nodePort np has.
	listeners := func(np int32) []string {
		if np == 0 {
			return nil
		}
		return bindAddrs(nil, np)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			withNodePort := func(np int32) *corev1.Service {
				p := svcPort("http", orderPort)
				p.NodePort = np
				return staleService(p)
			}
			before, after := withNodePort(tt.before), withNodePort(tt.after)
			sl := orderSlice("10.42.0.5", 8080)

			nodePorts := &exclusiveNodePorts{held: make(map[string]*fakeListener)}
			binder := newRecordingBinder()
			px := New(NewRoutingTable(netip.Prefix{}), withAliasManager(newNoopAliasManager()), withBinder(binder),
				withListenNodePort(nodePorts.listen), WithLogger(slog.New(slog.DiscardHandler)))
			startProxy(t, px)

			client := fake.NewSimpleClientset(after.DeepCopy(), sl.DeepCopy())
			down := apiOutage(client)
			lister := fixedLister{svcs: []corev1.Service{*after}, slices: []discoveryv1.EndpointSlice{*sl}}
			h := &captureHandler{}
			w := NewWatcher(client, px, slog.New(h), withLiveLister(lister), withConfirmDelay(0))
			if err := w.informers().svcs.GetStore().Add(before); err != nil {
				t.Fatalf("seed service: %v", err)
			}
			if err := w.informers().slices.GetStore().Add(sl); err != nil {
				t.Fatalf("seed slice: %v", err)
			}
			w.reconcileService(before)

			// check asserts which NodePort listeners are open once the port's worker
			// has applied everything sent to it.
			check := func(when string, want []string) {
				t.Helper()
				if err := px.barrier(ctx); err != nil {
					t.Fatalf("barrier: %v", err)
				}
				if got := slices.Sorted(maps.Keys(nodePorts.open())); !slices.Equal(got, want) {
					t.Errorf("%s: open NodePort listeners = %v, want %v", when, got, want)
				}
				if n := binder.count(); n != 1 {
					t.Errorf("%s: the ClusterIP listener was bound %d times, want 1", when, n)
				}
			}
			check("before the change", listeners(tt.before))
			if tt.storeHasIt {
				if err := w.informers().svcs.GetStore().Update(after); err != nil {
					t.Fatalf("update service: %v", err)
				}
			}

			if !passWithFailingRelist(w, down) {
				t.Fatal("the lost nodePort change was not reported as a divergence")
			}
			check("after the repair", listeners(tt.after))
			storeNodePort := tt.before
			if tt.storeHasIt {
				storeNodePort = tt.after
			}
			warns := h.warns()
			if len(warns) == 0 {
				t.Fatal("the divergence was not logged")
			}
			for key, want := range map[string]string{
				"portIn":        "API and store",
				"storeNodePort": strconv.Itoa(int(storeNodePort)),
				"liveNodePort":  strconv.Itoa(int(tt.after)),
				"proxyNodePort": strconv.Itoa(int(tt.before)),
			} {
				if got, _ := attr(warns[0], key); got != want {
					t.Errorf("the divergence Warn has %s = %q, want %q", key, got, want)
				}
			}

			// A store that lacks the change diverges until a relist replaces it.
			if got := w.antiEntropyPass(ctx); got == tt.storeHasIt {
				t.Errorf("the pass after the repair reports a divergence: %v, want %v", got, !tt.storeHasIt)
			}
			check("after the next pass", listeners(tt.after))
			if w.antiEntropyPass(ctx) {
				t.Error("the views still diverge after the change reached both")
			}
			check("after the clean pass", listeners(tt.after))
		})
	}
}
