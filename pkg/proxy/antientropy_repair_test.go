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
	"time"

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
// the live owner's backend. A relist that fails is tried again in the same
// episode, once its retry delay has passed.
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
			clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
			w.now = clk.now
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
				clk.advance(relistRetryInitial)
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
// not disturbed. No relist succeeds in the first pass, so the repair alone must do
// it, and while the store still has the old value the next pass must not bring it
// back.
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
			clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
			w := NewWatcher(client, px, slog.New(h), withLiveLister(lister), withConfirmDelay(0))
			w.now = clk.now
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

			// A store that lacks the change diverges until a relist replaces it, which
			// the next pass tries again.
			clk.advance(relistRetryInitial)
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

// namedBackend returns default/<name> on orderVIP:orderPort and its slice with one
// Ready backend at ip:8080.
func namedBackend(name, ip string) (*corev1.Service, *discoveryv1.EndpointSlice) {
	svc := orderService(orderVIP, orderPort)
	svc.Name = name
	sl := orderSlice(ip, 8080)
	sl.Name = name + "-abc"
	sl.Labels = map[string]string{discoveryv1.LabelServiceName: name}
	return svc, sl
}

// assertRoutesTo asserts, once every port worker has applied what was sent to it,
// that key has exactly the backend want, or none when want is empty.
func assertRoutesTo(t *testing.T, w *Watcher, tbl *RoutingTable, key PortKey, want, when string) {
	t.Helper()
	if err := w.proxy.barrier(context.Background()); err != nil {
		t.Fatalf("barrier: %v", err)
	}
	var wantAll, got []string
	if want != "" {
		wantAll = []string{want}
	}
	for _, be := range tbl.Backends(key) {
		got = append(got, be.Addr().String())
	}
	if !slices.Equal(got, wantAll) {
		t.Errorf("%s: %s routes to %v, want %v", when, key, got, wantAll)
	}
}

// TestRepairHandsASparedPortToItsLiveOwner pins that a repair which spares a port
// for its live owner also delivers that owner. The owner is the same in the API and
// the store, so it does not diverge, while a deleted Service the store still holds
// has the port. No relist succeeds here, so the repair alone must do it, again
// after an event of the stale Service's slice has taken the port back.
func TestRepairHandsASparedPortToItsLiveOwner(t *testing.T) {
	t.Parallel()
	const staleBackend, ownerBackend = "10.42.0.5:8080", "10.42.0.6:8080"
	tests := []struct {
		name string
		// stale is the deleted Service's name; the live owner is "m-live".
		stale string
		// staleReady gives the stale Service a Ready backend in the store.
		staleReady bool
		// staleEvent delivers an event of the stale Service's slice after the first
		// pass, and runs another.
		staleEvent bool
	}{
		{name: "stale backends, stale name first", stale: "a-stale", staleReady: true},
		{name: "stale backends, live name first", stale: "z-stale", staleReady: true},
		{name: "no backends", stale: "a-stale"},
		{name: "stale slice event between passes", stale: "a-stale", staleReady: true, staleEvent: true},
		{name: "stale slice event between passes, no backends", stale: "z-stale", staleEvent: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			key := PortKey{ClusterIP: orderVIP, Port: orderPort, Protocol: netv1.ProtocolTCP}
			stale, staleSlice := namedBackend(tt.stale, "10.42.0.5")
			owner, ownerSlice := namedBackend("m-live", "10.42.0.6")
			stored := []*discoveryv1.EndpointSlice{ownerSlice}
			staleRoute := ""
			if tt.staleReady {
				stored = append(stored, staleSlice)
				staleRoute = staleBackend
			}

			client := fake.NewSimpleClientset(owner.DeepCopy(), ownerSlice.DeepCopy())
			down := apiOutage(client)
			lister := fixedLister{svcs: []corev1.Service{*owner.DeepCopy()}, slices: []discoveryv1.EndpointSlice{*ownerSlice.DeepCopy()}}
			w, tbl := seededWatcher(t, client, lister, &captureHandler{}, stale, stored...)
			if err := w.informers().svcs.GetStore().Add(owner); err != nil {
				t.Fatalf("store the live owner: %v", err)
			}
			assertRoutesTo(t, w, tbl, key, staleRoute, "before the pass")

			if !passWithFailingRelist(w, down) {
				t.Fatal("the stale Service was not reported as a divergence")
			}
			assertRoutesTo(t, w, tbl, key, ownerBackend, "after the pass")
			if tt.staleEvent {
				w.onSlice(staleSlice)
				assertRoutesTo(t, w, tbl, key, staleRoute, "after the stale slice event")
				if !passWithFailingRelist(w, down) {
					t.Fatal("the stale Service was not reported as a divergence by the second pass")
				}
				assertRoutesTo(t, w, tbl, key, ownerBackend, "after the second pass")
			}
			if n := w.relists.Load(); n != 0 {
				t.Errorf("relists = %d with the API down, want 0", n)
			}
		})
	}
}

// TestRepairReturnsAPortTakenAfterTheListWasRead pins that a repair which tears a
// port down gives it back to a Service that took it over after the live list was
// read, and not to the stale Service the store still holds.
func TestRepairReturnsAPortTakenAfterTheListWasRead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// compared puts the new owner in the store before the views are compared, so
		// it diverges as well; otherwise it arrives after the comparison.
		compared bool
	}{
		{name: "in the store when the views are compared", compared: true},
		{name: "in the store after the views are compared"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			key := PortKey{ClusterIP: orderVIP, Port: orderPort, Protocol: netv1.ProtocolTCP}
			stale, staleSlice := namedBackend("a-stale", "10.42.0.5")
			stale.ResourceVersion = "5"
			owner, ownerSlice := namedBackend("m-new", "10.42.0.6")
			owner.ResourceVersion = "12"
			w, tbl := seededWatcher(t, fake.NewSimpleClientset(), fixedLister{}, &captureHandler{}, stale, staleSlice, ownerSlice)
			take := func() {
				if err := w.informers().svcs.GetStore().Add(owner); err != nil {
					t.Fatalf("store the new owner: %v", err)
				}
				w.onService(owner)
			}
			live := newServiceView()
			live.svcRV, live.sliceRV = "10", "10"

			if tt.compared {
				take()
			}
			divs := w.divergences(live, storeView(w.informers()))
			if len(divs["default/a-stale"]) == 0 {
				t.Fatal("the stale Service does not diverge; the fixture is wrong")
			}
			if !tt.compared {
				take()
			}
			w.repairDiverging(live, divs)
			assertRoutesTo(t, w, tbl, key, "10.42.0.6:8080", "after the repair")
		})
	}
}

// TestFailedRelistBacksOff pins the retry of a relist that fails while the store
// keeps diverging: no pass starts another before the retry delay has passed, the
// delay doubles up to its cap, the sync signal is given back each time, and the
// relist that succeeds resets it.
func TestFailedRelistBacksOff(t *testing.T) {
	t.Parallel()
	svc, sl := orderService(orderVIP, orderPort), orderSlice("10.42.0.5", 8080)
	client := fake.NewSimpleClientset(svc.DeepCopy(), sl.DeepCopy())
	down := apiOutage(client)
	h := &captureHandler{}
	lister := fixedLister{svcs: []corev1.Service{*svc.DeepCopy()}, slices: []discoveryv1.EndpointSlice{*sl.DeepCopy()}}
	// The store lacks the slice, so every pass diverges until a relist succeeds.
	w, _ := seededWatcher(t, client, lister, h, svc)
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	w.now = clk.now
	w.setSynced(true)

	// pass runs one diverging pass with the API down and asserts how many relists
	// have failed so far.
	pass := func(when string, want int) {
		t.Helper()
		if !passWithFailingRelist(w, down) {
			t.Fatalf("%s: the store does not diverge; the fixture is wrong", when)
		}
		failed := 0
		for _, r := range h.warns() {
			if r.Message == "anti-entropy relist: replacement informers did not sync; keeping the current ones" {
				failed++
			}
		}
		if failed != want {
			t.Fatalf("%s: %d relists have failed, want %d", when, failed, want)
		}
		if w.episodeRelisted {
			t.Errorf("%s: a failed relist counts for the episode", when)
		}
		if !w.Synced() {
			t.Errorf("%s: a failed relist left Synced() false", when)
		}
	}
	pass("first pass", 1)
	for i, delay := range []time.Duration{
		30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute,
	} {
		pass("right after failure "+strconv.Itoa(i+1), i+1)
		clk.advance(delay - time.Nanosecond)
		pass("just before the delay after failure "+strconv.Itoa(i+1), i+1)
		clk.advance(time.Nanosecond)
		pass("after the delay of failure "+strconv.Itoa(i+1), i+2)
	}

	// The API is back, but the delay still holds.
	ctx := context.Background()
	if !w.antiEntropyPass(ctx) || w.relists.Load() != 0 {
		t.Fatalf("relists = %d before the retry delay passed, want 0", w.relists.Load())
	}
	clk.advance(relistRetryMax)
	if !w.antiEntropyPass(ctx) || w.relists.Load() != 1 {
		t.Fatalf("relists = %d after the retry delay passed, want 1", w.relists.Load())
	}
	if w.relistRetryDelay != relistRetryInitial {
		t.Errorf("the retry delay is %v after a relist succeeded, want %v", w.relistRetryDelay, relistRetryInitial)
	}
	if w.antiEntropyPass(ctx) {
		t.Error("the relisted store still diverges")
	}
}

// TestProxyOnlyNodePortDifferenceRepairsWithoutRelist pins that a nodePort only the
// proxy has wrong, while the store agrees with the API, is repaired by delivering
// the stored Service again: the pass reads nothing through the client, keeps the
// informers and the sync signal, and the next pass is clean.
func TestProxyOnlyNodePortDifferenceRepairsWithoutRelist(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// proxied is the nodePort the proxy was last given, current the one the store
		// and the API have; 0 is none.
		proxied, current int32
		want             []string
	}{
		{name: "changed", proxied: 30080, current: 30081, want: []string{":30081"}},
		{name: "withdrawn", proxied: 30080},
		{name: "added", current: 30080, want: []string{":30080"}},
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
			current, sl := withNodePort(tt.current), orderSlice("10.42.0.5", 8080)
			nodePorts := &exclusiveNodePorts{held: make(map[string]*fakeListener)}
			binder := newRecordingBinder()
			px := New(NewRoutingTable(netip.Prefix{}), withAliasManager(newNoopAliasManager()), withBinder(binder),
				withListenNodePort(nodePorts.listen), WithLogger(slog.New(slog.DiscardHandler)))
			startProxy(t, px)

			client := fake.NewSimpleClientset(current.DeepCopy(), sl.DeepCopy())
			lister := fixedLister{svcs: []corev1.Service{*current.DeepCopy()}, slices: []discoveryv1.EndpointSlice{*sl.DeepCopy()}}
			w := NewWatcher(client, px, slog.New(slog.DiscardHandler), withLiveLister(lister), withConfirmDelay(0))
			if err := w.informers().svcs.GetStore().Add(current); err != nil {
				t.Fatalf("seed service: %v", err)
			}
			if err := w.informers().slices.GetStore().Add(sl); err != nil {
				t.Fatalf("seed slice: %v", err)
			}
			w.reconcileService(withNodePort(tt.proxied))
			w.setSynced(true)
			if err := px.barrier(ctx); err != nil {
				t.Fatalf("barrier: %v", err)
			}
			first := w.informers()

			if !w.antiEntropyPass(ctx) {
				t.Fatal("the nodePort only the proxy has was not reported as a divergence")
			}
			if err := px.barrier(ctx); err != nil {
				t.Fatalf("barrier: %v", err)
			}
			if got := slices.Sorted(maps.Keys(nodePorts.open())); !slices.Equal(got, tt.want) {
				t.Errorf("open NodePort listeners = %v, want %v", got, tt.want)
			}
			if n := binder.count(); n != 1 {
				t.Errorf("the ClusterIP listener was bound %d times, want 1", n)
			}
			if n := w.relists.Load(); n != 0 || w.informers() != first {
				t.Errorf("relists = %d, informers replaced: %v; want neither", n, w.informers() != first)
			}
			if got := client.Actions(); len(got) != 0 {
				t.Errorf("the pass made %d requests through the client, want none: %v", len(got), got)
			}
			if !w.Synced() {
				t.Error("the repair left Synced() false")
			}
			if w.antiEntropyPass(ctx) {
				t.Error("the pass after the repair still reports a divergence")
			}
		})
	}
}
