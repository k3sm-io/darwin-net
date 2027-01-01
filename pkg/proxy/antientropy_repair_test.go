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
