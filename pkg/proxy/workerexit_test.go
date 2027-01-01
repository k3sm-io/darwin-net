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
	"sync"
	"testing"

	netv1 "k3sm.io/apis/net/v1"
)

// heldRemoveAlias is a noopAliasManager whose Remove blocks until release is
// closed. removing is closed when the first Remove starts, which is when a port
// worker is in the middle of handling a delete event.
type heldRemoveAlias struct {
	*noopAliasManager
	once     sync.Once
	removing chan struct{}
	release  chan struct{}
}

func (m *heldRemoveAlias) Remove(ctx context.Context, ip netip.Addr) error {
	m.once.Do(func() { close(m.removing) })
	<-m.release
	return m.noopAliasManager.Remove(ctx, ip)
}

// TestEventBehindADeleteIsNotLost pins what a port worker does with events that
// arrive while it is tearing its port down: a port that is added back is served,
// and a worker whose last event is a delete exits.
func TestEventBehindADeleteIsNotLost(t *testing.T) {
	t.Parallel()
	const vip = "10.43.0.62"
	key := PortKey{ClusterIP: vip, Port: 80, Protocol: netv1.ProtocolTCP}
	tests := []struct {
		name string
		// deletedAgain sends a second delete behind the re-added port.
		deletedAgain bool
	}{
		{name: "port added back is served"},
		{name: "port added back and deleted again is gone", deletedAgain: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			alias := &heldRemoveAlias{
				noopAliasManager: newNoopAliasManager(),
				removing:         make(chan struct{}),
				release:          make(chan struct{}),
			}
			binder := newRecordingBinder()
			tbl := NewRoutingTable(netip.Prefix{})
			p := New(tbl, withAliasManager(alias), withBinder(binder), WithLogger(slog.New(slog.DiscardHandler)))
			startProxy(t, p)
			// Registered after startProxy, so it runs first: shutdown needs Remove.
			release := sync.OnceFunc(func() { close(alias.release) })
			t.Cleanup(release)

			port := &netv1.ServicePort{Port: key.Port, Protocol: key.Protocol}
			eps := []netv1.Endpoint{{IP: "10.42.0.5", Port: 8080, Ready: true}}
			if err := p.Reconcile(vip, port, eps); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			first := binder.waitBound(t, 1)

			p.ReconcileDelete(key)
			<-alias.removing
			waitListenerClosed(t, first)
			if err := p.Reconcile(vip, port, eps); err != nil {
				t.Fatalf("reconcile behind the delete: %v", err)
			}
			if tt.deletedAgain {
				p.ReconcileDelete(key)
			}
			release()

			second := binder.waitBound(t, 2)
			if tt.deletedAgain {
				waitListenerClosed(t, second)
				waitNoWorker(t, p, key)
				if n := tbl.Len(key); n != 0 {
					t.Errorf("the deleted port still has %d backends, want 0", n)
				}
				return
			}
			if n := tbl.Len(key); n != 1 {
				t.Errorf("the re-added port has %d backends, want 1", n)
			}
		})
	}
}
