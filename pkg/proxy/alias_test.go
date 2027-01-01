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
	"syscall"
	"testing"

	netv1 "k3sm.io/apis/net/v1"
)

// TestVIPAliasOutlivesOnePort pins the alias lifetime: a Service's ports share
// one lo0 alias, so closing a port removes it only when no other port of the VIP
// is open.
func TestVIPAliasOutlivesOnePort(t *testing.T) {
	t.Parallel()
	const vip, otherVIP = "10.43.0.60", "10.43.0.61"
	tests := []struct {
		name        string
		open        []PortKey
		close       []PortKey
		wantRemoves int
	}{
		{
			name:        "one of two ports closed keeps the alias",
			open:        []PortKey{{vip, 80, netv1.ProtocolTCP}, {vip, 443, netv1.ProtocolTCP}},
			close:       []PortKey{{vip, 80, netv1.ProtocolTCP}},
			wantRemoves: 0,
		},
		{
			name:        "both ports closed removes it once",
			open:        []PortKey{{vip, 80, netv1.ProtocolTCP}, {vip, 443, netv1.ProtocolTCP}},
			close:       []PortKey{{vip, 80, netv1.ProtocolTCP}, {vip, 443, netv1.ProtocolTCP}},
			wantRemoves: 1,
		},
		{
			name:        "a port of another VIP does not hold it",
			open:        []PortKey{{vip, 80, netv1.ProtocolTCP}, {otherVIP, 80, netv1.ProtocolTCP}},
			close:       []PortKey{{vip, 80, netv1.ProtocolTCP}},
			wantRemoves: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			alias := newNoopAliasManager()
			binder := newRecordingBinder()
			p := New(NewRoutingTable(netip.Prefix{}), withAliasManager(alias), withBinder(binder), WithLogger(slog.New(slog.DiscardHandler)))
			startProxy(t, p)
			for _, k := range tt.open {
				if err := p.Reconcile(k.ClusterIP, &netv1.ServicePort{Port: k.Port, Protocol: k.Protocol}, nil); err != nil {
					t.Fatalf("reconcile %s: %v", k, err)
				}
			}
			binder.waitBound(t, len(tt.open))
			for _, k := range tt.close {
				p.ReconcileDelete(k)
				// The worker leaves the map only after its listener is closed.
				waitNoWorker(t, p, k)
			}
			if n := alias.removes(netip.MustParseAddr(vip)); n != tt.wantRemoves {
				t.Errorf("the alias of %s was removed %d times, want %d", vip, n, tt.wantRemoves)
			}
		})
	}
}

// refusingBinder is a recordingBinder that refuses to bind one address.
type refusingBinder struct {
	*recordingBinder
	refuse netip.AddrPort
}

func (b refusingBinder) Listen(ctx context.Context, network string, addr netip.AddrPort) (net.Listener, error) {
	if addr == b.refuse {
		return nil, &net.OpError{Op: "listen", Net: network, Err: syscall.EADDRINUSE}
	}
	return b.recordingBinder.Listen(ctx, network, addr)
}

// TestVIPAliasOutlivesAFailedSibling pins that a port that cannot be bound does
// not take the alias away from a port of the same VIP that is open.
func TestVIPAliasOutlivesAFailedSibling(t *testing.T) {
	t.Parallel()
	vip := netip.MustParseAddr("10.43.0.63")
	alias := newNoopAliasManager()
	binder := refusingBinder{recordingBinder: newRecordingBinder(), refuse: netip.AddrPortFrom(vip, 443)}
	p := New(NewRoutingTable(netip.Prefix{}), withAliasManager(alias), withBinder(binder), WithLogger(slog.New(slog.DiscardHandler)))
	startProxy(t, p)
	for _, port := range []int32{80, 443} {
		if err := p.Reconcile(vip.String(), &netv1.ServicePort{Port: port, Protocol: netv1.ProtocolTCP}, nil); err != nil {
			t.Fatalf("reconcile port %d: %v", port, err)
		}
		// Each worker has made its first attempt to open once the barrier returns.
		if err := p.barrier(context.Background()); err != nil {
			t.Fatalf("barrier: %v", err)
		}
	}
	if n := alias.ensures(vip); n < 2 {
		t.Fatalf("the alias was ensured %d times, want one per port: the second port never tried to open", n)
	}
	if n := alias.removes(vip); n != 0 {
		t.Errorf("the alias was removed %d times while port 80 is open, want 0", n)
	}
	if got := binder.openAddrs(); len(got) != 1 || got[0] != "10.43.0.63:80" {
		t.Errorf("open listeners = %v, want [10.43.0.63:80]", got)
	}
}
