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
	"log/slog"
	"net/netip"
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
