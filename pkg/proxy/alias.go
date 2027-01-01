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
	"fmt"
	"net/netip"
	"os/exec"
	"sync"
)

// aliasManager creates and tears down the loopback alias addresses the proxy
// binds its ClusterIP listeners on. It is defined at the consumer (the proxy)
// per the standards: the real implementation runs `ifconfig lo0 alias <ip>/32`
// and is root-gated, so in deployment the proxy plumbs VIP aliases for real
// through the root netd daemon (WithNetdHelper) or runs the manager directly as
// root. Unit tests substitute the rootless noopAliasManager so they need no
// privilege.
//
// Ensure must be idempotent (aliasing an already-aliased address is a no-op
// success) and Remove must be leak-free under churn (removing an absent alias is
// a no-op success). The integration test asserts both directly against lo0.
type aliasManager interface {
	// Ensure makes ip resolvable on the loopback so a listener can bind it. It is
	// idempotent: a second Ensure of the same ip succeeds without error.
	Ensure(ctx context.Context, ip netip.Addr) error
	// Remove tears down a previously ensured alias. It is idempotent: removing an
	// address that is not aliased succeeds (no leak, no spurious error).
	Remove(ctx context.Context, ip netip.Addr) error
}

// sharedAliases is the aliasManager the Proxy's port workers use: it counts how
// many open ports hold each VIP, so the alias goes away with the last of them.
// One lo0 alias serves every port of a Service, while each port has its own
// worker that ensures and removes it; without the count, closing one port would
// take the address away from the Service's other ports.
//
// Unlike a plain aliasManager it is not idempotent: every successful Ensure is
// one hold, released by exactly one Remove. A Remove with no hold goes straight
// to the underlying manager.
//
// Locking discipline: each stripe's mu guards its holds and is held across the
// underlying call, so the last Remove of a VIP cannot land after a concurrent
// Ensure of it. Only the underlying manager's own lock is taken inside it.
type sharedAliases struct {
	mgr     aliasManager
	stripes [aliasStripes]struct {
		mu    sync.Mutex
		holds map[netip.Addr]int
	}
}

// aliasStripes is the width of sharedAliases' lock table: VIPs that share a
// stripe only wait for each other's alias calls.
const aliasStripes = 32

// newSharedAliases counts holds over mgr.
func newSharedAliases(mgr aliasManager) *sharedAliases {
	s := &sharedAliases{mgr: mgr}
	for i := range s.stripes {
		s.stripes[i].holds = make(map[netip.Addr]int)
	}
	return s
}

// Ensure ensures the alias and, on success, records one hold on it. It always
// calls the underlying manager, so with the netd manager an alias removed behind
// the proxy's back is restored by the next port that opens (lo0AliasManager
// answers from its own record and does not look).
func (s *sharedAliases) Ensure(ctx context.Context, ip netip.Addr) error {
	b := ip.As16()
	st := &s.stripes[b[15]%aliasStripes]
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := s.mgr.Ensure(ctx, ip); err != nil {
		return err
	}
	st.holds[ip]++
	return nil
}

// Remove releases one hold and removes the alias when none is left.
func (s *sharedAliases) Remove(ctx context.Context, ip netip.Addr) error {
	b := ip.As16()
	st := &s.stripes[b[15]%aliasStripes]
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.holds[ip] > 1 {
		st.holds[ip]--
		return nil
	}
	delete(st.holds, ip)
	return s.mgr.Remove(ctx, ip)
}

// ErrAliasUnsupported is returned by an aliasManager that cannot operate in the
// current environment (e.g. the real lo0 manager without root). The proxy server
// surfaces it so callers fall back to the rootless rehearsal path in tests.
var ErrAliasUnsupported = errors.New("proxy: lo0 alias management unsupported (needs root)")

// lo0AliasManager is the production aliasManager: it shells out to ifconfig to
// add and remove /32 aliases on lo0. These are root-gated operations; in the
// real deployment they run inside the root netd daemon boundary. It is kept here
// (not in a cmd) so the integration test can drive it directly under sudo.
//
// Locking discipline: a single ifconfig invocation is atomic from our side, but
// concurrent Ensure/Remove of the same address could race the kernel's alias
// list, so all mutations serialize on mu. The set of addresses we have aliased
// is tracked so Remove of an unknown address is treated as already-gone.
type lo0AliasManager struct {
	iface string

	mu      sync.Mutex
	aliased map[netip.Addr]struct{}
}

// newLo0AliasManager returns an aliasManager bound to the loopback interface
// (lo0). It manages /32 host aliases; addresses are tracked so teardown is leak-
// free across churn.
func newLo0AliasManager() *lo0AliasManager {
	return &lo0AliasManager{iface: "lo0", aliased: make(map[netip.Addr]struct{})}
}

// Ensure adds ip as a /32 alias on lo0 if not already present. ifconfig alias is
// itself idempotent on Darwin (re-adding an existing alias returns success), and
// we additionally short-circuit on our tracked set to avoid the exec.
func (m *lo0AliasManager) Ensure(ctx context.Context, ip netip.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.aliased[ip]; ok {
		return nil
	}
	cidr := fmt.Sprintf("%s/32", ip.String())
	if err := m.run(ctx, "alias", cidr); err != nil {
		return fmt.Errorf("ifconfig %s alias %s: %w", m.iface, cidr, err)
	}
	m.aliased[ip] = struct{}{}
	return nil
}

// Remove deletes the lo0 alias for ip. It is idempotent: if we never aliased ip
// it returns nil, and ifconfig -alias of an absent address is tolerated so a
// crash-recovery teardown does not error.
func (m *lo0AliasManager) Remove(ctx context.Context, ip netip.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.aliased[ip]; !ok {
		// Best-effort delete in case a previous process left it; ignore failure
		// because the address being absent is exactly the success condition.
		_ = m.run(ctx, "-alias", ip.String())
		return nil
	}
	if err := m.run(ctx, "-alias", ip.String()); err != nil {
		return fmt.Errorf("ifconfig %s -alias %s: %w", m.iface, ip.String(), err)
	}
	delete(m.aliased, ip)
	return nil
}

// run invokes ifconfig with the given verb and argument against the interface.
func (m *lo0AliasManager) run(ctx context.Context, verb, arg string) error {
	cmd := exec.CommandContext(ctx, "ifconfig", m.iface, verb, arg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, string(out))
	}
	return nil
}
