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
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	netv1 "k3sm.io/apis/net/v1"
	"k3sm.io/darwin-net/pkg/netbind"
	"k3sm.io/darwin-net/pkg/netd/wire"
	"k3sm.io/darwin-net/pkg/podnet"
	"k3sm.io/darwin-net/pkg/tcpseg"
)

// dialTimeout bounds how long the proxy waits to connect to a chosen backend
// before giving up on that connection. Kept short because backends are local
// (loopback) or one mesh hop away.
const dialTimeout = 5 * time.Second

// udpFlowIdleTimeout reaps a UDP relay flow (a client 5-tuple bound to a
// connected upstream socket and its picked backend) after this much two-way
// silence, mirroring Linux conntrack-UDP (30s) and kube-proxy's userspace
// udpIdleTimeout. Kept distinct from the ClientIP sessionAffinity TTL
// (affinityDefaultTimeout, 3h), which outlives many idle gaps: affinity is
// TCP-only and lives in its own IP-keyed binding table (affinity.go), not in this
// 5-tuple flow map.
const udpFlowIdleTimeout = 30 * time.Second

// Proxy is the userspace Service proxy: it owns one listening socket per bound
// Service port (a ClusterIP:port on an lo0 alias, plus the NodePort listeners
// when set: *:NodePort by default, or one per WithNodePortAddresses address) and
// L4-load-balances accepted connections to the Ready backends in its
// RoutingTable.
//
// It yields ownership of infra VIPs registered via WithInfraVIPExemptions (the
// kube-dns VIP, which per-node resolver binds directly): for an exempt VIP the
// proxy creates no worker, no lo0 alias, and no listener, so it never contends
// with the per-node resolver for 10.43.0.10:53 (EADDRINUSE).
//
// Concurrency / locking discipline:
//   - Each ClusterIP:port (a PortKey) is reconciled by exactly one per-key worker
//     goroutine, fed by a per-key event channel. Serializing per VIP means a
//     Service event and an EndpointSlice event for the same port can never race
//     two owners onto one socket or close a live listener: the single worker
//     opens, updates, and closes that port's listener in order.
//   - workers (the map of per-key workers) is guarded by mu. worker() adds an
//     entry under mu when it spawns a worker; removeWorker deletes it under mu
//     when a worker exits on its own delete event (the only other mutator besides
//     shutdown(), which clears the whole map). Reconcile callers otherwise send on
//     a worker's channel without holding mu beyond the lookup.
//   - A worker that receives a delete event (nil port) tears its port down and
//     exits only if no later event is on its way to it: senders count themselves
//     in w.sent under mu, and removeWorker compares that count in the same
//     critical section that takes the worker out of the map. So no event is left
//     unread in a dead worker's channel, and a caller arriving after removal
//     spawns a fresh worker (see removeWorker for the race proof).
//   - The RoutingTable has its own internal lock and is shared read-only by the
//     accept paths and written by the workers.
type Proxy struct {
	// synced is what Synced reports. The Watcher driving this Proxy writes it
	// (see Watcher.Synced); it is false on a Proxy no Watcher has synced.
	synced atomic.Bool

	// now is the accept path's clock (affinity TTLs, the drop-Warn floor). It is
	// time.Now outside tests and is set before any connection is handled.
	now func() time.Time

	table  *RoutingTable
	alias  aliasManager
	binder binder
	log    *slog.Logger
	// dialer is the default-source backend dialer: it carries no LocalAddr, so the
	// kernel selects the source. It is built once in New and NEVER mutated — the
	// per-connection handle goroutines share it, so writing LocalAddr on it would
	// be a data race, and a race that silently applies one connection's source to
	// another connection's dial (see Proxy.dialerFor). Like meshDialer it is a
	// tcpseg.Dialer, so every backend connection has its TCP segment size clamped
	// to the mesh MSS before the splice sends a byte on it.
	dialer *tcpseg.Dialer
	// meshDialer is the mesh-source-bound sibling of dialer, built once by
	// WithMeshEgressSource on a multi-node mesh and nil on a single node. handle
	// selects between the two per connection via dialerFor; neither is mutated
	// after construction.
	meshDialer *tcpseg.Dialer
	// egress is the destination-scoped mesh-egress source decision — the node's
	// reserved mesh-egress /32 plus the cluster pod aggregate that scopes the bind
	// — shared read-only by the TCP dial path and by every per-VIP UDP relay (the
	// datagram path cannot reuse a *net.TCPAddr LocalAddr, so it builds a
	// *net.UDPAddr from the same decision). Its zero value binds nothing, which is
	// the single-node posture. Set once at construction; see egressScope.
	egress egressScope
	// nodeAddr is this node's own address (WithNodeAddress), copied into the
	// routing table by New for locality classification. Read-only after New.
	nodeAddr netip.Addr
	// exemptVIPs are infra VIPs owned by a node-local binder (per-node resolver on
	// the kube-dns VIP) rather than by the proxy: the proxy never aliases, binds,
	// or routes them. It is set once by WithInfraVIPExemptions and read-only
	// thereafter, so it needs no lock.
	exemptVIPs map[netip.Addr]struct{}
	// policy is the optional NetworkPolicy L4-subset verdict table,
	// consulted on the accept paths AFTER the backend pick. Nil (the default)
	// allows everything — PolicyTable.Allow is nil-receiver-safe, so the hooks are
	// unconditional. Set once by WithPolicyTable and read-only thereafter.
	policy *PolicyTable
	// udpBudget is the relay-global admission budget shared by every per-VIP UDP
	// relay: it caps concurrent upstream sockets across all relays (so they cannot
	// jointly exhaust the process fd table the co-resident control plane spends
	// from) and caps any one source IP's flows across all VIPs (the
	// per-source-global fair share). Constructed once in New (RLIMIT_NOFILE
	// -derived total, floored at MaxUDPFlows) or overridden by WithUDPFlowBudget;
	// read-only after construction, and a mutex-guarded leaf that mutates its own
	// state under its own lock and never calls back into a relay — no proxy lock
	// needed.
	udpBudget *udpBudget
	// vmnet is the node's vmnet segment (WithVMNetPrefix), the subnet its vm
	// guests' live lease addresses come from. Read-only after New, which resolves
	// it (falling back to the policy table's seed) before building relays.
	vmnet netip.Prefix
	// nodePortAddrs is the initial address set every NodePort listener binds
	// (WithNodePortAddresses). Empty, the default, binds the wildcard. New
	// copies it into np; it is not read after that.
	nodePortAddrs []netip.Addr
	// np is the NodePort address set in force and every open NodePort's
	// listeners, swappable as a whole (PrepareNodePortAddresses). Built by New;
	// it carries its own lock (see nodePortSet).
	np *nodePortSet
	// relays is the per-pod TCP relay manager on vm pods' published addresses
	// (podrelay.go). Built by New when there is a routing table to observe, nil
	// otherwise; Run drives it and shuts it down.
	relays *podRelays

	// listenUDP, listenNodePort, and dialBackend are the socket-opening calls the
	// accept and reconcile paths make that do not already go through binder. Each is
	// defaulted in New to exactly the call it replaces and is read-only thereafter;
	// only an unexported test option overrides them, so unit tests can run the
	// reconcile and splice paths without a real socket. They are never exported and
	// never a runtime-flippable knob.
	//
	// listenUDP binds the ClusterIP datagram socket on the specific VIP address (the
	// default is net.ListenUDP; binder is stream-only).
	listenUDP func(ap netip.AddrPort) (udpVIPConn, error)
	// listenNodePort binds one NodePort stream listener (the default is
	// net.Listen). It is not binder: a binder binds one specific alias address
	// through the netd helper, while a NodePort binds the IPv4 wildcard ":port" or,
	// under WithNodePortAddresses, each configured address "a.b.c.d:port", none of
	// which needs privilege (a NodePort is >=1024). Every NodePort bind is
	// IPv4-only ("tcp4", see nodePortNetwork).
	listenNodePort func(network, address string) (net.Listener, error)
	// dialBackend dials a backend through the dialer dialerFor selected (the default
	// is d.DialContext with a background context, the dialer's own Timeout bounding
	// the connect), so the default-vs-mesh-bound dialer choice stays observable. Its
	// parameter is a *tcpseg.Dialer, so no backend dial can bypass the segment clamp.
	dialBackend func(d *tcpseg.Dialer, network, address string) (net.Conn, error)

	mu      sync.Mutex
	workers map[PortKey]*portWorker
	// done is closed when the proxy is shutting down so workers stop accepting.
	done chan struct{}
}

// Option configures a Proxy.
type Option func(*Proxy)

// WithLogger sets the structured logger; the default is slog.Default.
func WithLogger(l *slog.Logger) Option {
	return func(p *Proxy) { p.log = l }
}

// WithUDPFlowBudget overrides the relay-global cap on concurrent UDP upstream
// sockets shared by every per-VIP UDP relay. The default is derived from
// RLIMIT_NOFILE (see New); the k3sm assembler — which alone sees the whole
// process fd table (the TCP proxy, kine, and the apiserver client all spend
// from it) — passes this to partition the relay subsystem's fd slice, since a
// leaf subsystem must not unilaterally claim a process-global resource. A
// non-positive max is ignored, so the RLIMIT-derived default stands.
func WithUDPFlowBudget(max int64) Option {
	return func(p *Proxy) {
		if max > 0 {
			p.udpBudget = newUDPBudget(max, udpPerSourceGlobalCap(max))
		}
	}
}

// WithMeshEgressSource sets the node's reserved mesh-egress /32
// (podnet.MeshEgressIP) as the source address for backend dials that leave over
// the wireguard mesh. It is REQUIRED on a multi-node mesh and MUST be left unset
// on a single node.
//
// # The contract (destination-scoped, not construction-wide)
//
// The bind is DESTINATION-SCOPED: it applies per dial, and only to a backend that
// is LocalityRemote (outside this node's own pod /24) at a destination inside the
// cluster pod aggregate — that is, a pod hosted on another node, the one case
// whose reply actually returns over the utun. Every other destination keeps the
// kernel's default source selection: a same-node (loopback) backend, a ClusterIP
// VIP splicing to a local backend, a node LAN address (a hostNetwork pod reports
// podIP == nodeIP), an upstream host, and any backend whose locality is unknown
// because no node podCIDR was configured. See egressScope for the predicate and
// why LocalityUnknown must fail to the kernel default rather than to a bind.
//
// That scoping is what makes this option safe to set on a node that also serves
// node-local traffic — the control-plane node's own proxy, ingress and svclb
// included. It replaces an earlier construction-time contract that bound the
// source for EVERY dial, which is why setting a mesh-egress source used to break
// all backend dials that were not cross-node pod dials.
//
// Mechanically: wireguard admits an inbound packet only when its source falls
// inside some peer's AllowedIPs (= the sending node's pod /24), so a cross-node
// dial must egress from this node's mesh-egress address (inside this node's
// podCIDR by construction) or the peer drops the reply — a one-way blackhole. The
// option builds a second, immutable mesh-bound dialer rather than mutating the
// shared one; both TCP and the UDP relay apply the same per-dial decision. When
// src is the zero Addr nothing is bound anywhere (the single-node path, where no
// utun exists to bind to).
//
// The aggregate that scopes the bind defaults to podnet.ClusterPodCIDR; override
// it with WithClusterPodCIDR when the cluster runs a non-default pod CIDR.
func WithMeshEgressSource(src netip.Addr) Option {
	return func(p *Proxy) {
		// The scope is shared with every UDP relay (a *net.TCPAddr LocalAddr cannot
		// dial "udp", so the datagram path re-derives its own *net.UDPAddr from the
		// same decision); the zero Addr stays invalid and binds nothing.
		p.egress.src = src
		if src.IsValid() {
			p.meshDialer = &tcpseg.Dialer{Timeout: dialTimeout, LocalAddr: &net.TCPAddr{IP: src.AsSlice()}}
		}
	}
}

// WithClusterPodCIDR sets the cluster pod aggregate that scopes the mesh-egress
// source bind: a backend dial binds the mesh source only when its destination
// falls inside this prefix (and the backend is outside this node's own /24). It
// defaults to podnet.ClusterPodCIDR (100.64.0.0/10), so only a cluster running a
// non-default pod CIDR needs it — and such a cluster MUST pass it, or every
// cross-node dial silently reverts to the kernel default source and is blackholed
// by the peer's AllowedIPs check.
//
// An invalid prefix is ignored, leaving the default in place. Mirrors the
// netd.Config.ClusterAggregate default.
func WithClusterPodCIDR(cidr netip.Prefix) Option {
	return func(p *Proxy) {
		if cidr.IsValid() {
			p.egress.clusterCIDR = cidr.Masked()
		}
	}
}

// WithNodeAddress sets this node's own address (its InternalIP). A backend at it
// is classified LocalityNode: dialed with the default-source dialer over the
// loopback path, and counted as node-local for internalTrafficPolicy: Local. It is
// what lets a hostNetwork endpoint (podIP == nodeIP, e.g. the ServiceLB-shaped
// ingress bound on every interface) be classified as on this node. Another node's
// address needs no option: any endpoint outside the cluster pod aggregate
// (WithClusterPodCIDR) and outside 127.0.0.0/8 is LocalityNodeRouted. An invalid
// Addr (the default) leaves this node's address unclassified.
func WithNodeAddress(addr netip.Addr) Option {
	return func(p *Proxy) { p.nodeAddr = addr.Unmap() }
}

// WithNodePortAddresses sets the addresses every NodePort listener binds, in
// place of the wildcard: the kube-proxy --nodeport-addresses analog. The
// caller resolves them (ResolveNodePortAddresses); they hold until a later
// PrepareNodePortAddresses swaps them. Each NodePort binds every address in the set or none:
// a failed bind closes the ones already open and the port is retried as a
// whole. No addresses (the default) keeps the wildcard ":port", so every
// interface answers. Invalid addresses are dropped.
func WithNodePortAddresses(addrs ...netip.Addr) Option {
	return func(p *Proxy) {
		p.nodePortAddrs = nil
		for _, a := range addrs {
			if a.IsValid() {
				p.nodePortAddrs = append(p.nodePortAddrs, a.Unmap())
			}
		}
	}
}

// WithInfraVIPExemptions marks one or more infra VIPs as owned by a node-local
// binder rather than the Service proxy, so the proxy never takes ownership of
// them: no lo0 alias, no listening socket, no routing-table entry.
//
// It is the fix for the per-node resolver collision. k3sm runs a per-node
// resolver (the in-process k3sm/pkg/netserve resolver) on every node bound
// directly to the kube-dns VIP (10.43.0.10) for 53/TCP and 53/UDP, so cluster DNS
// is always answered node-locally over loopback and never
// steered over the wireguard mesh (which carries only pod /24s — a mesh-steered
// DNS VIP would blackhole). Without this exemption the proxy's kube-dns Service
// reconcile would try to bind 10.43.0.10:53 and fail with EADDRINUSE — for TCP and,
// since the ClusterIP UDP datagram relay was built, for 53/UDP too (it no longer
// dodges the collision by opening no datagram socket). The exemption is keyed on the
// VIP address, so it covers every port and protocol on that VIP, and that
// address-keyed seam is what keeps cluster DNS node-local while a legitimate USER
// UDP Service on a different (non-exempt) VIP is still claimed and relayed.
//
// The node-local kubernetes (10.43.0.1) endpoint uses the same step-aside
// mechanism, but its endpoint rewrite is k3sm-owned; darwin-net
// supplies the DNS-VIP default (pkg/dns.DefaultDNSVIP) and this exemption seam.
func WithInfraVIPExemptions(vips ...netip.Addr) Option {
	return func(p *Proxy) {
		for _, v := range vips {
			if v.IsValid() {
				p.exemptVIPs[v] = struct{}{}
			}
		}
	}
}

// WithVMNetPrefix sets the vmnet segment this node's vm-RuntimeClass guests are
// attached to (the guest NAT subnet, e.g. 192.168.64.0/24). The per-pod relay on a
// vm pod's published address (podrelay.go) relays only to a live address inside it
// and refuses a client from inside it. Unset, the proxy uses the segment the policy
// table was seeded with (NewPolicyTableVMNet), so a node assembles that decision
// once; with neither, the node relays to no vm pod. An invalid prefix is ignored.
func WithVMNetPrefix(prefix netip.Prefix) Option {
	return func(p *Proxy) {
		if prefix.IsValid() {
			p.vmnet = prefix.Masked()
		}
	}
}

// WithPolicyTable wires the NetworkPolicy L4-subset verdict table: the
// accept paths consult it per (source, PICKED backend pod IP, backend port) —
// TCP in handle after the pick, UDP at relay flow admission — and refuse a denied
// connection/flow. Unset (nil) the proxy is policy-free: everything is allowed.
// The k3sm assembler constructs the table (NewPolicyTable with the node's
// always-allow seeds) and feeds it from a PolicyWatcher.
func WithPolicyTable(t *PolicyTable) Option {
	return func(p *Proxy) { p.policy = t }
}

// WithNetdHelper routes both privileged proxy operations — the lo0 VIP alias and
// the privileged-port (<1024) ClusterIP bind — through the root netd daemon at
// socketPath (empty uses the default socket), so the Service proxy runs
// unprivileged. It is the one construction-time selection wiring both seams to the
// helper; the direct ifconfig/net.Listen path remains the default for an explicit
// run-as-root mode. The NodePort listeners are always bound directly (a NodePort
// is >=1024 and needs no privilege).
func WithNetdHelper(socketPath string) Option {
	return func(p *Proxy) {
		c := wire.NewClient(socketPath)
		p.alias = &netdAliasManager{client: c}
		p.binder = &netdBinder{netd: &netbind.Netd{Client: c}}
	}
}

// New constructs a Proxy steering to the backends in table. By default it uses
// the root-gated lo0 alias manager; pass options to override (e.g. a logger).
//
// The relay-global UDP fd budget defaults to half the process's enforced soft fd
// limit (the smaller of RLIMIT_NOFILE.Cur and kern.maxfilesperproc), floored at MaxUDPFlows so a low launchd soft limit
// never regresses a single VIP below its per-VIP capacity; WithUDPFlowBudget
// lets the k3sm assembler size the relay subsystem's fd slice against the whole
// process (the TCP proxy + control plane spend from the same table).
func New(table *RoutingTable, opts ...Option) *Proxy {
	maxTotal := defaultUDPFlowBudget()
	p := &Proxy{
		table:      table,
		alias:      newLo0AliasManager(),
		binder:     directBinder{},
		log:        slog.Default(),
		dialer:     &tcpseg.Dialer{Timeout: dialTimeout},
		egress:     egressScope{clusterCIDR: podnet.ClusterPodCIDR},
		exemptVIPs: make(map[netip.Addr]struct{}),
		udpBudget:  newUDPBudget(maxTotal, udpPerSourceGlobalCap(maxTotal)),
		workers:    make(map[PortKey]*portWorker),
		done:       make(chan struct{}),

		listenUDP:      listenUDPVIP,
		listenNodePort: net.Listen,
		dialBackend:    dialWith,
		now:            time.Now,
	}
	for _, o := range opts {
		o(p)
	}
	// The ports of one Service share their VIP's alias (see sharedAliases).
	p.alias = newSharedAliases(p.alias)
	p.np = newNodePortSet(p.nodePortAddrs, func(network, address string) (net.Listener, error) {
		ln, err := p.listenNodePort(network, address)
		if err != nil {
			return nil, err
		}
		return newRetryListener(ln, p.logger(), p.now), nil
	})
	// An option cannot leave the aggregate invalid (WithClusterPodCIDR ignores an
	// invalid prefix), but a zero-value Proxy assembled another way could: restore
	// the default so the scoping predicate never degrades to "never bind" silently
	// on a mesh node.
	if !p.egress.clusterCIDR.IsValid() {
		p.egress.clusterCIDR = podnet.ClusterPodCIDR
	}
	// Propagate the (possibly WithLogger-overridden) logger to the routing table so
	// its fail-open Warn (internalTrafficPolicy: Local under an unknown podCIDR)
	// shares the proxy's sink. Set before Run starts any worker, so Pick's read of
	// table.log is safe under the goroutine-start happens-before.
	if p.table != nil {
		p.table.log = p.log
		// The node-address classification inputs ride the same pre-Run
		// happens-before: this node's address and the cluster pod aggregate.
		p.table.nodeAddr = p.nodeAddr
		p.table.clusterCIDR = p.egress.clusterCIDR
	}
	// Same propagation for the policy table's two throttled data-path signals (the
	// unknown-source fail-open Warn and the deny Info); its logger() accessor
	// nil-guards a WithLogger(nil) override, like the routing table's.
	if p.policy != nil {
		p.policy.log = p.log
	}
	// The vm pod relay observes the routing table's generations. The segment is
	// the explicit WithVMNetPrefix or, failing that, the policy table's seed —
	// the same segment, decided once by the assembler.
	if !p.vmnet.IsValid() && p.policy != nil {
		p.vmnet = p.policy.vmnet
	}
	if p.table != nil {
		p.relays = newPodRelays(p, p.vmnet)
		p.table.setObserver(p.relays.observe)
	}
	return p
}

// listenUDPVIP is the production ClusterIP datagram bind: net.ListenUDP on the
// specific VIP address, IPv4-only for an IPv4 VIP (netbind.Family). A failed
// bind returns a nil interface, never a typed-nil *net.UDPConn boxed in one.
func listenUDPVIP(ap netip.AddrPort) (udpVIPConn, error) {
	return listenUDPVIPWith(net.ListenUDP, ap)
}

// listenUDPVIPWith is listenUDPVIP over the bind call listen (net.ListenUDP in
// production), the seam the unit test fakes to read the network it is given.
func listenUDPVIPWith(listen func(network string, laddr *net.UDPAddr) (*net.UDPConn, error), ap netip.AddrPort) (udpVIPConn, error) {
	c, err := listen(netbind.Family("udp", ap.Addr()), net.UDPAddrFromAddrPort(ap))
	if err != nil {
		return nil, err
	}
	return c, nil
}

// defaultUDPFlowBudget is the relay-global UDP upstream-socket budget when the
// assembler sets none (WithUDPFlowBudget). It is half the process's usable fd
// limit, leaving the other half for the TCP proxy, the listeners, and the
// co-resident control plane, but floored at MaxUDPFlows so a low limit never
// regresses a single VIP's capacity below its per-VIP bound. The usable limit is
// the smaller of the enforced soft RLIMIT_NOFILE (Cur, not Max, which may be
// unlimited) and kern.maxfilesperproc.
//
// The kernel caps fd allocation at kern.maxfilesperproc regardless of the
// rlimit, so a launchd soft limit above it overstates what the process can
// open (verified 2026-09-26: 10240 on an 8 GB Mac granted a 131072 soft limit,
// EMFILE at exactly 10240 opens). A sysctl error falls back to the rlimit alone;
// a Getrlimit error falls back to the floor.
//
// The reservation only leaves real headroom for the co-resident control plane when
// the usable limit is above 2*MaxUDPFlows (the launchd plist NumberOfFiles and the
// host's kern.maxfilesperproc) or the k3sm assembler passes WithUDPFlowBudget; below
// that the floor dominates and the budget bounds only a single VIP.
func defaultUDPFlowBudget() int64 {
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err != nil {
		return MaxUDPFlows
	}
	perProc, err := maxFilesPerProc()
	if err != nil {
		perProc = 0
	}
	return UDPFlowBudgetFor(rl.Cur, perProc)
}

// UDPFlowBudgetFor is the relay-global UDP flow budget rule: half of
// min(rlimitCur, maxFilesPerProc), floored at MaxUDPFlows, where rlimitCur is the
// soft RLIMIT_NOFILE and maxFilesPerProc is kern.maxfilesperproc (zero means
// unknown and is ignored). defaultUDPFlowBudget applies it to the live values; it
// is pure so a consumer sizing those limits can evaluate the same rule.
func UDPFlowBudgetFor(rlimitCur, maxFilesPerProc uint64) int64 {
	usable := rlimitCur
	if maxFilesPerProc != 0 {
		usable = min(usable, maxFilesPerProc)
	}
	return max(int64(MaxUDPFlows), int64(usable)/2)
}

// portWorker owns one ClusterIP:port. It is the single goroutine that may open
// that port's listeners or close them on purpose, guaranteeing per-VIP
// serialization; an accept loop closes its own listener when the socket breaks,
// and the worker then reopens it. Events (Service add/update/delete; EndpointSlice
// changes for the port) arrive on ch and are applied in order.
type portWorker struct {
	key  PortKey
	ch   chan portEvent
	stop chan struct{}
	done chan struct{}
	// sent counts the events callers have committed to send on ch, each counted
	// before its send. Guarded by Proxy.mu.
	sent uint64
	// nodePort is the nodePort the last applied event asked for, 0 for none. Only
	// the worker's goroutine writes it; Proxy.nodePorts reads it.
	nodePort atomic.Int32
}

// portEvent is a desired-state update for one ClusterIP:port delivered to its
// worker. A nil port means the port (or its Service) was deleted and the worker
// should tear its listeners down. policy is the Service's internalTrafficPolicy and
// affinity its ClientIP session-affinity config; both are applied to the routing
// table atomically with endpoints so a pick never observes a stale (policy,
// affinity, backends) pairing.
type portEvent struct {
	// barrier, when non-nil, marks a flush: the worker closes it once every event
	// queued before it has been applied, and the event carries nothing else.
	barrier   chan struct{}
	port      *netv1.ServicePort
	svc       serviceRef
	policy    trafficPolicy
	affinity  affinityConfig
	endpoints []netv1.Endpoint
	source    endpointSource
}

// openRetryInitial and openRetryMax bound the exponential backoff runWorker uses to
// re-attempt a failed listener open. A failure is routinely transient (ifconfig/netd
// under a bounded context on a loaded host, or a lost bind race), and nothing else
// re-attempts it: the Service and EndpointSlice informers are independent,
// Watcher.onSlice drops a slice whose Service isn't yet in the Service store, and
// both factories run with resync 0 — so a next portEvent is not guaranteed. Without
// this retry, the first transient failure leaves the Service's sockets unbound for
// the process's lifetime.
const (
	openRetryInitial = 250 * time.Millisecond
	openRetryMax     = 30 * time.Second
)

// affinitySweepInterval is how often the Proxy evicts idle ClientIP session-affinity
// bindings from the routing table. It is a coarse backstop: PickSticky already
// re-validates and TTL-checks a binding inline on every connection, so the sweep only
// reclaims bindings of clients that have gone completely silent (and never redialed).
const affinitySweepInterval = 60 * time.Second

// Run starts the proxy's worker supervision loop, the ClientIP affinity idle
// sweeper and the vm pod relay reconciler, and blocks until ctx is cancelled, at
// which point it stops every worker (closing all listeners and removing every lo0
// alias it created), joins the sweeper, closes every vm pod relay and joins its
// goroutines, and returns. Run is the single owner of the workers map mutation
// lifecycle and of the affinity sweeper and relay goroutines.
func (p *Proxy) Run(ctx context.Context) error {
	sweeperDone := make(chan struct{})
	go func() {
		defer close(sweeperDone)
		if p.table != nil {
			p.sweepAffinity(ctx)
		}
	}()
	relaysDone := make(chan struct{})
	go func() {
		defer close(relaysDone)
		if p.relays != nil {
			p.relays.run(ctx)
		}
	}()
	<-ctx.Done()
	p.shutdown()
	<-sweeperDone
	<-relaysDone
	if p.relays != nil {
		p.relays.shutdown()
	}
	return ctx.Err()
}

// sweepAffinity is the single owner of the routing table's ClientIP affinity idle
// GC: every affinitySweepInterval it calls RoutingTable.SweepExpired(now). The table
// itself is clock-injected and goroutine-free (SweepExpired is pure), so this
// proxy-owned ticker is where the TTL's lifetime lives. It returns when ctx is
// cancelled; Run joins it after shutdown so it never outlives the Proxy.
func (p *Proxy) sweepAffinity(ctx context.Context) {
	ticker := time.NewTicker(affinitySweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			p.table.SweepExpired(now)
		}
	}
}

// shutdown stops all workers and waits for them to release their sockets.
func (p *Proxy) shutdown() {
	p.mu.Lock()
	close(p.done)
	ws := make([]*portWorker, 0, len(p.workers))
	for _, w := range p.workers {
		ws = append(ws, w)
	}
	p.workers = make(map[PortKey]*portWorker)
	p.mu.Unlock()

	for _, w := range ws {
		close(w.stop)
	}
	for _, w := range ws {
		<-w.done
	}
}

// Reconcile delivers the desired state for one Service port to its dedicated
// worker under the default internalTrafficPolicy: Cluster (round-robin over all
// backends). It is ReconcilePolicy with trafficCluster; the production watch path
// calls reconcileServicePort to carry a Service's actual policy.
//
// Reconcile is safe for concurrent callers (the informer event handlers).
func (p *Proxy) Reconcile(clusterIP string, port *netv1.ServicePort, endpoints []netv1.Endpoint) error {
	return p.ReconcilePolicy(clusterIP, port, trafficCluster, affinityConfig{}, endpoints)
}

// ReconcilePolicy delivers the desired state for one Service port — including its
// internalTrafficPolicy and ClientIP session-affinity config — to its dedicated
// worker, creating the worker on first sight. Passing port == nil signals deletion.
// Because every event for a given ClusterIP:port routes to the same worker channel,
// Service and EndpointSlice updates for that port are applied in a single serialized
// stream — no two goroutines ever touch one listener, and (policy, affinity,
// endpoints) reach the routing table together.
//
// ReconcilePolicy is safe for concurrent callers (the informer event handlers).
// It records no owning Service name; the Watcher reconciles through
// reconcileServicePort, which does.
func (p *Proxy) ReconcilePolicy(clusterIP string, port *netv1.ServicePort, policy trafficPolicy, affinity affinityConfig, endpoints []netv1.Endpoint) error {
	return p.reconcileServicePort(serviceRef{}, clusterIP, port, policy, affinity, endpoints, endpointsFromSlices)
}

// reconcileServicePort is ReconcilePolicy carrying the owning Service's name to
// the routing table, where the dropped-connection Warn and VIPStates report it,
// and the endpoints' source, which admitEndpoint decides on.
func (p *Proxy) reconcileServicePort(svc serviceRef, clusterIP string, port *netv1.ServicePort, policy trafficPolicy, affinity affinityConfig, endpoints []netv1.Endpoint, src endpointSource) error {
	if port == nil {
		return errors.New("proxy: reconcile requires a port (use ReconcileDelete to remove)")
	}
	// Validate the clusterIP early so a malformed VIP fails fast at the caller
	// rather than later in the worker's openListener.
	addr, err := netip.ParseAddr(clusterIP)
	if err != nil {
		return fmt.Errorf("proxy: parse clusterIP %q: %w", clusterIP, err)
	}
	key := PortKey{ClusterIP: clusterIP, Port: port.Port, Protocol: defaultProto(port.Protocol)}
	if p.isExemptVIP(addr) {
		// A node-local binder owns this VIP (see WithInfraVIPExemptions) — step
		// aside entirely, no worker/alias/listener/routing entry.
		p.log.Debug("infra VIP exempt from proxy ownership (node-local binder owns it)", "vip", key.String())
		return nil
	}
	w := p.worker(key) // counts the send below in w.sent
	if w == nil {
		return errors.New("proxy: shutting down")
	}
	select {
	case w.ch <- portEvent{port: port, svc: svc, policy: policy, affinity: affinity, endpoints: endpoints, source: src}:
		return nil
	case <-w.stop:
		return errors.New("proxy: worker stopped")
	}
}

// Synced reports whether the routing table has been built from synced informers:
// it mirrors Watcher.Synced for the Watcher driving this Proxy (one Watcher per
// Proxy), and is false when none has synced it. It never blocks.
func (p *Proxy) Synced() bool {
	return p.synced.Load()
}

// barrier blocks until every port worker has applied every event delivered to it
// before the call, or ctx is done. Each worker's channel is FIFO, so a barrier
// event closed by the worker proves everything queued ahead of it reached the
// routing table. A worker that stops meanwhile has nothing left to apply.
func (p *Proxy) barrier(ctx context.Context) error {
	p.mu.Lock()
	ws := make([]*portWorker, 0, len(p.workers))
	for _, w := range p.workers {
		ws = append(ws, w)
	}
	p.mu.Unlock()
	for _, w := range ws {
		done := make(chan struct{})
		p.mu.Lock()
		w.sent++
		p.mu.Unlock()
		select {
		case w.ch <- portEvent{barrier: done}:
		case <-w.stop:
			continue
		case <-ctx.Done():
			// Never sent: take the count back, or the worker would wait for it.
			p.mu.Lock()
			w.sent--
			p.mu.Unlock()
			return ctx.Err()
		}
		select {
		case <-done:
		case <-w.stop:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// nodePorts returns the nodePort of every port that has a worker, 0 for a port
// without one: the value its last applied event asked for. A listener that cannot
// be bound yet counts as served, because its worker already retries it and
// delivering the same value again would not help.
func (p *Proxy) nodePorts() map[PortKey]int32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[PortKey]int32, len(p.workers))
	for key, w := range p.workers {
		out[key] = w.nodePort.Load()
	}
	return out
}

// servedNodePort returns the nodePort the proxy serves for port, 0 for none: a UDP
// port has no NodePort listener whatever it asks for (see openListener).
func servedNodePort(port *netv1.ServicePort) int32 {
	if port.Protocol == netv1.ProtocolUDP {
		return 0
	}
	return port.NodePort
}

// ReconcileDelete tells the worker for clusterIP:port/proto to tear down its
// listeners and exit.
func (p *Proxy) ReconcileDelete(key PortKey) {
	p.mu.Lock()
	w := p.workers[key]
	if w != nil {
		w.sent++
	}
	p.mu.Unlock()
	if w == nil {
		return
	}
	select {
	case w.ch <- portEvent{port: nil}:
	case <-w.stop:
	}
}

// worker returns the worker for key, starting it if necessary, and counts one
// event in its sent: the caller must go on to send exactly one. It returns nil if
// the proxy is shutting down.
func (p *Proxy) worker(key PortKey) *portWorker {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.done:
		return nil
	default:
	}
	if w, ok := p.workers[key]; ok {
		w.sent++
		return w
	}
	w := &portWorker{
		key:  key,
		ch:   make(chan portEvent, 16),
		stop: make(chan struct{}),
		done: make(chan struct{}),
		sent: 1,
	}
	p.workers[key] = w
	go p.runWorker(w)
	return w
}

// removeWorker takes w out of the workers map and closes w.stop, unless an event
// w has not received yet is on its way, and reports whether w must exit. received
// is how many events w has read from its channel.
//
// The comparison, the delete and the close decision share the p.mu critical
// section that guards every sender's lookup and shutdown(), which makes this
// race-free two ways:
//
//   - Against a sender: a caller either found w in the map first, and is then
//     counted in w.sent, so w stays alive to read its event; or it looks after
//     the delete and spawns a fresh worker. Without the count, an event sent
//     between the delete event and this call (a port removed and added back)
//     would sit unread in the dead worker's buffered channel and be lost.
//   - Against shutdown(): shutdown() clears the whole map under p.mu, then
//     closes w.stop for every worker it captured, outside the lock. Whichever
//     critical section runs first empties the map for the other, so exactly
//     one of the two closes w.stop — skipping the close on a failed
//     compare-and-delete is what prevents a double-close panic on the race.
//
// Called only from runWorker, for a worker whose port is torn down; on true the
// worker returns.
func (p *Proxy) removeWorker(w *portWorker, received uint64) bool {
	p.mu.Lock()
	removed := p.workers[w.key] == w
	if removed && w.sent != received {
		p.mu.Unlock()
		return false
	}
	if removed {
		delete(p.workers, w.key)
	}
	p.mu.Unlock()
	if removed {
		close(w.stop)
	}
	return true
}

// runWorker is the per-VIP serialized reconcile loop. It is the only goroutine
// permitted to open key's listeners or to close them on purpose.
//
// An accept loop whose socket breaks closes it and tells this loop (see
// listener.failed and nodePortGroup.broken), which reopens that socket through the
// same retry timer, after a reopenBackoff delay of its own. The port's other
// sockets stay open, the NodePort's other addresses included.
//
// The nodePort is not part of key, so this loop is also what notices that it
// changed: the old NodePort listeners are closed and the new ones opened, while
// the ClusterIP listener stays as it is.
//
// A failed open is retried here on its own timer (openRetryInitial..openRetryMax),
// not left to the next informer event: an event may never come, and a Service whose
// sockets are unbound serves nothing. The retry re-uses the last desired port, so it
// converges on the current desired state; an event arriving mid-backoff supersedes it,
// and on purpose opens what is missing at once, a broken socket included, without
// waiting out the delay: the event may be the change that makes the bind work, and
// the delay only has to keep a socket that breaks by itself from spinning.
func (p *Proxy) runWorker(w *portWorker) {
	defer close(w.done)
	var ln *listener
	defer func() {
		if ln != nil {
			ln.Close()
		}
	}()

	// pending is the desired port whose listeners are not all open yet; retry fires
	// the next re-attempt for it. Both are cleared as soon as an open succeeds.
	var pending *netv1.ServicePort
	backoff := openRetryInitial
	// desired is the port the last event asked for, nil after a delete.
	var desired *netv1.ServicePort
	// reopens spaces the reopening of each socket that broke, keyed by NodePort bind
	// address, or "" for the ClusterIP socket.
	reopens := make(map[string]*reopenBackoff)
	// received counts the events read from w.ch; deleted is true while the last
	// desired state was a delete, so the worker owns no socket and should exit.
	var received uint64
	deleted := false
	retry := time.NewTimer(openRetryInitial)
	retry.Stop() // armed only after a failed open (Go 1.23+ Stop admits no stale fire)
	defer retry.Stop()
	// due is when retry fires, zero while it is stopped. arm never moves it later,
	// so one socket's delay cannot push out another's.
	var due time.Time
	arm := func(d time.Duration) {
		if at := p.now().Add(d); due.IsZero() || at.Before(due) {
			due = at
			retry.Reset(d)
		}
	}
	disarm := func() {
		due = time.Time{}
		retry.Stop()
	}

	// open brings the listeners to port's desired state, arming the retry timer on
	// failure; it does nothing when they are there already. It is called only from
	// this goroutine, so it may close over ln/pending/backoff.
	open := func(port *netv1.ServicePort) {
		disarm() // everything missing is tried now
		var err error
		if ln == nil {
			ln, err = p.openListener(w.key, port) // nil on error
		} else {
			err = p.syncListener(ln, port)
		}
		if err != nil {
			p.log.Error("open service listener; retrying", "vip", w.key.String(), "retry-in", backoff, "err", err)
			pending = port
			arm(backoff)
			backoff = min(2*backoff, openRetryMax)
			return
		}
		pending = nil
		backoff = openRetryInitial
	}
	reopenLater := func(socket string) {
		b := reopens[socket]
		if b == nil {
			b = new(reopenBackoff)
			reopens[socket] = b
		}
		pending = desired
		arm(b.next(p.now()))
	}

	for {
		// Both stay nil, so never ready, without the listeners they report on.
		var failed <-chan struct{}
		var nodePortBroken <-chan string
		if ln != nil {
			failed = ln.failed
			if ln.nodePorts != nil {
				nodePortBroken = ln.nodePorts.broken
			}
		}
		select {
		case <-w.stop:
			return
		case <-failed:
			ln.closeClusterIP()
			reopenLater("")
		case addr := <-nodePortBroken:
			ln.nodePortDown = true
			reopenLater(addr)
		case <-retry.C:
			if pending != nil {
				open(pending)
			}
		case ev := <-w.ch:
			received++
			if ev.barrier != nil {
				close(ev.barrier)
				if deleted && p.removeWorker(w, received) {
					return
				}
				continue
			}
			if ev.port == nil {
				if ln != nil {
					ln.Close()
					ln = nil
				}
				pending, desired = nil, nil
				disarm()
				clear(reopens)
				backoff = openRetryInitial
				p.table.Delete(w.key)
				w.nodePort.Store(0)
				deleted = true
				if p.removeWorker(w, received) {
					return
				}
				continue // a later event is on its way: serve it
			}
			deleted = false
			desired = ev.port
			p.table.installEndpoints(w.key, ev.svc, ev.endpoints, ev.policy, ev.affinity, ev.source)
			w.nodePort.Store(servedNodePort(ev.port))
			open(ev.port)
		}
	}
}

// openListener binds the sockets for one Service port, all or nothing. It ensures
// the lo0 alias exists first, and the listener holds it until Close.
//
// NodePort semantics (TCP): the NodePort listeners load-balance to all Ready
// backends via PickStickyCluster — externalTrafficPolicy: Cluster.
// internalTrafficPolicy:Local is ignored on this path (KEP-2086: iTP governs the
// ClusterIP path only). externalTrafficPolicy: Local is also not honored: the
// userspace splice opens a fresh backend connection, so the backend never sees
// the client's real source IP — the precondition Local relies on — so an
// eTP:Local Service gets Cluster behavior on its NodePort (documented divergence).
func (p *Proxy) openListener(key PortKey, port *netv1.ServicePort) (*listener, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()

	ip, err := netip.ParseAddr(key.ClusterIP)
	if err != nil {
		return nil, fmt.Errorf("parse clusterIP %q: %w", key.ClusterIP, err)
	}
	if err := p.alias.Ensure(ctx, ip); err != nil {
		return nil, fmt.Errorf("ensure lo0 alias %s: %w", ip, err)
	}
	l := &listener{key: key, alias: p.alias, aliasIP: ip, log: p.log, failed: make(chan struct{}, 1)}
	if err := p.bindClusterIP(ctx, l, port); err != nil {
		_ = p.alias.Remove(ctx, ip)
		return nil, err
	}
	if err := p.syncNodePort(l, port); err != nil {
		l.closeClusterIP()
		_ = p.alias.Remove(ctx, ip)
		return nil, err
	}
	return l, nil
}

// syncListener brings an open l to port's desired state: it reopens the ClusterIP
// socket if that broke, and syncs the NodePort listeners whether or not that
// worked. Only l's worker may call it.
func (p *Proxy) syncListener(l *listener, port *netv1.ServicePort) error {
	var err error
	if l.clusterIP == nil && l.udp == nil {
		err = p.reopenClusterIP(l, port)
	}
	return errors.Join(err, p.syncNodePort(l, port))
}

// reopenClusterIP binds l's ClusterIP socket again. It ensures the alias once more
// first. That restores an alias removed behind the proxy's back only with the netd
// manager; the direct manager answers from its own record and returns early, so the
// bind then fails and is retried. l still has its own hold on the alias, so
// releasing the second one never removes the address, which connections accepted
// earlier still use.
func (p *Proxy) reopenClusterIP(l *listener, port *netv1.ServicePort) error {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	if err := p.alias.Ensure(ctx, l.aliasIP); err != nil {
		return fmt.Errorf("ensure lo0 alias %s: %w", l.aliasIP, err)
	}
	defer func() { _ = p.alias.Remove(ctx, l.aliasIP) }()
	return p.bindClusterIP(ctx, l, port)
}

// bindClusterIP binds l's ClusterIP socket and starts serving it. For TCP it opens
// the stream listener on the specific lo0 alias address (net.Listen on
// clusterIP:port, never :port, so the bound source identity is the VIP); the
// NodePort listeners are syncNodePort's. For UDP it opens the datagram relay (see
// the UDP branch below and udprelay.go); UDP NodePort is deferred. The lo0 alias
// must exist. On an error l is unchanged.
func (p *Proxy) bindClusterIP(ctx context.Context, l *listener, port *netv1.ServicePort) error {
	key, ip := l.key, l.aliasIP
	if key.Protocol == netv1.ProtocolUDP {
		// ClusterIP UDP: bind the specific alias-address datagram socket (mirroring
		// the TCP specific-bind below) and run the connectionless relay — a dispatcher
		// reads the VIP socket, picks a backend once per client flow, opens a
		// connected upstream socket, relays both ways, and idle-GCs the flow (see
		// udprelay.go); the socket stays pinned to that backend, no conntrack-style
		// flush. Binds directly via net.ListenUDP, not through p.binder (that seam
		// is stream-only), so a privileged (<1024) VIP without root gets an honest
		// EACCES; the netd datagram path is deferred. NodePort UDP is deferred too: a
		// wildcard reply re-selects its source on a multi-homed node (wrong src IP,
		// client drops it), needing IP_RECVDSTADDR/IP_SENDSRCADDR (out of scope).
		clusterAP := netip.AddrPortFrom(ip, uint16(port.Port))
		pc, err := p.listenUDP(clusterAP)
		if err != nil {
			return fmt.Errorf("listen udp clusterIP %s: %w", clusterAP, err)
		}
		relay := newUDPRelay(pc, key, p.table, p.egress, udpFlowIdleTimeout, maxUDPFlowsPerSource, p.udpBudget, p.log)
		// NetworkPolicy L4 subset: the relay consults the shared verdict
		// table at flow admission (upstreamFor, after its once-per-flow Pick). Set
		// before start so the dispatcher's read is covered by the goroutine-start
		// happens-before; nil means policy-free.
		relay.policy = p.policy
		relay.now = p.now
		relay.onBroken = func() { signal(l.failed) }
		relay.start()
		l.udp = relay
		if port.NodePort != 0 {
			p.log.Info("udp nodePort deferred (wildcard datagram reply re-selects source IP on a multi-homed node); clusterIP relay built", "vip", key.String())
		}
		return nil
	}

	// ClusterIP listener: bind the SPECIFIC alias address, not the wildcard, so
	// loopback stamps the VIP as the source identity. The binder is direct by
	// default; under WithNetdHelper a privileged (<1024) VIP port is bound by the
	// root daemon and the socket is passed back over SCM_RIGHTS.
	clusterAP := netip.AddrPortFrom(ip, uint16(port.Port))
	rawCL, err := p.binder.Listen(ctx, netbind.Family("tcp", ip), clusterAP)
	if err != nil {
		return fmt.Errorf("listen clusterIP %s: %w", clusterAP, err)
	}
	// The proxy's replies to a client pod ride the accepted connection, which was
	// negotiated over lo0 like the backend side: clamp its segment size too.
	cl := tcpseg.WrapListener(newRetryListener(rawCL, p.logger(), p.now))
	l.clusterIP = cl
	go func() {
		if p.serve(cl, key, internalListener) {
			signal(l.failed)
		}
	}()
	return nil
}

// syncNodePort makes l's NodePort listeners the ones port asks for. When the
// nodePort differs from the open one it closes the old listeners first, so a
// withdrawn NodePort is gone even if the new one cannot be bound yet; connections
// they accepted keep running. When it is the same and an address of it broke, only
// the missing addresses are bound again (see nodePortGroup.reopen). On an error l
// has no NodePort listener, or lacks the addresses that could not be reopened. Only
// l's worker may call it.
//
// NodePort listeners load-balance to ALL Ready backends via the external scope
// (externalTrafficPolicy: Cluster — PickStickyCluster ignores
// internalTrafficPolicy: Local while applying ClientIP session affinity over the
// Cluster pool; the splice does not preserve client src IP, so eTP:Local is not
// honored either). A UDP port has none (see openListener).
func (p *Proxy) syncNodePort(l *listener, port *netv1.ServicePort) error {
	if l.key.Protocol == netv1.ProtocolUDP {
		return nil
	}
	var have int32
	if l.nodePorts != nil {
		have = l.nodePorts.port
	}
	if have == port.NodePort {
		if !l.nodePortDown {
			return nil
		}
		if err := l.nodePorts.reopen(); err != nil {
			return err
		}
		l.nodePortDown = false
		return nil
	}
	l.closeNodePorts()
	if port.NodePort == 0 {
		return nil
	}
	key := l.key
	g, err := p.np.open(port.NodePort, func(nl net.Listener) bool { return p.serve(nl, key, externalListener) })
	if err != nil {
		return err
	}
	l.nodePorts = g
	return nil
}

// internalListener and externalListener name the accept-path scope threaded through
// serve/handle, so a call site reads its intent rather than a bare bool (matching the
// file's Locality/trafficPolicy enum idiom). The ClusterIP (east-west) listener is
// internal — it honors internalTrafficPolicy:Local and ClientIP affinity (PickSticky);
// a NodePort listener is external — externalTrafficPolicy governs it, so it routes
// to ALL Ready backends with ClientIP affinity over that Cluster pool
// (PickStickyCluster), ignoring iTP:Local.
const (
	internalListener = false
	externalListener = true
)

// serve accepts TCP connections on ln and proxies each to a backend chosen by the
// routing table. external selects the accept-path scope: the ClusterIP listener
// passes internalListener (iTP:Local + ClientIP affinity honored); a NodePort
// listener passes externalListener (externalTrafficPolicy:Cluster — route to all
// Ready backends). It returns false when ln was closed on purpose, and true when
// its socket broke: serve has then logged the error and closed ln, and the caller
// must have the port's worker reopen it. Temporary accept errors do not reach it
// (see retryListener).
func (p *Proxy) serve(ln net.Listener, key PortKey, external bool) (broken bool) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return p.acceptFailed(ln, err)
		}
		go p.handle(conn, key, external)
	}
}

// handle proxies one accepted client connection to a Ready backend. external selects
// the picker: the external (NodePort) path uses PickStickyCluster
// (externalTrafficPolicy:Cluster — ClientIP session affinity over all Ready backends,
// ignoring iTP:Local); the internal (ClusterIP) path uses PickSticky, honoring
// iTP:Local and ClientIP session affinity. Both paths extract the client IP with its
// ephemeral source port stripped (clientAddr), because affinity keys on the source IP
// alone; both pickers degrade to plain round-robin over their scope's pool for a
// non-affinity port, so either path is unconditional.
func (p *Proxy) handle(client net.Conn, key PortKey, external bool) {
	defer client.Close()
	src := clientAddr(client.RemoteAddr())
	var (
		be  backend
		err error
	)
	now := p.now()
	if external {
		be, err = p.table.PickStickyCluster(key, src, now)
	} else {
		be, err = p.table.PickSticky(key, src, now)
	}
	if err != nil {
		// The first drop of each backend-set generation is a Warn naming the VIP,
		// the Service, the policy and the backend counts (warnDrop); every later
		// drop of the same set stays at Debug, since handle runs per connection and
		// a steady-state starved Service would otherwise flood the log. Distinct
		// Debug messages keep the two drop reasons greppable. The
		// ErrNoLocalBackends arm is ClusterIP-only — PickStickyCluster (external)
		// forces the Cluster pool and never returns it.
		if p.table.warnDrop(key, external, err, now) {
			return
		}
		if errors.Is(err, ErrNoLocalBackends) {
			p.logger().Debug("no node-local backend for internalTrafficPolicy:Local connection", "vip", key.String(), "err", err)
		} else {
			p.logger().Debug("no backend for connection", "vip", key.String(), "external", external, "err", err)
		}
		return
	}
	// NetworkPolicy L4-subset verdict, after the pick — per (source,
	// picked-backend pod IP, backend port), never per VIP, because one Service can
	// front policy-heterogeneous pods. A deny closes the accepted connection
	// (deferred Close → client sees RST/EOF) before any backend dial; nil p.policy
	// allows unconditionally (Allow is nil-receiver-safe).
	if !p.policy.Allow(src, be.Addr().Addr(), be.Addr().Port()) {
		p.policy.logDenied("tcp", key, src, be.Addr())
		return
	}
	// Resolve the published backend identity to its live transport address (the
	// two-address vm-pod model). For a host-process pod — and for every
	// backend on a node hosting no vm pod — this is a map miss that returns the
	// published address unchanged, so the dial below is byte-identical to what it
	// was. The policy verdict above ran on the published address, which is the
	// identity a NetworkPolicy names; only the packet follows the lease.
	dst := p.table.transportAddr(be.Addr())
	// Destination-scoped mesh-egress source: a cross-node pod dial is
	// sourced from this node's mesh-egress /32 so the peer's AllowedIPs check
	// admits the reply; every other destination keeps kernel default source
	// selection. dialerFor picks between two immutable dialers — nothing here
	// mutates shared state, because handle runs once per accepted connection.
	backendConn, err := p.dialBackend(p.dialerFor(be.Locality(), dst.Addr()), "tcp", dst.String())
	if err != nil {
		p.logger().Debug("dial backend", "vip", key.String(), "backend", be.Addr().String(), "transport", dst.String(), "err", err)
		return
	}
	defer backendConn.Close()
	splice(client, backendConn)
}

// dialWith is the production dialBackend: a background-context dial through d,
// whose Timeout bounds the connect exactly as the plain net.Dialer it replaced did.
func dialWith(d *tcpseg.Dialer, network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// logger returns p.log, or slog.Default() when it is nil. New copies the (possibly nil)
// option-supplied logger into p.log after the options run, so WithLogger(nil) would
// otherwise nil-deref on the per-connection handle drop/dial-fail path — a bare
// `go p.handle` goroutine with no recover. Mirrors RoutingTable.logger (never panic
// in library code, per go-standards).
func (p *Proxy) logger() *slog.Logger {
	if p.log == nil {
		return slog.Default()
	}
	return p.log
}

// clientAddr extracts the client's IP — with the ephemeral source port stripped —
// from a connection's remote address, for ClientIP session affinity: affinity keys
// on the source IP alone, so keying on the full IP:port would silently degrade
// stickiness to per-connection. A remote address that is nil or does not parse
// yields the zero Addr: that client just shares one affinity bucket (and for a
// non-affinity port the IP is ignored entirely).
//
// Cross-node fidelity caveat: this is the source IP this proxy sees. Same-node
// ClusterIP traffic arrives on loopback carrying the real pod lo0 IP, but cross-node
// / NodePort traffic is re-originated from the peer node's mesh-egress /32 (the
// splice does not preserve the client src IP — the k3sm repository's docs/DESIGN.md §5b), so cross-node clients
// behind one peer collapse to a single affinity binding — a userspace-L4
// limitation, not a bug.
func clientAddr(remote net.Addr) netip.Addr {
	if remote == nil {
		return netip.Addr{}
	}
	ap, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// splice copies bytes in both directions between client and backend until either
// side closes, then returns. It is the L4 data path.
func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		copyConn(dst, src)
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

// spliceBuffers pools the copy buffers: one per direction per live connection,
// io.Copy's own 32 KiB so bytes per read are unchanged.
var spliceBuffers = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

// copyConn copies src to dst until EOF through a pooled buffer.
//
// io.Copy and io.CopyBuffer hand off to src.WriteTo or dst.ReadFrom when either
// exists and ignore the caller's buffer when they do. *net.TCPConn has both, and on
// darwin neither has a socket-to-socket kernel path (splice is linux-only; sendfile
// takes an *os.File source), so each falls back to a private io.Copy with a fresh
// 32 KiB buffer: 64 KiB of garbage per proxied connection (#87). readOnly and
// writeOnly hide the two methods so the copy stays on the pooled buffer; both are
// pointer-shaped, so boxing them allocates nothing. A conn that is not a
// *net.TCPConn (none reaches here from handle) keeps the plain io.Copy.
func copyConn(dst, src net.Conn) {
	d, dok := dst.(*net.TCPConn)
	s, sok := src.(*net.TCPConn)
	if !dok || !sok {
		_, _ = io.Copy(dst, src)
		return
	}
	buf := spliceBuffers.Get().(*[]byte)
	_, _ = io.CopyBuffer(writeOnly{d}, readOnly{s}, *buf)
	spliceBuffers.Put(buf)
}

type readOnly struct{ c *net.TCPConn }

func (r readOnly) Read(p []byte) (int, error) { return r.c.Read(p) }

type writeOnly struct{ c *net.TCPConn }

func (w writeOnly) Write(p []byte) (int, error) { return w.c.Write(p) }

// listener bundles the sockets and lo0 alias owned by one Service port so the
// worker can tear them down atomically.
type listener struct {
	key       PortKey
	clusterIP net.Listener
	// nodePorts is the NodePort listener group: one wildcard listener, or one
	// per address in the NodePort set. Nil when the port has no NodePort.
	nodePorts *nodePortGroup
	// udp is the ClusterIP UDP datagram relay; it is non-nil only for a UDP port
	// (nil for TCP). Close reaps it, joining its dispatcher, sweeper, and per-flow
	// reader goroutines.
	udp *udpRelay
	// failed receives when the ClusterIP socket (clusterIP or udp) broke and its
	// loop ended. It has a buffer of one.
	failed chan struct{}
	// nodePortDown is set while nodePorts may lack an address whose listener broke.
	nodePortDown bool

	alias   aliasManager
	aliasIP netip.Addr
	log     *slog.Logger
}

// Close shuts the listeners and releases the lo0 alias, which goes away with the
// last open port of the VIP. Connections already accepted on a TCP listener are
// not closed; a UDP relay's flows are. It tolerates a partially-open listener
// (nil sockets) so failed opens clean up correctly.
func (l *listener) Close() {
	l.closeClusterIP()
	l.closeNodePorts()
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	if err := l.alias.Remove(ctx, l.aliasIP); err != nil {
		l.log.Warn("remove lo0 alias", "vip", l.key.String(), "ip", l.aliasIP.String(), "err", err)
	}
}

// closeClusterIP closes the ClusterIP socket, if it is open, and keeps the alias.
func (l *listener) closeClusterIP() {
	if l.clusterIP != nil {
		_ = l.clusterIP.Close()
		l.clusterIP = nil
	}
	if l.udp != nil {
		// Tears down the VIP datagram socket, the sweeper, and every per-flow upstream
		// socket + reader, joining them all before returning (no stranded goroutine).
		_ = l.udp.Close()
		l.udp = nil
	}
}

// closeNodePorts closes the NodePort listeners, if there are any.
func (l *listener) closeNodePorts() {
	l.nodePorts.close()
	l.nodePorts, l.nodePortDown = nil, false
}

// isExemptVIP reports whether addr is an infra VIP a node-local binder owns (set
// via WithInfraVIPExemptions), in which case the proxy yields ownership of every
// port on it. The map is immutable after construction so this needs no lock.
func (p *Proxy) isExemptVIP(addr netip.Addr) bool {
	_, ok := p.exemptVIPs[addr]
	return ok
}

// defaultProto returns p, defaulting the empty protocol to TCP (Kubernetes
// convention) so a PortKey is never built with an empty protocol.
func defaultProto(p netv1.Protocol) netv1.Protocol {
	if p == "" {
		return netv1.ProtocolTCP
	}
	return p
}
