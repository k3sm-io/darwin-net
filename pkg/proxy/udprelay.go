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
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// MaxUDPFlows bounds the relay's per-VIP flow table. Same-node pods share one
// trust domain with no per-pod uid isolation, so a single pod cycling ephemeral
// source ports must not exhaust file descriptors and goroutines for every Service
// the proxy owns. On saturation a new flow is dropped (a live flow is never
// evicted); the cap is generous so legitimate fan-in is unaffected. k3sm's
// installer pins its daemons' RLIMIT_NOFILE against this floor and the
// UDPFlowBudgetFor rule, so it is exported for that test, and a change here must
// keep that relationship true.
const MaxUDPFlows = 8192

// maxUDPFlowsPerSource is the per-VIP fair-share sub-cap: no single source IP may
// hold more than this many concurrent flows per VIP. It is strictly less than the
// per-VIP MaxUDPFlows so the fair share is not vacuous — one same-node pod cycling
// ephemeral source ports cannot monopolize a VIP's whole flow table and starve
// every other pod's access to that Service (the caps mirror flows membership, so a
// dropped flow never counted and a reaped flow un-counts). Fairness here is per VIP;
// the per-source-global fair share — one source IP's flows across all VIPs — is the
// shared udpBudget's maxPerSource, so a pod fanning flows across N distinct VIPs
// cannot consume the whole relay-global budget and starve every VIP either.
const maxUDPFlowsPerSource = MaxUDPFlows / 4

// maxUDPDatagram is the read buffer size for one datagram. A datagram socket
// discards any bytes beyond the supplied buffer, so it is sized to the maximum
// IPv4 UDP payload to avoid truncating a large datagram. One buffer is held per
// live flow reader, so worst-case buffer memory is bounded by MaxUDPFlows.
const maxUDPDatagram = 65535

// udpSaturationWarnInterval throttles the flow-table-saturation Warn so a pod
// flooding new flows logs at most once per interval, not once per dropped
// datagram.
const udpSaturationWarnInterval = 10 * time.Second

// udpRejectReason names why the relay-global budget refused a new flow, so the caller
// logs the actionable cause. rejectGlobalFull means the shared fd ceiling (maxTotal)
// is reached — a subsystem-wide shortage, so add fd capacity (raise the budget /
// RLIMIT). rejectPerSourceGlobal means one source IP reached its share of the global
// budget across all VIPs — one greedy source, not a shortage. rejectNone is admitted.
type udpRejectReason int

const (
	rejectNone udpRejectReason = iota
	rejectGlobalFull
	rejectPerSourceGlobal
)

// udpBudget is the relay-global admission gate shared by every per-VIP UDP relay. It
// enforces two caps under one mutex so the two counters can never diverge:
//
//   - maxTotal bounds live upstream sockets across all relays (the shared fd ceiling), so
//     the datagram relays cannot jointly exhaust the process fd table the co-resident
//     control plane spends from.
//   - maxPerSource bounds any one source IP's live flows across all VIPs (the
//     per-source-global fair share). The per-VIP maxUDPFlowsPerSource bounds a source
//     per VIP, but a pod fanning flows across N distinct UDP VIPs could still consume
//     the whole global budget and starve every other pod on every VIP; this cap is
//     that source's fraction of the global budget.
//
// Locking / conservation: mu guards total and bySource together. reserve and release
// are the only mutators and each moves both counters atomically — reserve is
// all-or-nothing (it checks both caps, then increments both, or touches neither),
// release is symmetric (decrements both, pruning the source bucket at zero). The two
// moves are never split (no reserve-total-then-per-source with a rollback): a
// partial-reserve rollback is the leak shape, and a leaked per-source count never
// resets, so that source IP would be refused on every VIP — a permanent cluster-wide
// UDP lockout of one pod. reserve++ happens only at the authoritative second-lock
// insert and release-- only at a flow delete, so both counters are an exact function
// of live flows and the caps can never silently stop firing.
//
// Lock order: it is a strict leaf. reserve/release take budget.mu and nothing else,
// and never call back into a relay. A relay calls them while holding its own mu
// (relay.mu → budget.mu, never inverted), so the ordering is deadlock-free. Admission
// is drop-new: a UDP flow pins an fd, so a refused newcomer is dropped and a live flow
// is never evicted — evict-on-admit would have to re-enter a relay to close a flow,
// inverting the lock order into an AB-BA deadlock.
//
// Scope: this is DoS-resistance / fairness within the same-node shared trust domain,
// not tenant isolation. Same-node pods share one trust domain (no per-pod uid), and a
// pod that spoofs its L3 source evades the per-source bucket — untrusted workloads
// belong in a vm RuntimeClass, not behind this cap. maxTotal and maxPerSource are set
// once by newUDPBudget and read-only thereafter; total and bySource are mutated only
// under mu.
type udpBudget struct {
	mu           sync.Mutex
	total        int64              // live upstream flows across all VIPs, guarded by mu
	maxTotal     int64              // the relay-global fd ceiling, read-only after construction
	bySource     map[netip.Addr]int // live flows per source IP across all VIPs, guarded by mu
	maxPerSource int                // one source IP's share of maxTotal, read-only after construction
}

// newUDPBudget builds the relay-global UDP admission budget: maxTotal is the fd
// ceiling across all relays and maxPerSource is one source IP's share of it across all
// VIPs. It is the one construction site for a udpBudget — a raw literal risks a nil
// bySource map (panic on the first reserve) or a zero maxPerSource (every flow
// rejected), so every production and test site routes through it. maxPerSource is
// floored at 1 so a tiny budget still admits at least one flow per source.
func newUDPBudget(maxTotal int64, maxPerSource int) *udpBudget {
	if maxPerSource < 1 {
		maxPerSource = 1
	}
	return &udpBudget{
		total:        0,
		maxTotal:     maxTotal,
		bySource:     make(map[netip.Addr]int),
		maxPerSource: maxPerSource,
	}
}

// udpPerSourceGlobalCap derives one source IP's share of the relay-global budget as
// maxTotal/4 (floored at 1). It is /4 — not /8 — so at the floor budget (MaxUDPFlows)
// the per-source-global cap (MaxUDPFlows/4) coincides with the per-VIP
// maxUDPFlowsPerSource (also MaxUDPFlows/4) rather than dropping below it, which would
// make the per-VIP sub-cap vacuous; it scales up with a larger RLIMIT-derived budget.
func udpPerSourceGlobalCap(maxTotal int64) int {
	c := int(maxTotal / 4)
	if c < 1 {
		c = 1
	}
	return c
}

// reserve admits one upstream socket iff both the relay-global total is below maxTotal
// and srcIP is below its per-source-global share. It is all-or-nothing under mu: it
// checks both caps first, then increments both counters together, or returns false
// having mutated neither, with the reason so the caller logs the actionable cause. It
// never splits the two increments — a partial reserve with a rollback is the leak
// shape, and a leaked per-source count would refuse that source on every VIP forever.
func (b *udpBudget) reserve(srcIP netip.Addr) (ok bool, reason udpRejectReason) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.total >= b.maxTotal {
		return false, rejectGlobalFull
	}
	if b.bySource[srcIP] >= b.maxPerSource {
		return false, rejectPerSourceGlobal
	}
	b.total++
	b.bySource[srcIP]++
	return true, rejectNone
}

// peekAtCap is a read-only best-effort probe of the same two caps reserve enforces,
// in the same order (global fd total first, then srcIP's per-source-global share), so
// the relay's first-lock early reject can drop a globally-capped new flow before the
// dial. It holds b.mu because total and bySource are plain (mutex-guarded) fields — a
// lock-free read of bySource (a map[netip.Addr]int) would race the reserve/release
// writers (a runtime-fatal concurrent map read/write). It mutates nothing: the
// second-lock reserve stays the sole authority over the counters, so the
// conservation invariant is untouched. A stale-high read may drop one datagram the
// authoritative reserve would have admitted — acceptable on lossy UDP, symmetric with
// the relay's per-VIP peek.
func (b *udpBudget) peekAtCap(srcIP netip.Addr) (atCap bool, reason udpRejectReason) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.total >= b.maxTotal {
		return true, rejectGlobalFull
	}
	if b.bySource[srcIP] >= b.maxPerSource {
		return true, rejectPerSourceGlobal
	}
	return false, rejectNone
}

// release returns one reserved slot: under mu it decrements total and srcIP's
// per-source count together, pruning the source bucket at zero so an idle source
// leaks no map slot. It must be called exactly once per successful reserve (i.e. once
// per flow removed from a relay's table) with the same srcIP that reserve counted, so
// both counters stay an exact function of live flows.
func (b *udpBudget) release(srcIP netip.Addr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total--
	b.bySource[srcIP]--
	if b.bySource[srcIP] <= 0 {
		delete(b.bySource, srcIP)
	}
}

// udpVIPConn is the relay's view of the VIP datagram socket. *net.UDPConn
// satisfies it and is the only production implementation; the interface exists so
// the relay's unit tests can drive it without a real socket. The AddrPort-carrying
// methods are the ones named here (not ReadFrom/WriteTo) so a datagram's client
// address stays a netip.AddrPort value — the per-datagram path never boxes a heap
// net.Addr.
type udpVIPConn interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	LocalAddr() net.Addr
	Close() error
}

// udpUpstream is the relay's view of one flow's connected upstream socket.
// *net.UDPConn (from net.DialUDP) satisfies it and is the only production
// implementation; it is narrowed to the four methods the relay calls so unit tests
// can substitute an in-memory backend.
type udpUpstream interface {
	Read(b []byte) (int, error)
	Write(b []byte) (int, error)
	LocalAddr() net.Addr
	Close() error
}

// udpFlow is one client→backend datagram flow: a connected upstream socket to the
// backend picked once for this client 5-tuple, plus the client address (a value,
// netip.AddrPort, so keying and replying allocate nothing) responses are written
// back to. lastActivity drives idle GC.
//
// Locking discipline: lastActivity is an atomic, NOT guarded by udpRelay.mu. It is
// stamped on every datagram in either direction — by the dispatcher on a
// client→upstream datagram and by the reader on an upstream→client datagram — and
// a stamp that took mu would make every flow's reader contend with the single
// dispatcher goroutine that every flow on the VIP shares. The sweeper Loads it
// under mu. The value is nanoseconds since udpRelay.epoch on the monotonic clock
// (time.Since), so a wall-clock step never mass-expires or immortalizes flows.
// upstream, client, and srcIP are set once before the reader goroutine is
// started and never mutated, so the reader reads them without the lock (the
// goroutine-start happens-before covers it); srcIP is read again under mu by the
// sweeper/Close to un-count the flow. srcIP is client's IP (unmapped) — the
// per-source fair-share bucket key — stored on the flow so a removal path
// un-counts the exact bucket the insert counted.
type udpFlow struct {
	upstream     udpUpstream
	client       netip.AddrPort
	srcIP        netip.Addr
	lastActivity atomic.Int64 // monotonic nanoseconds since udpRelay.epoch
}

// udpRelay is the connectionless ClusterIP UDP data path — the macOS-native analog
// of kube-proxy's userspace UDP proxy. One dispatcher goroutine reads datagrams on
// the VIP socket and, per client 5-tuple, selects a backend once (via
// RoutingTable.Pick — the single iTP/round-robin/fail-open selector; the relay
// never re-picks per datagram), opens a connected per-flow upstream socket,
// forwards the datagram, and spawns one reader goroutine that writes each backend
// response back to the client with the VIP as the source. A sweeper goroutine
// idle-GCs flows. Like the TCP splice the relay re-originates traffic (Cluster
// policy): it does not preserve the client pod source IP, and on a multi-node mesh
// each upstream socket is source-bound to the node's mesh-egress /32 so the
// wireguard return path is not blackholed.
//
// Non-reflection invariant: a backend response is written back only to the client
// address the inbound datagram carried (WriteToUDPAddrPort to fl.client). The relay
// does not self-enforce non-reflection — that safety rests on the same anti-spoofing
// the TCP splice and upstream kube-proxy userspace already assume: unprivileged pods
// cannot open raw sockets to forge an L3 source, and wireguard's symmetric AllowedIPs
// constrain every cross-node source to the sending node's pod CIDR.
//
// Fair-share + budget: the per-VIP cap (MaxUDPFlows) bounds total flows but
// is not a per-source quota, so admission adds more gates. perSourceCap
// (maxUDPFlowsPerSource) bounds any single source IP's flows per VIP so one pod
// cycling ephemeral ports cannot monopolize a VIP's table; the shared budget (a
// udpBudget) bounds both concurrent upstream sockets across all relays (so the relay
// subsystem cannot exhaust the co-resident control plane's fds) and any one source
// IP's flows across all VIPs (the per-source-global fair share, so a pod fanning
// flows across N VIPs cannot consume the whole global budget and starve every other
// pod on every VIP). perSource and the budget's counters are an exact function of
// flows membership: incremented only at the authoritative insert and decremented only
// at a flow delete (see upstreamFor, sweepExpired, endFlow, Close): no admission
// early-return ever touches them, so the counts never drift and the caps can never
// silently stop firing.
//
// Locking discipline: mu guards flows, perSource, and closed. Each flow's
// lastActivity is an atomic stamped outside mu (see udpFlow). The dispatcher is the
// sole inserter; the sweeper, Close and a reader whose upstream broke (endFlow) are
// the only removers; readers take mu nowhere else. Pick and all socket I/O run
// outside mu (Pick has its own lock; a blocking Read/Write must never hold mu). The
// budget is a strict leaf, mutex-guarded (not lock-free): reserve/release take
// budget.mu and nothing else, are reached under mu (relay.mu → budget.mu, never
// inverted), and never re-enter the relay. Close joins the dispatcher, the sweeper,
// and every reader through wg before returning, so teardown strands no goroutine.
type udpRelay struct {
	// epoch is first so it shares a cache line with conn — the two fields every
	// reader goroutine reads per datagram — and not with mu, which the dispatcher
	// writes on every lookup. Placed after the 16-byte conn interface it landed on
	// mu's 128-byte line and doubled the dispatcher's cost under concurrent readers.
	epoch time.Time  // zero point of every flow's lastActivity (monotonic)
	conn  udpVIPConn // the VIP socket (*net.UDPConn in production); its AddrPort methods keep reads and writes free of a heap net.Addr
	key   PortKey
	table *RoutingTable
	// egress is the destination-scoped mesh-egress source decision, shared
	// immutably with the owning Proxy (and therefore identical to the TCP path's).
	// The relay cannot reuse the proxy's mesh-bound *net.Dialer — a *net.TCPAddr
	// LocalAddr fails to dial "udp" — so it re-derives a *net.UDPAddr from the same
	// egressScope.sourceFor verdict rather than carrying a second predicate.
	egress       egressScope
	idleTimeout  time.Duration
	perSourceCap int
	budget       *udpBudget
	log          *slog.Logger

	// policy is the optional NetworkPolicy L4-subset verdict table, shared
	// with the owning Proxy and consulted once per flow at admission (upstreamFor,
	// after the once-per-flow Pick, before the dial) — a denied flow is never
	// created. Nil allows everything (Allow is nil-receiver-safe). Set before
	// start (goroutine-start happens-before) and read-only thereafter.
	policy *PolicyTable

	// now is the clock of the read loops' log throttle: time.Now, or the owning
	// Proxy's. Set before start and read-only thereafter.
	now func() time.Time

	// onBroken, when set, is called once if the VIP socket breaks: the dispatcher
	// has closed it and is about to return, and the relay must be closed and
	// replaced. It must not block. Set before start and read-only thereafter.
	onBroken func()

	// dial opens a connected per-flow upstream socket. It defaults to net.DialUDP
	// (wired once in newUDPRelay) and is an intra-package test seam only — a test
	// injects a counting dialer to assert a globally-capped source never reaches the
	// dial, or an in-memory upstream so the relay runs without a socket. It is never
	// exported and never a runtime-flippable knob.
	dial func(laddr, raddr *net.UDPAddr) (udpUpstream, error)

	mu     sync.Mutex
	closed bool
	flows  map[netip.AddrPort]*udpFlow
	// perSource counts live flows per source IP on this VIP, guarded by mu (distinct
	// from the shared budget's bySource, which counts a source across all VIPs). It
	// mirrors flows exactly (summed, it equals len(flows)); an entry is pruned at zero
	// so an idle source leaks no map slot. It is the per-VIP fair-share sub-cap's counter.
	perSource map[netip.Addr]int

	done chan struct{}
	wg   sync.WaitGroup
}

// newUDPRelay builds a relay serving conn (the VIP datagram socket) for key,
// selecting backends from table. egress carries the destination-scoped mesh-egress
// decision: a per-flow upstream socket is source-bound to the node's mesh-egress
// /32 only for a cross-node pod backend (the multi-node mesh path), and the zero
// value — like every non-cross-node destination — keeps the kernel's default
// source selection. idleTimeout is the flow GC idle timeout. perSourceCap bounds
// any one source IP's concurrent flows on this VIP (the per-VIP fair share);
// budget is the shared relay-global admission budget
// (global fd total + per-source-global share) — a nil budget is defensively replaced
// via newUDPBudget with a private one sized to the per-VIP cap, so reserve/release
// never nil-panic and bySource is never nil (no cross-VIP coupling). Call
// start to run it and Close to tear it down.
func newUDPRelay(conn udpVIPConn, key PortKey, table *RoutingTable, egress egressScope, idleTimeout time.Duration, perSourceCap int, budget *udpBudget, log *slog.Logger) *udpRelay {
	if budget == nil {
		budget = newUDPBudget(MaxUDPFlows, udpPerSourceGlobalCap(MaxUDPFlows))
	}
	return &udpRelay{
		conn:         conn,
		key:          key,
		table:        table,
		egress:       egress,
		idleTimeout:  idleTimeout,
		epoch:        time.Now(),
		perSourceCap: perSourceCap,
		budget:       budget,
		log:          log,
		dial:         dialUDPUpstream,
		now:          time.Now,
		flows:        make(map[netip.AddrPort]*udpFlow),
		perSource:    make(map[netip.Addr]int),
		done:         make(chan struct{}),
	}
}

// dialUDPUpstream is the production per-flow dial: a connected net.DialUDP socket.
// A failed dial returns a nil interface, never a typed-nil *net.UDPConn boxed in one.
func dialUDPUpstream(laddr, raddr *net.UDPAddr) (udpUpstream, error) {
	c, err := net.DialUDP("udp", laddr, raddr)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// start launches the dispatcher and the idle-flow sweeper. Both are joined by
// Close.
func (r *udpRelay) start() {
	r.wg.Add(2)
	go r.dispatch()
	go r.sweep()
}

// dispatch is the single reader of the VIP socket: for each datagram it resolves
// the client's flow (creating it on first sight) and forwards the payload to the
// connected upstream socket. It returns when conn is closed (Close), draining the
// goroutine. A temporary read error is retried with a back-off that Close ends; any
// other one means the socket broke, so dispatch logs it, closes conn and calls
// onBroken.
func (r *udpRelay) dispatch() {
	defer r.wg.Done()
	buf := make([]byte, maxUDPDatagram)
	var lastWarn time.Time
	retry := acceptRetry{log: r.log, level: slog.LevelWarn, now: r.now}
	for {
		n, client, err := r.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			err = retry.check(err, r.conn.LocalAddr(), r.done)
			if err == nil {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return // VIP socket closed → shutting down
			}
			r.log.Error("udp relay read failed; closing the VIP socket to reopen it", "vip", r.key.String(), "addr", r.conn.LocalAddr().String(), "err", err)
			_ = r.conn.Close()
			if r.onBroken != nil {
				r.onBroken()
			}
			return
		}
		retry.succeeded()
		client = flowKey(client)
		up := r.upstreamFor(client, &lastWarn)
		if up == nil {
			continue // no backend, saturated, dial failed, or shutting down: drop
		}
		if _, err := up.Write(buf[:n]); err != nil {
			r.log.Debug("udp relay forward upstream", "vip", r.key.String(), "err", err)
		}
	}
}

// upstreamFor returns the connected upstream socket for client's flow,
// creating the flow on first sight: it picks a backend once (RoutingTable.Pick),
// dials a connected upstream socket source-bound to the mesh-egress address when
// set, records the flow, and starts its reader goroutine. It returns nil — the
// datagram is dropped — when there is no Ready backend, an admission cap is reached,
// the dial fails, or the relay is closing. Pick and DialUDP run outside mu; only the
// map lookup and insert hold it. lastWarn is the dispatcher-local saturation-warn
// throttle (the dispatcher is the only caller).
//
// Admission is a first-lock best-effort reject → dial → second-lock authoritative
// admit. The first lock is a read-only early reject (per-VIP full or this source at
// its per-VIP cap) that skips a doomed dial but reserves and increments nothing.
// After r.mu is released, a second read-only best-effort peek of the shared budget
// (budget.peekAtCap, under budget.mu — taken only after r.mu is released, preserving
// the relay.mu → budget.mu leaf order) drops a new flow whose source is already at
// its per-source-global share or whose budget is fd-full, before the Pick+dial. Like
// the per-VIP peek it is best-effort: a stale-high read may falsely drop one datagram,
// acceptable on lossy UDP and symmetric with the per-VIP peek — the second lock stays
// authoritative. The second lock, at the insert site, is authoritative: it re-checks
// per-VIP, then per-source-per-VIP, then reserves the shared budget last — which
// enforces both the global fd total and this source's per-source-global share across
// all VIPs (so a successful reservation is always immediately paired with an insert —
// nothing can fail after it, so there is no release-on-reject path). The counters
// (perSource, budget) are incremented only here at the successful insert and
// decremented only at a flow delete, so they are an exact function of flows
// membership. Every second-lock rejection Close()s the dialed socket so a rejected
// upstream fd never leaks.
//
// Precondition: client is already canonical (flowKey has unmapped it — see dispatch).
// upstreamFor keys and counts on it as given.
func (r *udpRelay) upstreamFor(client netip.AddrPort, lastWarn *time.Time) udpUpstream {
	srcIP := client.Addr()

	r.mu.Lock()
	if fl := r.flows[client]; fl != nil {
		// Stamp before Unlock. The sweeper reaps under this same mu, so a flow the
		// dispatcher has just found cannot be closed between the lookup and its stamp;
		// stamped after Unlock, a sweep landing in that gap hands the dispatcher a dead
		// socket (one datagram lost at every idle boundary).
		r.touch(fl)
		up := fl.upstream
		r.mu.Unlock()
		return up
	}
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	// Best-effort early reject: skip the dial when this VIP's table is full or this
	// source is already at its per-VIP fair-share cap. Read-only — no reservation, no
	// increment — the second lock is authoritative, so a race here costs at worst a
	// wasted dial+close, never an over-admit.
	perVIPFull := len(r.flows) >= MaxUDPFlows
	perSourceFull := r.perSource[srcIP] >= r.perSourceCap
	if perVIPFull || perSourceFull {
		r.mu.Unlock()
		if time.Since(*lastWarn) >= udpSaturationWarnInterval {
			*lastWarn = time.Now()
			if perVIPFull {
				r.log.Warn("udp relay flow table saturated; dropping new flow", "vip", r.key.String(), "maxFlows", MaxUDPFlows)
			} else {
				r.log.Warn("udp relay per-source flow cap reached; dropping new flow", "vip", r.key.String(), "src", srcIP.String(), "perSourceCap", r.perSourceCap)
			}
		}
		return nil
	}
	r.mu.Unlock()

	// Second best-effort early reject, now against the shared budget: budget.mu is
	// taken only after r.mu is released (relay.mu → budget.mu leaf order preserved), so
	// a source already at its per-source-global share, or a budget that is fd-full, is
	// dropped before the Pick+dial. Read-only (peekAtCap reserves nothing); the
	// second-lock reserve below remains authoritative, so a race here costs at worst a
	// wasted early drop, never an over-admit. Mirrors the second-lock warn shapes.
	if atCap, reason := r.budget.peekAtCap(srcIP); atCap {
		if time.Since(*lastWarn) >= udpSaturationWarnInterval {
			*lastWarn = time.Now()
			if reason == rejectPerSourceGlobal {
				r.log.Warn("udp relay per-source global flow cap reached; dropping new flow", "vip", r.key.String(), "src", srcIP.String(), "maxPerSourceGlobal", r.budget.maxPerSource)
			} else {
				r.log.Warn("udp relay global fd budget exhausted; dropping new flow", "vip", r.key.String(), "budget", r.budget.maxTotal)
			}
		}
		return nil
	}

	be, err := r.table.Pick(r.key)
	if err != nil {
		r.log.Debug("udp relay no backend", "vip", r.key.String(), "err", err)
		return nil
	}
	// NetworkPolicy L4-subset verdict at flow admission, after the
	// once-per-flow pick (the verdict is per picked backend, never per VIP) and
	// before the dial: a denied flow is never created — no upstream socket, no
	// reader, no flow-table entry, and the datagram is dropped.
	if !r.policy.Allow(srcIP, be.Addr().Addr(), be.Addr().Port()) {
		r.policy.logDenied("udp", r.key, srcIP, be.Addr())
		return nil
	}
	// Same published-to-live transport resolution the TCP dial does: the
	// datagram path must not diverge, or a vm-pod backend would be reachable over a
	// TCP Service and silently blackholed over a UDP one. A backend with no override
	// resolves to itself, so this is unchanged for every host-process pod.
	dst := r.table.transportAddr(be.Addr())
	raddr := net.UDPAddrFromAddrPort(dst)
	// Destination-scoped mesh-egress source, the identical decision the
	// TCP path applies: re-originate from the node's mesh-egress /32 only for a
	// cross-node pod backend, so a utun reply falls inside this node's wireguard
	// AllowedIPs and is not blackholed — while a same-node, node-LAN, loopback or
	// unclassifiable destination keeps the kernel default source. A *net.TCPAddr
	// LocalAddr (the proxy's mesh dialer) cannot dial "udp", so the relay binds a
	// *net.UDPAddr built from the elected source instead of reusing that dialer.
	var laddr *net.UDPAddr
	if src := r.egress.sourceFor(be.Locality(), dst.Addr()); src.IsValid() {
		laddr = &net.UDPAddr{IP: src.AsSlice()}
	}
	up, err := r.dial(laddr, raddr)
	if err != nil {
		r.log.Debug("udp relay dial backend", "vip", r.key.String(), "backend", be.Addr().String(), "transport", raddr.String(), "err", err)
		return nil
	}

	r.mu.Lock()
	if r.closed {
		// Lost the race with Close (which set closed under mu): don't strand the
		// just-dialed socket or spawn a reader that Close would never join. Pre-insert:
		// nothing was reserved or counted, so there is nothing to release.
		r.mu.Unlock()
		_ = up.Close()
		return nil
	}
	// Authoritative admit. Re-check per-VIP then per-source (the first-lock read raced
	// the dial); on either rejection close the dialed socket so its fd does not leak.
	if len(r.flows) >= MaxUDPFlows || r.perSource[srcIP] >= r.perSourceCap {
		r.mu.Unlock()
		_ = up.Close()
		return nil
	}
	// Reserve the shared budget last — only now that per-VIP and per-source-per-VIP
	// pass. reserve is authoritative for both the global fd total and this source's
	// per-source-global share (across all VIPs), all-or-nothing under budget.mu: a
	// refusal increments nothing, a success is immediately paired with the insert
	// below, so no release-on-reject path is ever reachable. The reason splits the
	// throttled Warn (a global shortage vs one greedy source), mirroring the per-VIP
	// split above.
	if ok, reason := r.budget.reserve(srcIP); !ok {
		r.mu.Unlock()
		_ = up.Close()
		if time.Since(*lastWarn) >= udpSaturationWarnInterval {
			*lastWarn = time.Now()
			if reason == rejectPerSourceGlobal {
				r.log.Warn("udp relay per-source global flow cap reached; dropping new flow", "vip", r.key.String(), "src", srcIP.String(), "maxPerSourceGlobal", r.budget.maxPerSource)
			} else {
				r.log.Warn("udp relay global fd budget exhausted; dropping new flow", "vip", r.key.String(), "budget", r.budget.maxTotal)
			}
		}
		return nil
	}
	fl := &udpFlow{upstream: up, client: client, srcIP: srcIP}
	r.touch(fl)
	r.flows[client] = fl
	r.perSource[srcIP]++ // counted at insert only — mirrors the flows insert exactly
	r.wg.Add(1)
	go r.readUpstream(fl)
	r.mu.Unlock()
	return up
}

// flowKey canonicalizes a datagram's source for the flow table and the per-source
// bucket: a 4-in-6 and a plain v4 form of one client must land on one key, or that
// client would hold two flows and be counted in two fair-share buckets. The reply
// path re-maps as the socket needs.
func flowKey(client netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(client.Addr().Unmap(), client.Port())
}

// readUpstream relays one flow's backend responses to the client until the
// upstream socket is closed (sweeper idle-GC or Close) or the VIP socket is closed
// (Close). It writes each response with the VIP as the source (conn.WriteTo) so the
// client's connected socket accepts it. A reply that cannot be written is dropped
// and the flow goes on. A temporary read error is retried; any other one (a backend
// that refuses the port, say) ends the flow, so the client's next datagram opens a
// new one. Both are Debug: they concern one flow, and a client can cause them.
func (r *udpRelay) readUpstream(fl *udpFlow) {
	defer r.wg.Done()
	buf := make([]byte, maxUDPDatagram)
	retry := acceptRetry{log: r.log, level: slog.LevelDebug, now: r.now}
	for {
		n, err := fl.upstream.Read(buf)
		if err != nil {
			err = retry.check(err, fl.upstream.LocalAddr(), r.done)
			if err == nil {
				continue
			}
			if !errors.Is(err, net.ErrClosed) {
				r.log.Debug("udp relay flow ended: read upstream", "vip", r.key.String(), "err", err)
				r.endFlow(fl)
			}
			return // upstream closed → flow ended
		}
		retry.succeeded()
		if _, err := r.conn.WriteToUDPAddrPort(buf[:n], fl.client); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return // VIP socket closed → shutting down
			}
			r.log.Debug("udp relay reply dropped", "vip", r.key.String(), "err", err)
			continue
		}
		r.touch(fl)
	}
}

// endFlow removes fl, whose upstream socket broke, un-counts it and closes the
// socket. A flow the sweeper or Close already removed is only closed again.
func (r *udpRelay) endFlow(fl *udpFlow) {
	r.mu.Lock()
	if r.flows[fl.client] == fl {
		delete(r.flows, fl.client)
		r.releaseFlowLocked(fl)
	}
	r.mu.Unlock()
	_ = fl.upstream.Close()
}

// touch stamps fl as active now: one atomic store of the monotonic offset from
// epoch, no lock, so the per-datagram path never contends with the dispatcher or
// the sweeper (see the udpFlow locking discipline).
func (r *udpRelay) touch(fl *udpFlow) {
	fl.lastActivity.Store(int64(time.Since(r.epoch)))
}

// sweep idle-GCs flows: every idleTimeout/2 it closes and removes flows silent for
// at least idleTimeout (closing the upstream socket unblocks that flow's reader,
// which then exits). It returns when done is closed (Close).
func (r *udpRelay) sweep() {
	defer r.wg.Done()
	interval := r.idleTimeout / 2
	if interval <= 0 {
		interval = r.idleTimeout
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.done:
			return
		case now := <-ticker.C:
			r.sweepExpired(now)
		}
	}
}

// sweepExpired closes and removes every flow idle for at least idleTimeout as of
// now, un-counting each reaped flow's per-source and global-budget slots
// symmetrically via releaseFlowLocked (the counters mirror flows membership — a flow
// counted at insert is un-counted here, at its delete). Closing the upstream socket
// unblocks that flow's reader, which then exits. It holds mu for the whole pass. It
// is factored out of sweep so a test can force a deterministic sweep.
func (r *udpRelay) sweepExpired(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	elapsed := now.Sub(r.epoch)
	for k, fl := range r.flows {
		if elapsed-time.Duration(fl.lastActivity.Load()) >= r.idleTimeout {
			_ = fl.upstream.Close()
			delete(r.flows, k)
			r.releaseFlowLocked(fl)
		}
	}
}

// releaseFlowLocked un-counts one flow being removed from r.flows: it decrements the
// per-VIP per-source count (pruning the entry at zero so an idle source leaks no map
// slot) and releases the flow's slot in the shared budget (both its global-total and
// its per-source-global count, keyed on fl.srcIP). It must be called exactly once per
// flow deleted from r.flows, and only while holding mu (it mutates perSource; the
// budget is a leaf, safe under mu). Pairing it 1:1 with a flow delete is what keeps
// every counter an exact function of flows membership.
func (r *udpRelay) releaseFlowLocked(fl *udpFlow) {
	r.perSource[fl.srcIP]--
	if r.perSource[fl.srcIP] <= 0 {
		delete(r.perSource, fl.srcIP)
	}
	r.budget.release(fl.srcIP)
}

// Close tears the relay down leak-free: it closes the VIP socket (unblocking the
// dispatcher's read), stops the sweeper, closes every flow's upstream socket
// (unblocking each reader's Read), and joins the dispatcher, the sweeper, and all
// readers through wg before returning. It is idempotent. Setting closed under mu
// before the dispatcher can insert again guarantees no reader is spawned after the
// join begins. Draining the table un-counts every live flow via releaseFlowLocked,
// so this relay's contribution to the shared global budget returns to zero (no
// cross-relay fd leak) and the per-source map empties.
func (r *udpRelay) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	flows := r.flows
	// Un-count every live flow (per-source-- and budget.release()) under mu, atomically
	// with the drain, so the release count exactly matches the flows removed here.
	for _, fl := range flows {
		r.releaseFlowLocked(fl)
	}
	r.flows = make(map[netip.AddrPort]*udpFlow)
	r.mu.Unlock()

	close(r.done)         // stop the sweeper
	err := r.conn.Close() // unblock the dispatcher's read

	for _, fl := range flows {
		_ = fl.upstream.Close() // unblock each reader's Read
	}

	r.wg.Wait() // join dispatcher + sweeper + every reader
	return err
}
