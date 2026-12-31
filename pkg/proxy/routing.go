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
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	netv1 "k3sm.io/apis/net/v1"
)

// Locality classifies a backend as local to this node, a pod on another node
// (reachable only over the wireguard mesh), or a node address (this node's own, or
// another node's, reached by plain routing and never over the mesh). It is
// computed proxy-side from the node podCIDR, this node's address and the cluster
// pod aggregate with cheap comparisons, avoiding a getifaddrs scan per connection.
type Locality uint8

const (
	// LocalityUnknown is the zero value: locality has not been computed (no node
	// podCIDR was configured on the table).
	LocalityUnknown Locality = iota
	// LocalityLocal means the backend IP falls inside the node podCIDR, so it is a
	// same-node lo0 pod IP reachable over loopback with no mesh hop.
	LocalityLocal
	// LocalityRemote means the backend IP is outside the node podCIDR, so it is a
	// pod on another node reachable over the wireguard mesh. It is also the
	// classification of any address the node-address rules below do not claim
	// (loopback, or every non-pod address when the table has no cluster aggregate).
	LocalityRemote
	// LocalityNode means the backend IP is this node's own address (its
	// InternalIP; a hostNetwork endpoint such as the ServiceLB-shaped ingress
	// reports podIP == nodeIP). It is dialed with the default-source dialer over
	// the loopback path, and it counts as node-local for internalTrafficPolicy:
	// Local, matching upstream's endpoint-on-this-node rule.
	LocalityNode
	// LocalityNodeRouted means the backend IP is outside the cluster pod
	// aggregate, outside 127.0.0.0/8 and not this node's address: another node's
	// address (a hostNetwork endpoint there). It is dialed with the plain
	// default-source dialer and never with the mesh-egress source, because a node
	// address falls inside no peer's AllowedIPs.
	LocalityNodeRouted
)

// String renders the locality for logs.
func (l Locality) String() string {
	switch l {
	case LocalityLocal:
		return "local"
	case LocalityRemote:
		return "remote"
	case LocalityNode:
		return "node"
	case LocalityNodeRouted:
		return "node-routed"
	default:
		return "unknown"
	}
}

// trafficPolicy is the proxy-internal analog of corev1.ServiceInternalTrafficPolicy:
// it selects which backends Pick may steer a Service port's connections to. It is
// consumed only by this proxy — the Watcher reads svc.Spec.InternalTrafficPolicy in
// serviceToVIP and threads it to the routing table — so it is not a field on the
// apis netv1 contract: no cross-repo type carries internalTrafficPolicy.
type trafficPolicy uint8

const (
	// trafficCluster is the zero value and default: Pick round-robins over all
	// Ready backends regardless of locality. It is kube-proxy's standard behavior
	// and the mapping for a nil or "Cluster" internalTrafficPolicy.
	trafficCluster trafficPolicy = iota
	// trafficLocal honors internalTrafficPolicy: Local. Under a valid node podCIDR
	// (locality is known) Pick steers only to node-local backends and drops the
	// connection when none are local (the faithful upstream no-fallback). Under a
	// zero/invalid podCIDR (locality is unknowable) Pick fails open to all backends
	// rather than blackhole the Service — see Pick.
	trafficLocal
)

// String renders the policy with its upstream internalTrafficPolicy spelling.
func (p trafficPolicy) String() string {
	if p == trafficLocal {
		return "Local"
	}
	return "Cluster"
}

// backend is one dialable endpoint plus its precomputed locality. It is the
// routing table's internal view of a netv1.Endpoint: only Ready endpoints are
// admitted, so a backend in the table is always selectable.
type backend struct {
	addr     netip.AddrPort
	locality Locality
}

// Addr returns the dial target for this backend.
func (b backend) Addr() netip.AddrPort { return b.addr }

// Locality reports whether the backend is local (loopback) or remote (mesh).
func (b backend) Locality() Locality { return b.locality }

// RoutingTable is the pure-logic core of the Service proxy: it maps a
// ClusterIP:port to the ordered set of Ready backends and picks one per
// connection. It carries no sockets, no informers, and no I/O, so its load-
// balancing behavior is fully table-testable.
//
// Locking discipline: the routing state (per-key backends, the transport
// overrides) is an immutable snapshot behind an atomic pointer. A pick Loads the
// pointer and never locks; a reconcile builds the next snapshot under mu and
// Stores it, so readers see either the old generation or the new one, whole, and
// are never stalled by a writer. The two per-key values a pick mutates — the
// round-robin cursor and the fail-open warn-once — are atomics on the portState,
// which is shared by pointer across snapshots until a reconcile replaces it. Only
// ClientIP session affinity keeps a lock, affMu, a leaf: a sticky pick with
// affinity off is exactly a Pick (lock-free); with affinity on it takes affMu,
// re-loads the snapshot under it, and re-validates the generation once more before
// recording. Writers take mu, then affMu, never the reverse, and a pick takes affMu
// alone.
//
// Why a snapshot and not an RWMutex: under 16-way contention RLock/RUnlock cost
// more than a plain Mutex (the reader count is one cache line every core writes),
// while an atomic pointer load is a plain MOV. The accept path is the hot side.
// The win is across keys and under reconcile: each key's cursor is its own line
// and a writer never stalls a reader. That is now literal rather than approximate
// — portState pads its two written atomics onto their own 128-byte line and
// rounds itself to two, so the cursor shares a line neither with the fields a pick
// reads nor with the next key's state. On one hot key every core still shares that
// key's cursor, and what that costs is the host's cache-line hand-off — cheap on a
// single die, about what the mutex cost across two (BenchmarkRoutingTablePick
// against BenchmarkRoutingTablePickManyKeys; #92 has the numbers and the options).
//
// The table is independent of socket ownership — per-VIP reconcile serialization
// (one worker per ClusterIP:port) lives in the proxy server, not here.
type RoutingTable struct {
	// podCIDR, when valid, classifies backend locality. The zero Prefix means
	// locality is unknown (every backend is LocalityUnknown). It is load-bearing
	// for one decision only: internalTrafficPolicy: Local backend selection (see
	// Pick). For every other path locality stays a hint/metric — cross-node
	// steering is by the mesh's per-peer kernel routes, not this classifier.
	podCIDR netip.Prefix
	// nodeAddr is this node's own address (its InternalIP), classifying a backend
	// at it as LocalityNode. clusterCIDR is the cluster pod aggregate; a backend
	// outside it (and outside 127.0.0.0/8) is LocalityNodeRouted. Both are the zero
	// value on a bare table, which keeps the podCIDR-only classification; Proxy.New
	// copies them from its options (WithNodeAddress, WithClusterPodCIDR) before any
	// worker starts, so reconcile's reads of them are ordered by the goroutine-start
	// happens-before, the same discipline as log. They are never written afterwards.
	nodeAddr    netip.Addr
	clusterCIDR netip.Prefix

	// snap is the current routing generation. Readers Load it (see load, which
	// substitutes an empty snapshot for a never-written table so the zero value
	// reads fine); writers Store the next one under mu. A snapshot's maps are never
	// mutated after they are published — withState and withTransport copy.
	snap atomic.Pointer[routingSnapshot]
	// mu serializes writers only (SetEndpointsPolicy, Delete, SetTransportOverrides):
	// each loads the current snapshot, derives the next, and stores it, and two
	// writers racing would otherwise lose one's update. The pick path never takes
	// it; the cold paths that read meta (a drop with no portState, VIPStates) do.
	mu sync.Mutex
	// meta holds one keyMeta per installed key, including a key whose backend set
	// is empty and so has no portState. It carries the owning Service's name, the
	// key's backend-set generation and its drop-warning throttle, all of which must
	// outlive a portState swap. Guarded by mu; an entry is removed by Delete. Nil
	// on a zero-value table until the first install.
	meta map[PortKey]*keyMeta
	// observer, when set, is told about every generation a writer stores, in store
	// order, while mu is still held: transport reports whether the generation
	// replaced the transport overrides. It is the owning Proxy's per-pod relay
	// manager (podrelay.go), which must retire a dropped or re-leased pod's relay
	// before SetTransportOverrides returns. Guarded by mu; written once by
	// proxy.New. The observer never calls back into the table under mu.
	observer func(s *routingSnapshot, transport bool)

	// affMu guards affinity, affinityCount and affinityWarned. It is a leaf lock:
	// nothing is acquired while it is held, and writers acquire it after mu (via
	// purgeAffinity), never before, so there is one ordering and no inversion.
	affMu sync.Mutex
	// affinity holds ClientIP session-affinity bindings: PortKey -> client IP -> the
	// backend that client is stuck to. It is table-level and not a portState field,
	// so a binding survives endpoint churn: SetEndpointsPolicy replaces the portState
	// on every reconcile, which would wipe a per-portState map. Bindings are
	// re-validated against the live pool on every PickSticky hit and idle-swept by
	// the owning Proxy (SweepExpired); only ClientIP ports have entries here (a None
	// or deleted port is purged, always after the snapshot that made the port None
	// or absent is stored — see pickStickyScoped for why that order matters).
	affinity map[PortKey]map[netip.Addr]*affinityBinding
	// affinityCount is the live-binding total across all PortKeys — the sum of
	// len(binds) over the affinity map — guarded by affMu. It is a plain int under
	// that lock, not an atomic: it never leaves affMu.
	// It backs the relay-global aggregate ceiling (maxAffinityTotal) and
	// must stay an exact function of the affinity map's cardinality — +1 at the one
	// create in PickSticky, -1 at each single-key delete (routed through
	// dropBinding: the stale-binding refresh, the per-port evict, and the idle
	// sweep), and -len(binds) at each wholesale delete (routed through
	// dropAffinity) — or it would leak upward until the ceiling wedged every
	// Service on the node to round-robin.
	affinityCount int
	// maxAffinityPerPort bounds any single PortKey's binding sub-map (default
	// maxAffinityBindingsPerPort). Read via max(1, …) in PickSticky so a non-positive
	// override cannot break the evict-removes-exactly-one accounting.
	maxAffinityPerPort int
	// maxAffinityTotal bounds affinityCount across all PortKeys (default
	// maxAffinityBindingsTotal) — the relay-global memory bound. On saturation PickSticky
	// degrades a new client to round-robin (no binding recorded), never rejecting it.
	// Read via max(1, …) in PickSticky so a non-positive override still admits one.
	maxAffinityTotal int
	// affinityWarned throttles the aggregate-ceiling degradation Warn to fire once per
	// saturation episode (mirroring portState.warned for the iTP:Local fail-open): it is
	// set when the global ceiling first engages and cleared by PickSticky once the count
	// falls back below the cap, so a later re-saturation is logged again, not silent.
	// Guarded by affMu.
	affinityWarned bool

	// log records the fail-open degradation when internalTrafficPolicy: Local meets
	// an unknown podCIDR (a loud, throttled Warn so the misconfig is observable). It
	// defaults to slog.Default() in NewRoutingTable and is overridden by the owning
	// Proxy's logger in proxy.New. It is set before any worker starts, so reads in
	// Pick need no extra synchronization beyond the goroutine-start happens-before.
	log *slog.Logger
}

// routingSnapshot is one immutable generation of the routing state: the per-key
// backend sets and the published-to-live transport overrides. Readers hold a
// pointer to it for the duration of one pick and see a consistent world; writers
// derive the next generation with withState / withTransport and never touch a
// published one. The maps may be nil (a never-written table); reads of a nil map
// are well-defined.
type routingSnapshot struct {
	states map[PortKey]*portState
	// transport maps a backend's published address (the identity in the routing
	// table, the EndpointSlice, DNS and status.podIP) to the live transport address
	// the dial must actually use. It is empty on every node that hosts no vm pod, so
	// the resolution is a single map miss on the ordinary path. Replaced wholesale by
	// SetTransportOverrides (the same swap lifecycle SetEndpointsPolicy and
	// PolicyTable.Update use), so a generation of overrides can never leak into the
	// next one. See SetTransportOverrides for the full contract.
	transport map[netip.Addr]VMPodTransport
	// transportGen numbers the transport generations: withTransport increments it
	// and withState carries it, so two snapshots hold the same overrides iff they
	// carry the same transportGen. The relay manager uses it to tell a stale
	// generation from the current one.
	transportGen uint64
}

// emptySnapshot is what a never-written table reads: nil maps, every lookup a
// miss. It is shared and never mutated.
var emptySnapshot = &routingSnapshot{}

// load returns the current snapshot, or emptySnapshot before the first write, so
// every read path is one atomic load and no nil check at the call site.
func (t *RoutingTable) load() *routingSnapshot {
	if s := t.snap.Load(); s != nil {
		return s
	}
	return emptySnapshot
}

// withState returns the next generation with key's state replaced by st, or
// removed when st is nil. The states map is copied (a reconcile is O(#ports),
// which is small and off the accept path); the transport map is shared, since it
// is immutable once published.
func (s *routingSnapshot) withState(key PortKey, st *portState) *routingSnapshot {
	next := maps.Clone(s.states)
	if next == nil {
		next = make(map[PortKey]*portState, 1)
	}
	if st == nil {
		delete(next, key)
	} else {
		next[key] = st
	}
	return &routingSnapshot{states: next, transport: s.transport, transportGen: s.transportGen}
}

// withTransport returns the next generation with the transport overrides replaced
// wholesale by m (already normalized and owned by the snapshot). The states map is
// shared, so every portState — and its live cursor — carries over untouched.
func (s *routingSnapshot) withTransport(m map[netip.Addr]VMPodTransport) *routingSnapshot {
	return &routingSnapshot{states: s.states, transport: m, transportGen: s.transportGen + 1}
}

// cacheLineSize is the Apple Silicon cache-line size in bytes: `sysctl
// hw.cachelinesize` reports 128 on every M-series die, twice the x86 convention.
// Padding to 64 here would leave the per-pick writes sharing a line with the
// per-pick reads on the target hardware, which is precisely the sharing the
// padding exists to remove.
const cacheLineSize = 128

// portState is the per-PortKey routing state for one bound Service port. Every
// field but the two atomics is written once, before the state is published into a
// snapshot, and never again, so Pick always observes a consistent (policy, all,
// locals) view: a connection can never see a freshly installed backend set paired
// with a stale policy, and the node-local subset is precomputed once per reconcile
// rather than rescanned per connection. The cursor and the warn-once are atomics
// because picks advance them lock-free; a portState is shared by pointer across
// snapshots (a SetTransportOverrides keeps it) until a reconcile replaces it.
//
// Layout is load-bearing, not incidental: the two atomics are padded onto a cache
// line of their own, after every read-only field, so a pick's fetch-add does not
// invalidate the line the same pick (and every other core's pick) reads all,
// locals and policy from. See the pads below for the arithmetic.
type portState struct {
	// all is every Ready backend for the key, sorted by IP then port. It is the
	// trafficCluster pool and the fail-open pool.
	all []backend
	// locals is the node-local subset of all (LocalityLocal and LocalityNode, same
	// sorted order), precomputed at reconcile time. It is the trafficLocal pool under a valid podCIDR.
	locals []backend
	// policy is the internalTrafficPolicy of the owning Service, applied to this
	// port. It selects the pool Pick round-robins over.
	policy trafficPolicy
	// affinityMode is the port's session-affinity mode (affinityClientIP or
	// affinityNone), installed from the Service's SessionAffinity each reconcile. It
	// is config, not bindings — the bindings live table-level in RoutingTable.affinity
	// so they survive this portState being replaced.
	affinityMode affinityMode
	// affinityTimeout is the ClientIP idle TTL (from SessionAffinityConfig, defaulted
	// by the translate layer / clamped in SetEndpointsPolicy). Meaningful only when
	// affinityMode is affinityClientIP.
	affinityTimeout time.Duration
	// allSet and localSet are membership sets over all and locals (same contents,
	// O(1) lookup), precomputed in SetEndpointsPolicy so PickSticky can re-validate a
	// cached binding against the active pool without an O(N) slice scan. localSet is
	// nil when there are no node-local backends.
	allSet   map[netip.AddrPort]struct{}
	localSet map[netip.AddrPort]struct{}
	// gen is the key's backend-set generation this state was installed under (see
	// keyMeta.gen). Two states with the same gen carry the same set and policy.
	gen uint64
	// meta is the key's long-lived bookkeeping (Service name, drop throttle). It
	// is shared by every portState installed for the key under one Service name.
	meta *keyMeta

	// The two atomics below are the only fields a pick writes, and they are
	// deliberately the last fields, pushed onto a cache line of their own.
	//
	// The leading pad's 96 is the end of the read-only block above (all 0+24,
	// locals 24+24, policy 48+1, affinityMode 49+1, six bytes of alignment so the
	// 8-byte time.Duration starts at 56, affinityTimeout 56+8, allSet 64+8,
	// localSet 72+8, gen 80+8, meta 88+8), so cursor lands at exactly cacheLineSize. The trailing
	// pad's 12 is sizeof(cursor)+sizeof(warned), which rounds the struct to
	// 2*cacheLineSize: heap objects of that size class are 256-byte aligned, so
	// back-to-back portStates never put one key's atomics on the line holding the
	// next key's read-only header.
	//
	// Reordering, adding, or resizing ANY read-only field above invalidates the 96
	// and silently re-shares the line. TestPortStateCursorIsolatedCacheLine is the
	// alarm on that: when it goes red, recompute the pads, do not relax the test.
	// The cost is 256 B per Service port — 256 KiB at 1,000 ports.
	_ [cacheLineSize - 96]byte
	// cursor is the round-robin cursor over the active pool, advanced atomically
	// by every pick. SetEndpointsPolicy installs a fresh state (cursor 0) on any
	// change so distribution restarts deterministically.
	cursor atomic.Uint64
	// warned records that the fail-open Warn has already fired for this state, so
	// an unknown-podCIDR iTP: Local port logs once per backend set, not per
	// connection: the first pick to win the compare-and-swap logs, every other pick
	// sees true and stays quiet. A new state (a reconcile) clears it.
	warned atomic.Bool
	_      [cacheLineSize - 12]byte
}

// keyMeta is the per-key bookkeeping that outlives any one portState: the owning
// Service's name, the key's backend-set generation, and the once-per-generation
// drop warning.
//
// namespace and name are written once, before the keyMeta is published in meta,
// and never again: an install under a different Service name replaces the whole
// keyMeta, so the lock-free drop path may read them through a portState. gen and
// policy are guarded by RoutingTable.mu. dropWarned is an atomic because the drop
// path claims it without the lock.
type keyMeta struct {
	namespace string
	name      string
	// gen numbers the distinct backend sets installed for the key, starting at 1.
	// An install bumps it when the Ready set, the node-local subset or the policy
	// differs from the current one; re-installing an identical set keeps it.
	gen uint64
	// policy is the latest installed policy, read under mu by a drop on a key with
	// no portState (an empty set).
	policy trafficPolicy
	// dropWarned is the last generation whose dropped-connection Warn has fired:
	// the first drop of a generation to win the compare-and-swap logs, every other
	// drop of that generation stays at Debug, and a newer generation re-arms it.
	dropWarned atomic.Uint64
	// lastDropWarn is when the key's last drop Warn fired (Unix nanoseconds). It
	// floors the Warn rate at one per dropWarnFloor however fast the generation
	// churns, and is carried over when the keyMeta is replaced.
	lastDropWarn atomic.Int64
	// refused holds the endpoint addresses the latest install refused (see
	// neverBackend), sorted and unique, so the refusal is logged when that set
	// changes and not on every reconcile. Guarded by RoutingTable.mu.
	refused []string
}

// dropWarnFloor is the minimum interval between two drop Warns for one key.
const dropWarnFloor = 10 * time.Second

// claimDropWarn reports whether the caller is the first to warn about a dropped
// connection under generation gen at time now, recording the claim. A claim for
// an older generation than one already warned loses, so a pick that loaded a
// stale portState cannot re-warn after a newer set has. Within dropWarnFloor of
// the key's previous Warn every claim loses without consuming the generation, so
// a generation first dropped inside the floor still warns once it has passed.
func (m *keyMeta) claimDropWarn(gen uint64, now time.Time) bool {
	last := m.lastDropWarn.Load()
	if last != 0 && now.UnixNano()-last < int64(dropWarnFloor) {
		return false
	}
	for {
		warned := m.dropWarned.Load()
		if warned >= gen {
			return false
		}
		if m.dropWarned.CompareAndSwap(warned, gen) {
			break
		}
	}
	// A concurrent claim for another generation that also passed the floor check
	// loses here, so the floor holds exactly.
	return m.lastDropWarn.CompareAndSwap(last, now.UnixNano())
}

// PortKey identifies one bound Service port: the ClusterIP plus the Service Port
// (not the TargetPort). It is the per-VIP reconcile key and the routing-table
// key, so a Service vs EndpointSlice event for the same port always lands on one
// owner.
type PortKey struct {
	// ClusterIP is the VIP the proxy binds (an lo0 alias address).
	ClusterIP string
	// Port is the Service port exposed on ClusterIP (the listener port).
	Port int32
	// Protocol is the L4 transport, so a TCP and a UDP port that share a number
	// are distinct keys.
	Protocol netv1.Protocol
}

// String renders the key as clusterIP:port/proto for logs and worker names.
func (k PortKey) String() string {
	return fmt.Sprintf("%s:%d/%s", k.ClusterIP, k.Port, k.Protocol)
}

// NewRoutingTable returns an empty table. podCIDR may be the zero Prefix, in
// which case backend locality is reported as LocalityUnknown and an
// internalTrafficPolicy: Local Service fails open (routes to all backends) rather
// than drop; pass the node's podCIDR (e.g. netip.MustParsePrefix("100.64.0.0/24"))
// to enable local/remote classification and node-local filtering.
func NewRoutingTable(podCIDR netip.Prefix) *RoutingTable {
	return &RoutingTable{
		podCIDR:            podCIDR,
		affinity:           make(map[PortKey]map[netip.Addr]*affinityBinding),
		maxAffinityPerPort: maxAffinityBindingsPerPort,
		maxAffinityTotal:   maxAffinityBindingsTotal,
		log:                slog.Default(),
	}
}

// SetEndpoints replaces the backend set for key with the Ready endpoints in eps
// under the default trafficCluster policy (round-robin over all backends). It is
// SetEndpointsPolicy with internalTrafficPolicy: Cluster; the reconcile path installs
// through installEndpoints to carry a Service's actual policy and name.
func (t *RoutingTable) SetEndpoints(key PortKey, eps []netv1.Endpoint) int {
	return t.SetEndpointsPolicy(key, eps, trafficCluster, affinityConfig{})
}

// SetEndpointsPolicy replaces the backend set and the traffic policy for key in a
// single snapshot swap, so (policy, backends, node-local subset) is always a
// consistent view for Pick. Unready endpoints are dropped here, at the single
// admission point, so the accept path can never select one: there is no readiness
// check in Pick because an unready endpoint is never in the table. Endpoints are
// sorted by IP then port for deterministic ordering, and the node-local subset
// is precomputed once (not rescanned per connection) for trafficLocal selection.
// The per-key pick cursor and fail-open warn-throttle are reset so distribution
// and observability restart predictably whenever the set changes.
// SetEndpointsPolicy returns the number of Ready backends installed.
//
// Endpoints that fail netv1.Endpoint.Validate (empty IP, out-of-range port) or
// whose IP does not parse are skipped; they are not dialable. An endpoint at a
// loopback, unspecified, link-local, multicast or broadcast address is refused
// (see admitEndpoint).
//
// aff carries the port's ClientIP session-affinity config (installed onto the new
// portState alongside policy). The ClientIP bindings themselves live table-level and
// are not touched here when affinity stays on — they survive the portState swap and
// PickSticky re-validates them against the fresh backend set. They are purged when
// affinity is off (aff.mode != ClientIP) or the port has no Ready backends, so a
// Service toggled ClientIP->None (or drained) leaves no stale bindings to resurrect.
// Membership sets over the full and node-local pools are precomputed here (the O(N)
// slice build is already paid) so PickSticky re-validation is O(1).
//
// SetEndpointsPolicy records no Service name for the key; the reconcile path
// installs through installEndpoints, which carries the name the drop Warn and
// VIPStates report.
func (t *RoutingTable) SetEndpointsPolicy(key PortKey, eps []netv1.Endpoint, policy trafficPolicy, aff affinityConfig) int {
	return t.installEndpoints(key, serviceRef{}, eps, policy, aff, endpointsFromSlices)
}

// serviceRef names the Service that owns a routing-table key.
type serviceRef struct {
	Namespace string
	Name      string
}

// String renders the reference as namespace/name, or the empty string when unset.
func (r serviceRef) String() string {
	if r.Namespace == "" && r.Name == "" {
		return ""
	}
	return r.Namespace + "/" + r.Name
}

// installEndpoints is SetEndpointsPolicy carrying the owning Service's name. It
// also maintains the key's keyMeta: a new Service name starts a fresh keyMeta (so
// its drop warning is armed), and the generation is bumped whenever the installed
// Ready set, node-local subset or policy differs from the current one.
//
// src says where eps came from, which decides whether a loopback address is
// admitted (see admitEndpoint). Refused addresses are logged at Warn when the
// key's refused set changes, so a re-install of the same endpoints is silent; the
// line names at most maxRefusedLogged of them and carries the full count.
func (t *RoutingTable) installEndpoints(key PortKey, svc serviceRef, eps []netv1.Endpoint, policy trafficPolicy, aff affinityConfig, src endpointSource) int {
	ready := make([]backend, 0, len(eps))
	var refused []string
	for _, ep := range eps {
		ap, ok := admitEndpoint(ep, src)
		if !ok {
			if ap.IsValid() {
				refused = append(refused, ap.String())
			}
			continue
		}
		ready = append(ready, backend{addr: ap, locality: t.classify(ap.Addr())})
	}
	sort.Slice(ready, func(i, j int) bool {
		if ready[i].addr.Addr() != ready[j].addr.Addr() {
			return ready[i].addr.Addr().Less(ready[j].addr.Addr())
		}
		return ready[i].addr.Port() < ready[j].addr.Port()
	})

	// Precompute the node-local subset (preserving the sorted order) so a
	// trafficLocal Pick round-robins picks%len(locals) over a ready-made slice
	// instead of indexing the full set and filtering — or rescanning O(N) — per
	// connection.
	var locals []backend
	for _, b := range ready {
		if b.locality.nodeLocal() {
			locals = append(locals, b)
		}
	}

	// Precompute membership sets over the full set and the node-local subset so
	// PickSticky can re-validate a ClientIP binding against the active pool in O(1)
	// instead of an O(N) slice scan. localSet stays nil when there are no locals.
	allSet := make(map[netip.AddrPort]struct{}, len(ready))
	for _, b := range ready {
		allSet[b.addr] = struct{}{}
	}
	var localSet map[netip.AddrPort]struct{}
	if len(locals) > 0 {
		localSet = make(map[netip.AddrPort]struct{}, len(locals))
		for _, b := range locals {
			localSet[b.addr] = struct{}{}
		}
	}

	// A ClientIP port always carries a positive TTL (the translate layer defaults an
	// absent/zero timeout to affinityDefaultTimeout); clamp defensively so no caller
	// can install an instantly-expiring binding.
	if aff.mode == affinityClientIP && aff.timeout <= 0 {
		aff.timeout = affinityDefaultTimeout
	}

	slices.Sort(refused)
	refused = slices.Compact(refused)
	refusedChanged := false
	// Registered before the unlock, so it runs after it: no logging under mu.
	defer func() {
		if refusedChanged && len(refused) > 0 {
			t.logger().Warn("service endpoints refused: a loopback, unspecified, link-local, multicast or broadcast address is not a routable backend",
				"vip", key.String(),
				"service", svc.String(),
				"addresses", refused[:min(len(refused), maxRefusedLogged)],
				"refused", len(refused))
		}
	}()

	t.mu.Lock()
	defer t.mu.Unlock()
	m := t.advanceMeta(key, svc, ready, locals, policy)
	refusedChanged = !slices.Equal(m.refused, refused)
	m.refused = refused
	if len(ready) == 0 {
		// Store first, purge second: a sticky pick that loaded the old generation
		// re-validates against the current one under affMu before it records, so
		// once the new generation is visible no pick can add a binding for key, and
		// the purge that follows is final (see pickStickyScoped).
		t.store(t.load().withState(key, nil), false)
		t.purgeAffinity(key) // no backends: any bindings are meaningless
		return 0
	}
	t.store(t.load().withState(key, &portState{
		all:             ready,
		locals:          locals,
		policy:          policy,
		affinityMode:    aff.mode,
		affinityTimeout: aff.timeout,
		allSet:          allSet,
		localSet:        localSet,
		gen:             m.gen,
		meta:            m,
	}), false)
	if aff.mode != affinityClientIP {
		// Affinity off for this port: purge bindings so a Service toggled
		// ClientIP->None (or never sticky) leaves nothing to resurrect on re-enable.
		// Same store-then-purge order as above, for the same reason.
		t.purgeAffinity(key)
	}
	return len(ready)
}

// Delete removes all backends for key (e.g. when a Service or port is deleted),
// including any ClientIP affinity bindings so a re-created port never resurrects a
// stale stickiness.
func (t *RoutingTable) Delete(key PortKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.store(t.load().withState(key, nil), false)
	t.purgeAffinity(key) // after the store, as in SetEndpointsPolicy
	delete(t.meta, key)
}

// maxRefusedLogged bounds the addresses one refusal Warn lists.
const maxRefusedLogged = 8

// endpointSource says where a backend set came from. It is carried beside the
// endpoints from the point that resolved them to admitEndpoint, and is never
// derived from an address, a port or a Service name.
type endpointSource uint8

const (
	// endpointsFromSlices is the zero value: endpoints read from the API, or
	// handed in by a direct caller. A neverBackend address is refused.
	endpointsFromSlices endpointSource = iota
	// endpointsStatic marks the backends pinned at construction by
	// WithStaticBackends (the apiserver, which listens on loopback on a single
	// node). Nothing written to the API can produce this source.
	endpointsStatic
)

// admitEndpoint is the table's single admission rule: an endpoint is routable iff
// it is Ready, passes netv1.Endpoint.Validate, its IP parses, and, unless src is
// endpointsStatic, that IP can name a backend (neverBackend). The proxy dials from
// the node itself, so a loopback backend would hand every client of the Service a
// listener that is bound to loopback to keep it private. The apiserver's endpoint
// validation refuses loopback too; this check does not rely on it.
//
// The returned address is what the table stores and VIPStates renders
// (AddrPort.String), and APIBackendSets applies the same rule, so the two views
// compare equal. When the endpoint is refused only for its address, that address is
// returned with false so the caller can report it; every other rejection returns
// the zero AddrPort.
func admitEndpoint(ep netv1.Endpoint, src endpointSource) (netip.AddrPort, bool) {
	if !ep.Ready {
		return netip.AddrPort{}, false
	}
	if err := ep.Validate(); err != nil {
		return netip.AddrPort{}, false
	}
	addr, err := netip.ParseAddr(ep.IP)
	if err != nil {
		return netip.AddrPort{}, false
	}
	ap := netip.AddrPortFrom(addr, uint16(ep.Port))
	return ap, src == endpointsStatic || !neverBackend(addr)
}

// neverBackend reports whether addr can never name a Service backend: loopback,
// unspecified and link-local addresses mean something different on every host, and
// a multicast or limited broadcast address is not one host at all. An IPv4-mapped
// IPv6 address is judged as the IPv4 address it dials, and a zone is ignored
// (IsUnspecified would otherwise not match "::%lo0").
func neverBackend(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	return addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() ||
		addr.IsMulticast() || addr == limitedBroadcast
}

// limitedBroadcast is the IPv4 limited broadcast address, 255.255.255.255.
var limitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// advanceMeta returns key's keyMeta for an install of (ready, locals, policy) by
// svc, creating or replacing it and bumping its generation as needed. The caller
// holds mu and has not yet stored the new generation, so the current portState is
// the previous install.
func (t *RoutingTable) advanceMeta(key PortKey, svc serviceRef, ready, locals []backend, policy trafficPolicy) *keyMeta {
	if t.meta == nil {
		t.meta = make(map[PortKey]*keyMeta)
	}
	m := t.meta[key]
	if m == nil || m.namespace != svc.Namespace || m.name != svc.Name {
		var gen uint64
		var lastWarn int64
		if m != nil {
			gen, lastWarn = m.gen, m.lastDropWarn.Load()
		}
		m = &keyMeta{namespace: svc.Namespace, name: svc.Name, gen: gen + 1, policy: policy}
		m.lastDropWarn.Store(lastWarn)
		t.meta[key] = m
		return m
	}
	if !sameInstall(t.load().states[key], m.policy, ready, locals, policy) {
		m.gen++
	}
	m.policy = policy
	return m
}

// sameInstall reports whether an install of (ready, locals, policy) is the set
// prev (the current portState, nil for an empty set) already holds under
// prevPolicy. The comparison is over address SETS, so the same endpoints listed
// in another order or with a duplicate (one address in two slices) are the same
// install. Locality is a function of the address, so comparing the full set and
// the node-local set is a complete comparison.
func sameInstall(prev *portState, prevPolicy trafficPolicy, ready, locals []backend, policy trafficPolicy) bool {
	if policy != prevPolicy {
		return false
	}
	if prev == nil {
		return len(ready) == 0
	}
	return sameAddrSet(prev.allSet, ready) && sameAddrSet(prev.localSet, locals)
}

// sameAddrSet reports whether bs holds exactly the addresses in set.
func sameAddrSet(set map[netip.AddrPort]struct{}, bs []backend) bool {
	seen := make(map[netip.AddrPort]struct{}, len(bs))
	for _, b := range bs {
		if _, ok := set[b.addr]; !ok {
			return false
		}
		seen[b.addr] = struct{}{}
	}
	return len(seen) == len(set)
}

// VMPodTransport is the live half of one vm-RuntimeClass pod's two-address
// identity, keyed in SetTransportOverrides by the pod's published address.
type VMPodTransport struct {
	// Live is the guest's macOS-assigned vmnet DHCP lease: the address every
	// host-to-guest dial (the VIP backend dial, the published-address relay)
	// actually targets. It must lie inside the node's vmnet segment.
	Live netip.Addr
	// Ports are the pod's declared TCP container ports. The relay on the published
	// address listens on these and on every port the routing table lists a backend
	// for at that address (an EndpointSlice may target an undeclared port); any
	// other port is refused. Order and duplicates do not matter, and a zero port is
	// ignored.
	Ports []uint16
}

// SetTransportOverrides atomically replaces the published-to-live transport map,
// the seam the two-address vm-pod identity model needs.
//
// # The two addresses
//
// A vm-RuntimeClass pod has two addresses and they are never the same one. The /32
// carved from the node podCIDR is its published identity — what EndpointSlices,
// cluster DNS and status.podIP carry, and the address every NetworkPolicy names.
// The host aliases it on lo0 for the pod's lifetime (pkg/podnet SetupGuest). The
// address that actually reaches the guest is its macOS-assigned vmnet DHCP lease,
// which is never published. This map is the only place the two meet: keys are
// published addresses, values carry the live lease and the pod's declared ports.
// The port is never rewritten — a backend's port is the guest's real listening
// port, which the lease does not change.
//
// # What one generation drives
//
// Two consumers read the same generation, so they can never disagree about a pod:
//
//   - the dial sites (transportAddr): a VIP connection picked onto a vm pod's
//     published address is dialed at the live lease instead;
//   - the owning Proxy's per-pod relay (podrelay.go): it listens on the published
//     address itself and relays each accepted TCP connection to the lease, which is
//     what makes the pod reachable by a direct dial, from its own host, and from
//     another node over the mesh. A relay whose pod is dropped, or whose lease
//     changed, is closed — its listeners and every connection it relayed — before
//     this call returns, so a caller that drops the override and then removes the
//     pod's alias never leaves a relayed connection open on a departing address.
//
// The feeder is the k3sm assembler, from the guest agent's Health lease report: it
// is the only component that may hold both the runtimed-side guest view and this
// darwin-net table (darwin-net cannot reach for a runtimed type — see the repo DAG).
//
// # The liveness contract (the feeder's obligation, not this table's)
//
// A DHCP lease is not an identity. The feeder must replace an override when the
// pod's lease changes and must drop it when the pod dies — a stale override dials a
// live address that now belongs to a different guest, which is a cross-pod
// misdelivery, not a failed dial. This table cannot detect that: it has no lease
// watch and no liveness signal, and does not invent one. Wholesale replacement is
// what makes the obligation cheap to discharge: pass the full current map on every
// lease report and the previous generation is dropped entire. The relay adds its own
// fail-closed checks on top (podrelay.go): it refuses a live address outside the
// node's vmnet segment, and one two pods claim.
//
// # No fallback, by design
//
// A backend with no override is dialed at its published address — byte-identical to
// the host-process path. For a vm pod with no override that is its own published
// address, where no relay listens, so the dial is refused the way any unreachable
// backend's dial is (logged at Debug). That is the intended outcome: an absent
// override means undialable. The table never substitutes some other address to
// paper over a missing override, because the only candidate is wrong — a stale lease
// pointing at another tenant's guest.
//
// overrides is defensively copied and normalized (v4-mapped-v6 unmapped on both
// addresses; Ports copied, sorted, de-duplicated and stripped of zero; entries with
// an invalid key or Live skipped, mirroring NewPolicyTable's invalid-seed skip), so
// the caller may retain and reuse its map and slices. A nil or empty map clears
// every override.
func (t *RoutingTable) SetTransportOverrides(overrides map[netip.Addr]VMPodTransport) {
	next := make(map[netip.Addr]VMPodTransport, len(overrides))
	for published, tr := range overrides {
		if !published.IsValid() || !tr.Live.IsValid() {
			continue
		}
		next[published.Unmap()] = VMPodTransport{Live: tr.Live.Unmap(), Ports: normalizePorts(tr.Ports)}
	}
	t.mu.Lock()
	t.store(t.load().withTransport(next), true)
	t.mu.Unlock()
}

// normalizePorts returns a sorted, de-duplicated copy of ports without zero, or nil.
func normalizePorts(ports []uint16) []uint16 {
	var out []uint16
	for _, p := range ports {
		if p != 0 {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// store publishes s as the current generation and tells the observer, if any. The
// caller holds mu, so observers see generations in store order. transport reports
// whether s replaced the transport overrides.
func (t *RoutingTable) store(s *routingSnapshot, transport bool) {
	t.snap.Store(s)
	if t.observer != nil {
		t.observer(s, transport)
	}
}

// setObserver installs the generation observer (see the observer field). The
// observer is single-slot and owned by the one Proxy built over this table: a
// second call replaces the first observer, which then stops seeing generations
// (so its relays are no longer retired synchronously). Build one Proxy per table.
func (t *RoutingTable) setObserver(f func(s *routingSnapshot, transport bool)) {
	t.mu.Lock()
	t.observer = f
	t.mu.Unlock()
}

// transportAddr resolves a picked backend's published address to the address the
// dial must use: the live transport override when one is installed for it (keeping
// the published port), otherwise the published address unchanged.
//
// It is called at the dial sites only — proxy.handle for TCP and udpRelay.upstreamFor
// for UDP — never at pick, policy, or affinity time. That split is load-bearing: the
// NetworkPolicy verdict, the deny log, the ClientIP affinity binding and the
// endpoint-set membership all key on the published identity, which is the address
// policies and Services name and the one that survives a lease change. Only the
// packet needs the lease.
func (t *RoutingTable) transportAddr(published netip.AddrPort) netip.AddrPort {
	tr, ok := t.load().transport[published.Addr().Unmap()]
	if !ok {
		return published
	}
	return netip.AddrPortFrom(tr.Live, published.Port())
}

// relayBackendPorts returns, for every published address in s's transport
// overrides, the ports s lists a Ready TCP backend for at that address across
// every Service port (unsorted, possibly repeated; the caller normalizes). It is
// the Service-targeted half of a vm pod relay's port set (an EndpointSlice may
// target a port the pod never declared), built in one scan of the states, off the
// accept path.
func (s *routingSnapshot) relayBackendPorts() map[netip.Addr][]uint16 {
	if len(s.transport) == 0 {
		return nil
	}
	out := make(map[netip.Addr][]uint16, len(s.transport))
	for key, st := range s.states {
		if key.Protocol != netv1.ProtocolTCP {
			continue
		}
		for _, b := range st.all {
			addr := b.addr.Addr().Unmap()
			if _, ok := s.transport[addr]; ok {
				out[addr] = append(out[addr], b.addr.Port())
			}
		}
	}
	return out
}

// classify computes a backend's locality. A zero podCIDR yields LocalityUnknown
// (the fail-open state, whatever the address). Otherwise an address inside the
// node podCIDR is LocalityLocal; this node's own address is LocalityNode; an
// address outside the cluster pod aggregate and outside 127.0.0.0/8 is
// LocalityNodeRouted (another node's address); anything else is LocalityRemote.
// With no nodeAddr / clusterCIDR configured the last two rules are inert. It does
// not lock: every field it reads is fixed before any reconcile runs.
func (t *RoutingTable) classify(addr netip.Addr) Locality {
	if !t.podCIDR.IsValid() {
		return LocalityUnknown
	}
	a := addr.Unmap()
	if t.podCIDR.Contains(a) {
		return LocalityLocal
	}
	if t.nodeAddr.IsValid() && a == t.nodeAddr.Unmap() {
		return LocalityNode
	}
	if t.clusterCIDR.IsValid() && a.IsValid() && !t.clusterCIDR.Contains(a) && !a.IsLoopback() {
		return LocalityNodeRouted
	}
	return LocalityRemote
}

// nodeLocal reports whether a backend of locality l runs on this node — the
// internalTrafficPolicy: Local pool: a same-node pod (LocalityLocal) or an
// endpoint at this node's own address (LocalityNode).
func (l Locality) nodeLocal() bool {
	return l == LocalityLocal || l == LocalityNode
}

// logger returns the table's structured logger, defaulting to slog.Default() when
// unset — never a nil pointer. It guards the table's nil-log vector (the fail-open
// Warn in activePool): proxy.New copies p.table.log = p.log unconditionally after
// options run, so proxy.New(table, WithLogger(nil)) leaves this table's log nil;
// routing that Warn through this accessor keeps the path from a nil-pointer deref
// (never panic in library code — GO-STANDARDS.md §Errors). Proxy.logger is the
// sibling accessor guarding handle's per-connection Debug sinks.
func (t *RoutingTable) logger() *slog.Logger {
	if t.log == nil {
		return slog.Default()
	}
	return t.log
}

// ErrNoBackends is returned by Pick when a key has no Ready backends. The proxy
// translates it into a refused/timed-out connection (there is nowhere to steer).
var ErrNoBackends = fmt.Errorf("proxy: no ready backends for service port")

// ErrNoLocalBackends is returned by Pick for an internalTrafficPolicy: Local port
// whose Ready backends are all known-remote (the node has no local endpoint) under
// a valid node podCIDR. It is the faithful upstream drop: the proxy closes the
// accepted connection rather than spilling node-local traffic across the mesh, so a
// pod that requested same-node endpoints never silently reaches another node. It is
// distinct from ErrNoBackends (no Ready endpoints at all) and never occurs under an
// unknown podCIDR — that path fails open to all backends (see Pick).
var ErrNoLocalBackends = fmt.Errorf("proxy: no node-local backends for internalTrafficPolicy:Local service port")

// warnDrop reports a connection dropped on key for reason (ErrNoBackends or
// ErrNoLocalBackends). It logs at Warn once per (key, backend-set generation) and
// returns true for that one call; every other drop of the same generation returns
// false so the caller keeps its per-connection Debug line. A later, different
// backend set or policy is a new generation and warns again, but never sooner
// than dropWarnFloor after the key's previous Warn.
//
// The common case reads the current portState lock-free and claims the
// generation with a compare-and-swap. A key whose set is empty has no portState;
// that cold path reads its keyMeta under mu. A key with no keyMeta at all was
// never installed or was just deleted (a connection racing the listener close),
// and is not warned about.
func (t *RoutingTable) warnDrop(key PortKey, external bool, reason error, now time.Time) bool {
	var (
		m              *keyMeta
		gen            uint64
		policy         trafficPolicy
		all, nodeLocal int
	)
	if st := t.load().states[key]; st != nil && st.meta != nil {
		m, gen, policy, all, nodeLocal = st.meta, st.gen, st.policy, len(st.all), len(st.locals)
	} else {
		t.mu.Lock()
		m = t.meta[key]
		if m != nil {
			gen, policy = m.gen, m.policy
		}
		t.mu.Unlock()
	}
	if m == nil || !m.claimDropWarn(gen, now) {
		return false
	}
	t.logger().Warn("service port is dropping connections: no backend to route to",
		"vip", key.String(),
		"service", serviceRef{Namespace: m.namespace, Name: m.name}.String(),
		"policy", policy.String(),
		"backends", all,
		"localBackends", nodeLocal,
		"external", external,
		"generation", gen,
		"reason", reason.Error())
	return true
}

// activePool returns the policy-correct backend pool for st together with a
// membership set over that exact pool, or an error that must be surfaced (never
// masked by a fallback). It is the single selector, parametrized by a scope rather
// than forked: activePool is not bypassed for NodePort — PickStickyCluster calls it
// with external=true — so the Ready-set selection can never drift between the
// ClusterIP and NodePort paths.
//
//   - external (the *:NodePort accept path, PickStickyCluster): the full Ready set
//     (all / allSet), unconditionally. externalTrafficPolicy governs NodePort and
//     its default (Cluster) routes to all backends; internalTrafficPolicy:Local
//     governs the ClusterIP (east-west) path only (KEP-2086), so it is ignored
//     here — a NodePort connection is never dropped for lack of a node-local
//     backend.
//   - internal + trafficCluster (Pick/PickSticky): the full Ready set (all / allSet).
//   - internal + trafficLocal under a valid podCIDR: the node-local subset (locals /
//     localSet), or ErrNoLocalBackends when that subset is empty — the faithful
//     upstream drop, never a spill to a remote backend.
//   - internal + trafficLocal under a zero/invalid podCIDR: locality is unknowable, so
//     it fails open to the full set and warns once per backend set (degrade-to-Cluster,
//     never a blackhole). The fail-open is on !podCIDR.IsValid() only — a valid but
//     wrong prefix still drops, since podCIDR drives lo0 alias allocation.
//
// The set is returned so PickSticky can re-validate a cached binding against the live
// pool in O(1). activePool takes no lock: st is immutable but for its atomics, and
// the warn-once is a compare-and-swap, so exactly one caller logs per backend set.
func (t *RoutingTable) activePool(key PortKey, st *portState, external bool) ([]backend, map[netip.AddrPort]struct{}, error) {
	pool, set := st.all, st.allSet
	if external {
		// External (NodePort) scope: externalTrafficPolicy governs, and its default
		// (Cluster) routes to all Ready backends. Return the full pool before the
		// iTP:Local branch so an iTP:Local Service with no node-local backend still
		// serves its NodePort — iTP governs the ClusterIP path only (KEP-2086).
		return st.all, st.allSet, nil
	}
	if st.policy == trafficLocal {
		if t.podCIDR.IsValid() {
			// Locality is known: steer only to node-local backends, dropping when none
			// are local rather than spilling across the mesh.
			if len(st.locals) == 0 {
				return nil, nil, ErrNoLocalBackends
			}
			pool, set = st.locals, st.localSet
		} else if st.warned.CompareAndSwap(false, true) {
			// Locality is unknowable (zero/invalid podCIDR): fail open to all backends
			// and warn once per backend set, so an unset/malformed podCIDR degrades
			// iTP: Local to Cluster loudly instead of blackholing it. The CAS makes the
			// once exact under concurrent picks with no lock.
			t.logger().Warn("internalTrafficPolicy:Local routing degraded to Cluster: node podCIDR is unset/invalid so backend locality is unknown; routing to ALL backends instead of dropping",
				"key", key.String(), "backends", len(st.all))
		}
	}
	return pool, set, nil
}

// roundRobin returns the next backend in pool and advances st's per-key cursor so
// successive calls fan out. pool must be non-empty (activePool guarantees it for a
// non-error return). Lock-free: one atomic add claims a slot, so concurrent picks
// each get a distinct cursor value and the fan-out stays exact.
func (t *RoutingTable) roundRobin(st *portState, pool []backend) backend {
	return pool[(st.cursor.Add(1)-1)%uint64(len(pool))]
}

// Pick selects the next backend for key using round-robin, advancing a per-key
// cursor so successive calls fan out across the active pool. It is the ClusterIP
// (internal / east-west) accept-path selector: deterministic given a known call
// count, which is what makes the distribution table-assertable. Pick is round-robin
// only; ClientIP session affinity layers on top via PickSticky (affinity.go). Both
// ClusterIP selectors call activePool with the internal scope (external=false), so
// round-robin and sticky selection can never diverge on which backends are eligible;
// the NodePort path is PickStickyCluster, which calls the same activePool with the
// external scope (forcing the Cluster pool, ignoring internalTrafficPolicy:Local).
//
// The active pool depends on the key's traffic policy:
//
//   - trafficCluster (the default): round-robin over all Ready backends.
//   - trafficLocal under a valid podCIDR (locality is known): round-robin over the
//     precomputed node-local subset; if it is empty (every backend is known-remote)
//     return ErrNoLocalBackends so the proxy drops the connection — the faithful
//     upstream no-fallback, not a spill to a remote backend.
//   - trafficLocal under a zero/invalid podCIDR (locality is unknowable — every
//     backend is LocalityUnknown): fail open to all backends and emit a loud,
//     throttled Warn. LocalityUnknown is not the same as no-local; dropping here
//     would blackhole every internalTrafficPolicy: Local Service on a node with
//     an unset/malformed/mismatched podCIDR. Degrading to Cluster keeps the Service
//     reachable and makes the misconfiguration observable.
//
// Pick returns ErrNoBackends when the key has no Ready backends at all.
func (t *RoutingTable) Pick(key PortKey) (backend, error) {
	st, pool, _, err := t.scoped(key, false)
	if err != nil {
		return backend{}, err
	}
	return t.roundRobin(st, pool), nil
}

// scoped resolves key in the current generation to its portState, the pool the
// scope selects, and the membership set the sticky path re-validates against. It is
// the shared prologue of Pick and pickStickyScoped: ErrNoBackends for an absent or
// empty key, and activePool's own error otherwise — an internal-scope iTP:Local port
// with no node-local backend is a drop that propagates, never a fallback to a stale
// binding (that would spill node-local traffic to a remote). An empty pool is also
// ErrNoBackends: activePool's non-error return is non-empty today, but a future
// subset scope could empty it, and roundRobin's cursor%len must never divide by zero.
func (t *RoutingTable) scoped(key PortKey, external bool) (*portState, []backend, map[netip.AddrPort]struct{}, error) {
	st := t.load().states[key]
	if st == nil || len(st.all) == 0 {
		return nil, nil, nil, ErrNoBackends
	}
	pool, set, err := t.activePool(key, st, external)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(pool) == 0 {
		return nil, nil, nil, ErrNoBackends
	}
	return st, pool, set, nil
}

// PickAt selects the backend at index i modulo the Ready-set size, without
// touching the round-robin cursor or applying the traffic policy. It is the
// explicit-index picker the unit tests use to assert the exact backend for a given
// index over the full set, decoupling distribution assertions from call ordering.
// It returns ErrNoBackends when the key has no Ready backends.
func (t *RoutingTable) PickAt(key PortKey, i uint64) (backend, error) {
	st := t.load().states[key]
	if st == nil || len(st.all) == 0 {
		return backend{}, ErrNoBackends
	}
	return st.all[i%uint64(len(st.all))], nil
}

// Backends returns a copy of the Ready backend set for key, in deterministic
// (sorted) order. It is used by tests and diagnostics; the returned slice is
// owned by the caller.
func (t *RoutingTable) Backends(key PortKey) []backend {
	var bes []backend
	if st := t.load().states[key]; st != nil {
		bes = st.all
	}
	out := make([]backend, len(bes))
	copy(out, bes)
	return out
}

// Len reports the number of Ready backends for key.
func (t *RoutingTable) Len(key PortKey) int {
	if st := t.load().states[key]; st != nil {
		return len(st.all)
	}
	return 0
}
