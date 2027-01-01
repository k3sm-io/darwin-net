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

// Package proxy is k3sm's userspace Service proxy: the macOS-native analog of
// kube-proxy (which is Linux-only and never built here). It owns one listening
// socket per ClusterIP:port — bound on a dedicated lo0 alias so loopback stamps
// the VIP as the source identity — plus NodePort sockets when a port declares
// one, and L4-load-balances accepted connections to the Ready
// backends watched from the Services/EndpointSlices APIs.
//
// # Layers
//
//   - RoutingTable (routing.go) is the pure-logic core: ClusterIP:port → ordered
//     Ready backends, with a deterministic round-robin picker (Pick), an
//     explicit-index picker (PickAt) for table-assertable distribution, and a
//     ClientIP-session-affinity picker (PickSticky, affinity.go) layered over the
//     same activePool policy. Only Ready endpoints are admitted (SetEndpoints
//     filters at the single admission point), and an endpoint at a loopback,
//     unspecified, link-local, multicast or broadcast address is refused there with
//     a Warn, except the fixed apiserver backend pinned by WithStaticBackends. It
//     carries no sockets and no client-go types, so its behavior is fully
//     unit-tested.
//   - aliasManager (alias.go) abstracts lo0 alias create/teardown. The production
//     lo0AliasManager shells out to `ifconfig lo0 alias <ip>/32`; it is root-gated,
//     so in deployment the proxy plumbs VIP aliases through the root netd daemon
//     (WithNetdHelper) or runs the manager directly as root. Unit tests use the
//     rootless noopAliasManager; the root-gated integration test creates real lo0
//     aliases for 127.0.0.x VIPs (on Darwin only 127.0.0.1 is bindable without an
//     alias) for a faithful per-VIP source-identity rehearsal.
//   - Proxy (proxy.go) owns the sockets and enforces per-VIP serialization: each
//     ClusterIP:port is reconciled by exactly one worker goroutine fed by a
//     per-key channel, so a Service event and an EndpointSlice event for the same
//     port can never race two owners onto one socket or close a live listener.
//   - serviceToVIP / endpointsForPort (translate.go) are pure translators from
//     corev1.Service / discoveryv1.EndpointSlice to the netv1 contract types, so
//     the watch→proxy mapping (including the Ready-condition handling) is
//     table-testable without an apiserver.
//   - Watcher (watch.go) is the production seam: client-go shared informers feed
//     Service/EndpointSlice events into Proxy.Reconcile. The per-VIP worker above
//     serializes delivery, not the recompute that produces what is delivered — the
//     Watcher's own per-Service stripe lock keeps a stale snapshot from landing on
//     top of a fresh one. A port that leaves a Service is torn down like a deleted
//     one: its listener closes, so no new connection is accepted, and its UDP flows
//     end. TCP connections it already accepted are not closed and run on while the
//     VIP keeps its alias, which is until the Service's last port closes.
//
// # Accept errors
//
// A loop that accepts connections (ClusterIP, NodePort and vm pod relay listeners)
// or reads the UDP VIP socket ends only when its socket is closed on purpose. A
// temporary error, such as running out of file descriptors, is retried with a
// back-off and logged at a limited rate (retryListener). On any other error the loop
// closes the socket, so the kernel stops completing handshakes nobody accepts, and
// the socket's owner (the port worker, or the vm pod relay's reconcile) opens it
// again after a delay. Only the broken socket is closed: the port's other
// listeners, a NodePort's other addresses and other pods' relays go on.
//
// # NodePort
//
// A Service port with a non-zero NodePort additionally opens NodePort TCP
// listeners that L4-load-balance to all Ready backends. By default that is one
// *:NodePort listener on the wildcard, so every node interface answers (the
// upstream default). WithNodePortAddresses replaces the wildcard with an
// address set — the kube-proxy --nodeport-addresses analog, resolved by
// ResolveNodePortAddresses from a CIDR list or the NodePortPresetLocal preset
// (loopback plus the node's own address) — and each NodePort then binds every
// address in the set or none. The set can be swapped while the proxy runs
// (PrepareNodePortAddresses, then Commit or Abort): every open NodePort binds
// the new addresses first, all or nothing across NodePorts, and only a commit
// closes the addresses that left the set. When a Service port's nodePort changes
// or goes away, its old NodePort listeners are closed and the new ones opened
// without touching its ClusterIP listener; a nodePort still held by the port it is
// moving from is retried until it is free. Closing a listener never closes the
// connections it accepted. NodePort listeners are bound in-process (a plain
// net.Listen); they never go through the root netd helper — a >=1024 port needs
// no privilege, so there is no helper NodePort path.
//
// Every IPv4 listener (NodePort, ClusterIP, the vm pod relay) is IPv4-only
// (netbind.Family: "tcp4"/"udp4"), because on macOS a dual-stack wildcard binds
// beside an IPv4-only process already holding the port and so cannot detect it.
//
// The NodePort path is externalTrafficPolicy: Cluster and is a distinct selector from
// the ClusterIP path: it calls RoutingTable.PickStickyCluster (the external scope of
// the shared activePool), which routes to every Ready backend and ignores
// internalTrafficPolicy: Local. internalTrafficPolicy governs the ClusterIP
// (east-west) path only, externalTrafficPolicy governs NodePort (KEP-2086), so an
// iTP:Local Service still serves its NodePort to all backends rather than dropping
// when the node has no local endpoint — the NodePort listeners no longer share the
// ClusterIP's iTP:Local filter.
//
// ClientIP session affinity is applied on the NodePort path too, over the
// Cluster pool: PickStickyCluster is PickSticky's external-scope sibling (both are
// thin wrappers over pickStickyScoped), so a sessionAffinity: ClientIP Service pins
// each client IP to a backend from the full Ready set — the iTP:Local subset never
// applies to NodePort. The bindings share the port's table-level sub-map with the
// ClusterIP path (same PortKey; see pickStickyScoped). One divergence remains:
//
//   - externalTrafficPolicy: Local is not honored — the userspace splice opens a
//     fresh backend connection and so does not preserve the external client's source
//     IP (the precondition Local relies on), so an eTP:Local Service gets Cluster
//     behavior on its NodePort. The Watcher surfaces this at the datapath: onService
//     reads eTP only to emit a once-per-episode throttled Warn when a Service
//     requests eTP:Local on a served NodePort — it never changes routing. That
//     datapath Warn complements k3sm's admission-side VAP
//     pkg/policy.EnsureExternalTrafficPolicyLocalWarn, giving node-local
//     observability at the exact point traffic diverges as defense-in-depth for this
//     independent module.
//
// Security caveat: internalTrafficPolicy:Local is not a mesh-containment boundary for
// a Service that also exposes a NodePort. The NodePort listeners are reachable over
// the wireguard mesh and lo0 (the wildcard, or a set naming the node address), and PickStickyCluster routes to remote
// backends, so any pod that can dial nodeIP:NodePort reaches remote backends the
// iTP:Local ClusterIP path would drop. iTP:Local bounds only the ClusterIP (east-west)
// selector, never the NodePort surface — treat it as a routing policy, not an isolation
// control.
//
// A note on the iTP:Local fail-open (ClusterIP path): the degrade-to-Cluster fires
// only on !podCIDR.IsValid() (an unset/malformed podCIDR) — a valid but wrong prefix
// still drops, because podCIDR drives lo0 alias allocation, so a valid prefix that
// misclassifies every backend as remote is precluded by construction.
//
// NodePort is TCP only: the ClusterIP UDP datagram relay (below) is built, but the
// UDP NodePort is deferred, because a wildcard *:NodePort UDP reply re-selects its
// source by route lookup on a multi-homed node (the client would see the wrong
// source IP and drop it). Typical SSH and gRPC NodePorts are TCP, so UDP
// NodePort is not claimed.
//
// # Locality (load-bearing only for internalTrafficPolicy: Local)
//
// Backend locality (local lo0 pod IP, remote pod over the wireguard mesh, this
// node's own address, or another node's address) is computed proxy-side from the
// node podCIDR, this node's address (WithNodeAddress) and the cluster pod
// aggregate with cheap comparisons — no getifaddrs scan per connection. For
// cluster-default Services it does not steer: cross-node steering is done by the
// per-peer kernel routes the mesh installs on the utun (pkg/mesh), and Pick
// round-robins over every Ready backend regardless of locality. Loopback is
// classified remote, which is harmless because the dial scoping binds the mesh
// source only inside the pod aggregate; infra VIPs stay node-local for free
// because the mesh routes only peer pod /24s to the utun, so 10.43.0.10 /
// 10.43.0.1 are never steered over it. A node-address endpoint (a hostNetwork
// pod, podIP == nodeIP) is LocalityNode on this node and LocalityNodeRouted on
// another, and is always dialed without the mesh-egress source (see egressScope).
//
// Locality is load-bearing for two decisions: the per-dial mesh-egress source
// (only LocalityRemote binds it), and internalTrafficPolicy: Local backend
// selection under a valid node podCIDR (routing.go Pick). There the table filters
// to the node-local subset (LocalityLocal and LocalityNode), dropping (ErrNoLocalBackends → the
// listener closes the accepted conn) when no backend is node-local — the faithful
// upstream no-fallback. Under a zero/invalid podCIDR (locality is unknowable) Pick
// fails open to all backends with a loud Warn rather than blackhole the Service.
// Two divergences from upstream kube-proxy are documented:
//
//   - k3sm derives locality from the endpoint address (podCIDR.Contains, or
//     equality with this node's address), not upstream's endpoint.nodeName ==
//     thisNode. This is faithful for pod-backed Services — every pod is an lo0
//     alias IP inside the node podCIDR by construction — and for a hostNetwork
//     endpoint at this node's address; it would still misclassify a host-network
//     endpoint at a secondary node address that WithNodeAddress does not name.
//   - On a no-local-backend drop the userspace listener has already accepted the
//     TCP connection, so the client sees connect-then-RST rather than upstream's
//     iptables SYN-drop. This is immaterial to conformance: reachability fails
//     either way, only the L4 shape of the failure differs.
//
// internalTrafficPolicy: Local is routing/affinity, NOT a tenancy boundary: a
// same-node pod can still reach any backend by dialing the pod IP or a NodePort
// directly. It steers Service-VIP traffic; it does not isolate.
//
// # Infra-VIP exemption (per-node resolver)
//
// k3sm runs a per-node resolver (the in-process k3sm/pkg/netserve resolver) on
// every node bound directly to the kube-dns VIP (10.43.0.10) for 53/TCP and
// 53/UDP, so cluster DNS is always answered node-locally over loopback and never
// crosses the mesh. WithInfraVIPExemptions registers that VIP so the proxy yields
// ownership of it entirely — no lo0 alias, no socket, no routing entry — which is
// what keeps the proxy from colliding with the resolver on 10.43.0.10:53
// (EADDRINUSE). The exemption is keyed on the VIP address, so it covers both
// 53/TCP and 53/UDP; a normal ClusterIP Service is unaffected. The node-local
// kubernetes (10.43.0.1) endpoint uses the same step-aside mechanism, but its
// endpoint rewrite is k3sm-owned — darwin-net supplies the DNS-VIP
// default (pkg/dns.DefaultDNSVIP) and this exemption seam.
//
// # UDP datagram relay (ClusterIP) + idle-flow GC
//
// A ClusterIP UDP Service is served by a connectionless datagram relay
// (udprelay.go); there is no Accept/CloseWrite. One dispatcher goroutine reads
// datagrams on the VIP UDP socket (bound on the specific lo0 alias, mirroring the
// TCP specific-bind) and, per client 5-tuple: (a) selects a backend once via the
// routing table (Pick — the relay never re-picks per datagram), (b) opens a
// connected per-flow upstream UDP socket, (c) forwards the datagram, and (d) spawns
// a reader that writes each backend response back to the client with the VIP as the
// source. A sweeper goroutine expires a flow after udpFlowIdleTimeout of two-way
// silence (Linux conntrack-UDP / kube-proxy's userspace udpIdleTimeout) so cached
// sockets and the backend selection do not pin to a dead client. The flow table is
// bounded (MaxUDPFlows): same-node pods share one trust domain with no per-pod
// isolation, so ephemeral-source-port churn from one pod must not exhaust fds and
// goroutines for every Service the proxy owns — on saturation a new flow is dropped
// (a throttled Warn), never a live one evicted.
//
// # UDP fair-share + fd budget
//
// Further admission gates harden the relay against one same-node pod monopolizing a
// VIP or exhausting the co-resident control plane's fds. A per-source sub-cap
// (maxUDPFlowsPerSource = MaxUDPFlows/4) bounds any single source IP's concurrent
// flows per VIP, so a pod cycling ephemeral source ports cannot fill a VIP's whole
// table and starve every other pod's access to that Service. A relay-global budget (a
// mutex-guarded udpBudget shared by every per-VIP relay via New) then enforces two
// more caps under one lock: it bounds concurrent upstream sockets across all relays
// (so the datagram relays cannot jointly exhaust the process fd table) and bounds any
// one source IP's flows across all VIPs (maxPerSource = maxTotal/4, the
// per-source-global fair share), so a pod fanning flows across N distinct VIPs cannot
// consume the whole global budget and starve every other pod on every VIP. Every
// counter is incremented only at the authoritative second-lock insert and decremented
// only at a flow delete (idle sweep or Close), so an admission that drops a flow never
// mis-accounts and a doomed dial is still rejected with the socket closed (no fd leak
// on rejection). reserve is all-or-nothing (it moves the global-total and per-source
// counts together, never split), because a partial reserve with a rollback would be
// the counter-leak shape that permanently locks a source out on every VIP.
//
// The budget is a static reservation of the relay's fd slice, not a live whole-daemon
// governor: TCP proxy handles and the kine/apiserver clients spend from the same
// process fd table, uncounted here. Its default is half the smaller of the enforced
// soft RLIMIT_NOFILE and kern.maxfilesperproc, floored at MaxUDPFlows so a low launchd soft limit never regresses a
// single VIP below its per-VIP capacity; the k3sm assembler — which alone sees
// the whole process fd table — sizes it via WithUDPFlowBudget, because a leaf
// subsystem must not unilaterally partition a process-global resource. The
// per-source caps are DoS-resistance / fairness within the same-node shared trust
// domain, not tenant isolation: same-node pods share one trust domain (no per-pod
// uid) and a source-spoofing pod evades the per-source bucket — untrusted workloads
// belong in a vm RuntimeClass.
//
// Like the TCP splice the relay re-originates traffic (Cluster policy): it does not
// preserve the client pod source IP. On a multi-node mesh an upstream socket is
// source-bound to the node's mesh-egress /32 (WithMeshEgressSource) — or wireguard
// would drop the cross-node return datagram — but only for a cross-node pod
// destination: the bind is destination-scoped and both protocols share one
// predicate (egressScope.sourceFor), so a same-node, node-LAN, loopback or
// unclassifiable destination keeps kernel default source selection on the datagram
// path exactly as it does on the stream path. The UDP path cannot reuse the mesh
// TCP dialer because a *net.TCPAddr LocalAddr fails to dial "udp", so it builds a
// *net.UDPAddr from that same verdict. The relay has no conntrack-style flush, so a flow
// stays pinned to its picked backend until idle GC reaps it, even if that endpoint
// is removed mid-flow.
//
// Deferred: UDP NodePort (a wildcard *:NodePort UDP reply re-selects its
// source by route lookup on a multi-homed node → wrong source IP → the client drops
// it; honoring it needs IP_RECVDSTADDR/IP_SENDSRCADDR) and privileged (<1024) UDP
// via the netd helper (the binder seam returns net.Listener/FileListener — stream
// only — and cannot adopt a datagram fd, so a <1024 UDP ClusterIP without root
// surfaces an honest net.ListenUDP EACCES rather than a helper-bound socket).
// The cluster-DNS VIP (10.43.0.10:53) never reaches the relay: the address-keyed
// infra-VIP exemption (WithInfraVIPExemptions) steps the proxy aside before any
// worker is created, so a legitimate user UDP Service on a non-exempt VIP is relayed
// while kube-dns stays node-local on its own resolver.
//
// # TCP segment clamp
//
// Every backend dial goes through a tcpseg.Dialer and both stream listeners (the
// ClusterIP listener and the *:NodePort listener) are wrapped with
// tcpseg.WrapListener, so both legs of a splice have their TCP segment size lowered
// to the mesh MSS right after connect. A connection to a pod or VIP negotiates over
// lo0 (MTU 16384); if the destination's alias disappears mid-connection the flow
// re-routes onto the mesh utun, and an lo0-sized segment there overruns the
// skywalk netif's GSO buffer. TestBackendDialsClampTCPMaxSeg pins that no dial in
// this package bypasses the clamp; the UDP relay is exempt (datagrams carry no
// MSS).
//
// # ClientIP session affinity (TCP)
//
// A Service with sessionAffinity: ClientIP pins every connection from one client IP
// to the same backend. The Watcher reads svc.Spec.SessionAffinity (+
// SessionAffinityConfig.ClientIP.TimeoutSeconds, nil-safely defaulted to 3h — never
// infinite) in serviceToVIP and threads it, like internalTrafficPolicy, to the
// routing table; netv1 carries no SessionAffinity field (only the proxy consumes it).
// The TCP accept path calls RoutingTable.PickSticky (proxy.handle) instead of Pick.
//
// PickSticky is a cache over Pick, not a replacement for its policy: it shares the
// same activePool (the Ready + internalTrafficPolicy:Local-filtered pool with the
// fail-open/ErrNoLocalBackends semantics), so a sticky pick and a round-robin pick can
// never disagree on which backends are eligible. A binding is reused only when the
// bound backend is still in the live active pool (re-validated in O(1) against a
// precomputed membership set) and within the idle TTL; a backend that went unready or
// (under iTP:Local) left the node-local subset is re-picked, never reused, so affinity
// never dials a dead backend nor spills node-local traffic across the mesh, and a
// port with no node-local backend left drops (ErrNoLocalBackends). The binding map is
// table-level (guarded by the routing lock, folded in so there is no second lock to
// order), so it survives endpoint churn — SetEndpointsPolicy replaces the portState on
// every reconcile, which would wipe a per-portState map. Bindings are idle-swept by a
// single Proxy-owned ticker (SweepExpired is a pure, clock-injected table method — the
// table stays goroutine-free) and bounded per port, and are purged when affinity is
// toggled off or the port is deleted so a re-enable never resurrects stale stickiness.
//
// Two limitations are documented:
//
//   - Cross-node fidelity: affinity keys on the source IP this proxy sees. Same-node
//     ClusterIP traffic arrives on loopback carrying the real pod lo0 IP (faithful),
//     and the NodePort path applies the same ClientIP affinity over the Cluster pool.
//     But cross-node mesh-forwarded traffic is re-originated from the peer
//     node's mesh-egress /32 (the userspace splice does not preserve the client src IP
//     — the k3sm repository's docs/DESIGN.md §5b), so all cross-node clients behind one peer collapse to a single,
//     coarse affinity binding (still re-validated to a Ready backend on every hit,
//     never a wrong route). This is a userspace-L4 limitation, not a bug.
//   - UDP affinity is deferred (TCP-only). The ClusterIP UDP relay reuses a
//     backend per client 5-tuple for the life of a flow, but that is flow-affinity,
//     not per-client-IP sessionAffinity: it keys on the full 5-tuple (not the IP
//     alone) and does not span reconnects. udprelay.go still calls Pick, unchanged.
//
// # Published identity vs live transport — the vm-pod two-address seam
//
// A backend's address in the routing table is its published identity: what the
// EndpointSlice carries, what cluster DNS answers, what status.podIP reports, and
// what a NetworkPolicy names. For a host-process pod that address is also where the
// bytes go — it is a /32 alias the host owns on lo0 and the pod's own sockets bind.
// For a vm-RuntimeClass pod it is not: the guest sits behind a NAT attachment, and
// the address that actually reaches it is the guest's macOS-assigned vmnet DHCP
// lease, which is never published. The pod's node still aliases the published /32
// on lo0 for the pod's lifetime (pkg/podnet SetupGuest), so the address is live on
// that node and the mesh's route for the node's /24 delivers to it.
//
// RoutingTable.SetTransportOverrides is the one seam where those two meet — a
// published-to-live address map, replaced wholesale, consulted only at the dial
// sites (proxy.handle for TCP, udpRelay.upstreamFor for UDP; both protocols, so a vm
// backend cannot be reachable over one and blackholed over the other). Pick, the
// NetworkPolicy verdict, the deny log and the ClientIP affinity binding all keep
// using the published address, because that is the stable identity a lease change
// must not disturb. A backend with no override is dialed exactly as before, which is
// what leaves every host-process pod untouched; for a vm pod an absent override
// means undialable, and the dial fails as any unreachable backend's does — the table
// never substitutes an address to paper over a missing lease. The feeder exists,
// and is scoped to vm-RuntimeClass pods only: k3sm's provider runs
// transportFeed.observe (pkg/provider/transportoverride.go), which is called
// from observeTransport on every runtime status observation and republishes
// SetTransportOverrides with the whole published-to-live map whenever a pod's
// pair changes. observeTransport itself is fed by runtimed's guest lease
// (pkg/runtime/podstatus.go, GuestTransportAddress), which the runtime polls
// from the guest agent's Health report every 5 seconds (defaultGuestLeasePoll),
// backing off to at most a minute while the guest agent is unreachable
// (guestLeasePollMaxBackoff). So a reader should expect a vm backend to become
// dialable up to one poll interval after the Pod reports Ready, and later than
// that only while the poll is backing off; an absent lease still means
// undialable, never a substitute address. The gate is the pod's RESOLVED
// backend, not the RuntimeClass it asked for. A host-process pod carries no
// override and no such lag: its dial is exactly as before.
//
// # The published-address relay (podrelay.go)
//
// The override map drives a second consumer: for every vm pod it names, the
// owning Proxy listens on the pod's published address itself — that specific
// address, never a wildcard, through the same binder as every other proxy
// listener — and relays each accepted TCP connection to live:port, dialed through
// the segment-clamped default-source dialer (tcpseg). That is what makes a vm pod's
// status.podIP answer a direct dial: from its own host, from a pod on the same
// node, and from another node, whose traffic to this node's /24 arrives over the
// mesh at the alias. The port set is the pod's declared TCP container ports
// (VMPodTransport.Ports) together with every port this node's routing table lists
// a TCP backend for at the published address, so a Service whose EndpointSlice
// targets an undeclared port is still reachable through it. Per connection the
// relay refuses a client inside the vmnet segment (a guest must not reach a
// sibling, or itself, through the host) and applies the NetworkPolicy verdict
// against the published address and port, as the VIP path does after its pick.
//
// The relay's lifetime is the override's: a generation that drops a pod or
// changes its lease closes that pod's listeners and every connection it was
// relaying before SetTransportOverrides returns, so the caller can drop the
// override and then remove the alias without leaving a relayed connection on a
// departing address. The node acts on a guest-reported lease, so an override is
// refused outright (no relay, a throttled Warn naming the pod) when its live
// address is outside the node's vmnet segment (WithVMNetPrefix, defaulting to the
// policy table's seed), is the segment's network, gateway or broadcast address,
// equals the published address, or is claimed by two pods in one generation, or
// when its port set exceeds MaxRelayPorts (no truncated subset); a node with no
// vmnet segment relays nothing. A refusal closes an existing relay synchronously,
// in the same call, even when the pod's own lease did not change.
//
// The live lease is the guest agent's own report, not something the host
// observes. A guest that reports a neighbour's lease therefore makes both pods'
// overrides claim one address, and both relays are refused: the outcome is fail
// closed, never a connection delivered to the wrong guest, but it means one
// guest can deny its neighbour's relay until the false report stops. Guest-to-
// guest traffic on the vmnet segment itself is not controlled by k3sm; the relay's
// refusal of a vmnet-segment client only stops a guest reaching a sibling through
// the host.
//
// The ceilings, against a native pod that owns its /32 outright:
//
//   - A port that is neither declared nor targeted by a Service has no listener,
//     so a dial to it is refused (RST). A native pod answers on any port it binds.
//   - UDP is not relayed. A vm pod's UDP is reachable only through a Service VIP
//     (the UDP relay's override-aware upstream), never at its published address.
//   - Source loss: the relay re-originates the connection, so the guest sees the
//     vmnet gateway as every client's address, not the caller's pod IP.
//   - NetworkPolicy stays the VIP-mediated hint described below. The relay applies
//     the verdict at its accept, but a dial of the live lease from the host itself
//     never transits it, the same bypass a direct pod-IP dial is for a native pod;
//     the hint is not isolation for either class.
//
// # NetworkPolicy L4 subset — VIP-mediated ingress hint, NOT isolation
//
// PolicyTable (policy.go) + PolicyWatcher (policywatch.go) add an
// upstream-faithful restriction of NetworkPolicy ingress enforcement at the
// userspace proxy's accept paths. The verdict is per (source addr, picked backend
// pod IP, backend port), evaluated after the routing table picks the backend —
// TCP in handle post-Pick, UDP at relay flow admission (the once-per-flow pick in
// upstreamFor; a denied flow is never created) — never per VIP/Service, because
// one Service can front policy-heterogeneous pods. Semantics: a backend no policy
// selects is allowed (default-allow-unless-selected); a selected backend admits a
// source iff any policy's resolved ingress rule matches source and port (union of
// allows); otherwise deny. The PolicyWatcher resolves selectors (NetworkPolicy +
// Pod + Namespace informers — namespaceSelector matches namespace labels) into
// concrete /32 source sets and port sets via a debounced full recompute
// (policyRecomputeDebounce; O(policies × pods) is microseconds at k3sm scale and
// wholesale replacement keeps the table trivially consistent), installed
// atomically via PolicyTable.Update. Convergence after an API change is bounded
// by informer latency plus the debounce window; the table is empty (allow
// everything) until WaitForCacheSync — fail-open, never a partial-cache deny.
// An informer that cannot list or watch keeps the table in that state; the
// watcher reports it with its own handler (one Warn naming the resource and the
// fail-open consequence, a re-warn at most every ten minutes while it persists,
// one Info on recovery) instead of client-go's per-retry log line.
//
// Node-scoped mode and the worker ceiling: a worker's own identity may list and
// watch only the pods bound to it, so a worker's watcher is built with
// WithPodNodeScope and its Pods informer carries the spec.nodeName field selector
// (Namespaces and NetworkPolicies stay cluster-wide). The worker's table then
// resolves both selected backends and peer sources against its local pods only.
// That is widen-only at this enforcement point, whose clients are local pods and
// whose cross-node traffic arrives from a peer's always-allowed mesh-egress /32:
// a policy selecting a pod on another node is unseen here, and a remote pod IP as
// a source is unknown and fails open. Policies on local backends are enforced as
// on the server; nothing moves from allow to deny relative to the cluster-wide
// view.
//
// The honest ceiling (the per-pod-/32 causal link): once each pod has its own
// /32, direct pod-IP→pod-IP traffic bypasses the userspace proxy entirely — the
// proxy is no longer an L4 chokepoint — so this subset enforces only on traffic
// that transits a Service VIP. All headless/StatefulSet traffic (which resolves
// to pod IPs, never a VIP) bypasses it, as does any direct pod-IP dial. The
// PolicyWatcher Warns once per policy about exactly this. Policies aimed at infra
// VIPs the proxy yields via WithInfraVIPExemptions (the kube-dns VIP, the
// rewritten kubernetes endpoint) are likewise unenforceable — exempt VIPs never
// transit the hooked accept paths. Real tenant isolation (shared lo0 trust
// domain, single _k3sm uid) routes to the vm RuntimeClass, never to this
// hint.
//
// Widen-only discipline: an inexpressible clause may only widen allows, never
// manufacture a deny upstream would not have. Deferred (widened or ignored
// accordingly): ipBlock peers (widen the rule to any-source), all egress rules
// (policyTypes: Egress is ignored entirely; an egress-only policy selects nothing
// for ingress), named ports / endPort ranges / protocol-only port entries (widen
// the rule to any-port), and the rule's protocol field (ignored — a TCP-only
// allow also admits UDP on that port).
//
// Availability guardrails (fail-open by design): loopback sources and the
// constructor-seeded always-allow /32s (node InternalIP, this node's and every
// peer's mesh-egress /32) always pass, so node-origin dialers — the in-process
// Ingress datapath, apiserver webhooks, hostNetwork clients — and re-originated
// cross-node mesh traffic are never locked out by a pod policy (cross-node
// sources collapse to the peer's mesh-egress /32, the same L4 fidelity limit
// session affinity documents, so per-pod cross-node attribution is impossible
// here). An unknown source (not a resolved pod IP, not always-allowed) is allowed
// with a throttled Warn naming it; a deny is a throttled Info. A nil PolicyTable
// (the default — the k3sm assembler opts in via WithPolicyTable) allows
// everything: the feature is strictly additive.
//
// One scoped exception to that fail-open: on a node built with
// NewPolicyTableVMNet, an unknown source inside the configured vmnet segment whose
// destination a policy selects is denied, with its own throttled Warn. That source
// class is the vm pods this node hosts, whose live vmnet lease nothing maps back to
// a pod yet — under the fail-open they would walk past a policy that selects the
// destination, a bypass for exactly the pod class the vm RuntimeClass exists to
// contain. The scoping keeps it a vm-only decision: every other unknown source, and
// every node with no vmnet prefix, keeps the fail-open verbatim. Until the
// lease-to-pod registry lands, a policy `from` rule naming a vm pod's published /32
// cannot admit that pod's live traffic — this deny is what that gap looks like.
package proxy
