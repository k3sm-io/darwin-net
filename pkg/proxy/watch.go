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
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	netv1 "k3sm.io/apis/net/v1"
)

// Watcher drives a Proxy from Kubernetes Service and EndpointSlice informers. It
// is the production watch seam: on every Service or EndpointSlice event it
// recomputes the affected Service's desired state and hands each port, with the
// Service's internalTrafficPolicy, ClientIP affinity and name, to
// Proxy.reconcileServicePort, which routes it to its single per-VIP worker. The informers' shared
// cache makes the recompute cheap; event ordering is irrelevant because every
// recompute derives the FULL desired state from the caches rather than applying a
// delta. An update also settles what the OLD object named and the new one does
// not: the ports a Service no longer has are torn down (onServiceUpdate), and the
// Service an EndpointSlice was relabeled away from is recomputed (onSliceUpdate).
//
// That last property only holds if a recompute's snapshot cannot be overtaken by
// an older one — see reconcileMu, which is what makes it true.
//
// The informers run a 0 resync period, so a watch event the store never received
// is not re-derived by the informers themselves. The anti-entropy pass
// (WithAntiEntropyInterval) is the backstop: it compares an uncached LIST against
// the store, repairs a diverging Service from the live objects, and replaces the
// informers so the store converges. A pass that finds both serving the same ports
// with the same Ready backends and nodePorts also removes the routing-table keys
// that neither explains (dropUnexplained).
type Watcher struct {
	proxy  *Proxy
	client kubernetes.Interface
	log    *slog.Logger

	// inf is the current informer set (factory, Service and EndpointSlice
	// informers). It is replaced only by relist, from the anti-entropy goroutine;
	// every reader loads it once per operation. Event handlers are bound to the set
	// that registered them and ignore events once their set is no longer current,
	// so a retiring set and a syncing one never reconcile.
	inf atomic.Pointer[informerSet]

	// antiEntropy is the interval between anti-entropy passes; zero disables them.
	// lister is the uncached read the pass compares against (clientLister in
	// production). confirmDelay is the pause before a divergence is re-listed and
	// confirmed, so a store merely a watch-latency behind the LIST is not repaired.
	// All three are set at construction and read-only afterwards.
	antiEntropy  time.Duration
	lister       liveLister
	confirmDelay time.Duration

	// episodeRelisted, nextRelist and relistBackoff throttle relist to at most once
	// per divergence episode (a run of consecutive passes that find the store
	// diverging), and no sooner than relistBackoff after the previous relist; one
	// that failed counts for neither, and nextRelistRetry and relistRetryDelay hold
	// off the next attempt instead. They are touched only by the anti-entropy
	// goroutine, so they need no lock. now is the clock they are read against; it is
	// set at construction (tests replace it). relists counts completed relists
	// (diagnostics and tests).
	episodeRelisted  bool
	nextRelist       time.Time
	relistBackoff    time.Duration
	nextRelistRetry  time.Time
	relistRetryDelay time.Duration
	now              func() time.Time
	relists          atomic.Int64

	// divWarned holds the keys whose divergence Warn has fired in their current
	// episode (a key leaves it on the first pass where it no longer diverges);
	// breakerWarned is the same for the repair circuit breaker, per divergence
	// episode. repairedFromLive holds the Services whose table entries were last
	// delivered from a live list rather than the store; once the two views agree
	// again they are re-delivered from the store, so a delete the store saw after
	// the list cannot leave a repaired set behind. All three are touched only by
	// the anti-entropy goroutine.
	divWarned        map[PortKey]bool
	breakerWarned    bool
	repairedFromLive map[string]bool

	// swapMu makes "is my informer set current" and the handler's delivery one
	// step with respect to relist's swap: every handler holds it shared for the
	// whole event, and relist takes it exclusively to swap. So once the swap
	// returns, no handler of the retiring set is mid-delivery and none will start
	// one: a retiring set can never deliver an object older than the current
	// store holds. It never nests inside a reconcile stripe (handlers take it
	// first; the anti-entropy goroutine never holds a stripe while swapping).
	swapMu sync.RWMutex

	// synced is what Synced reports: set once the initial informer set has synced
	// and its store has been applied to the routing table, cleared while a relist
	// replaces the informers (until the fresh set has synced and been applied) and
	// when Run returns. Read lock-free.
	synced atomic.Bool

	// eTPLocalWarned throttles the externalTrafficPolicy:Local-unhonored datapath
	// Warn to once per contiguous eTP:Local-on-NodePort episode, keyed by
	// "namespace/name". It is touched ONLY from onService / onServiceDelete, which
	// are the SAME single Service-informer handler goroutine, so it is race-free by
	// that discipline; reconcileService (also driven by the EndpointSlice informer
	// goroutine) must NOT touch it. eTPMu guards it anyway as defense-in-depth: the
	// single-goroutine property is an implicit client-go behavior, and the failure
	// mode of a future refactor breaking it is a fatal `concurrent map writes` throw
	// that crashes k3sm-netd (a node data-path DoS), so the near-free lock removes
	// the reliance on an un-contracted invariant. A relist moves the handler to a
	// new informer's goroutine; swapMu keeps the two sets' handlers from
	// overlapping, and eTPMu covers the hand-off regardless.
	eTPMu          sync.Mutex
	eTPLocalWarned map[string]bool

	// reconcileMu serializes each Service's SNAPSHOT-AND-DELIVER, striped by
	// Service key (see serviceStripe). Both informer goroutines call
	// reconcileService, and each one reads the EndpointSlice cache and THEN hands
	// the resulting backend set to the per-VIP worker. Those two steps are not
	// atomic, so without this lock a goroutine descheduled between them can deliver
	// a STALE snapshot after a fresher one:
	//
	//	Service handler:  snapshot slices -> [] ......................... send []
	//	Slice handler:            snapshot slices -> [pod] -> send [pod]
	//
	// The worker applies both in arrival order, so the table ends on the empty set
	// and — the informers run a 0 resync period — no informer event recomputes it.
	// The Service blackholes until its next real event: the anti-entropy pass
	// compares the store, not the table, against the API, so it does not see this
	// drift either. The proxy's per-VIP worker serializes DELIVERY, which is not the
	// same guarantee.
	//
	// The anti-entropy repair and the post-relist reconcile take the same stripe,
	// so they too deliver a whole Service's snapshot without being interleaved.
	//
	// The Service object is part of the snapshot: a reconcile not handed the object
	// by its own event reads it from the store under the stripe (reconcileStored).
	// One read before the lock could predate a Service update whose handler has
	// already torn a removed port down, and delivering it would open that port
	// again with nothing left to close it.
	//
	// Striping bounds the contention: only Services that hash together wait on each
	// other. The lock is held across reconcileServicePort, whose sole blocking
	// point is a buffered per-worker channel drained by a loop with no unbounded
	// wait, so it is never held on a network round-trip. It is NOT held while onService runs the
	// eTP Warn (eTPMu is taken and released before this one — the two never nest).
	reconcileMu [reconcileStripes]sync.Mutex

	// static maps "namespace/name" Service keys to a FIXED backend set that
	// replaces the EndpointSlice-derived one for that Service (every port routes
	// to these endpoints; each Endpoint carries its own dial port). It exists for
	// exactly one shape: a backend that CANNOT have an EndpointSlice — upstream
	// validation hard-rejects loopback endpoint addresses on create, so a
	// loopback-advertising single-node apiserver can publish no slice for the
	// kubernetes Service (neither can anyone else on its behalf). Set at
	// construction (WithStaticBackends), read-only afterwards — no lock needed.
	static map[string][]netv1.Endpoint
}

// WatcherOption customizes a Watcher at construction.
type WatcherOption func(*Watcher)

// WithStaticBackends pins the given Services to fixed backend sets, keyed
// "namespace/name". An entry fully replaces the Service's EndpointSlice-derived
// backends: reconciles route every port of that Service to the given endpoints
// (each Endpoint's own Port is the dial port) and ignore any slice that appears.
// Use ONLY for a backend no EndpointSlice can represent (the loopback-bound
// apiserver); everything else must flow from real slices.
func WithStaticBackends(backends map[string][]netv1.Endpoint) WatcherOption {
	return func(w *Watcher) { w.static = backends }
}

// DefaultAntiEntropyInterval is the default period between anti-entropy passes.
const DefaultAntiEntropyInterval = 30 * time.Second

// WithAntiEntropyInterval sets how often the Watcher compares an uncached LIST of
// Services and EndpointSlices against its informer store (default
// DefaultAntiEntropyInterval). Zero or a negative value disables the check.
func WithAntiEntropyInterval(d time.Duration) WatcherOption {
	return func(w *Watcher) { w.antiEntropy = max(d, 0) }
}

// informerSet is one generation of the Watcher's informers. stop is closed (once)
// to stop them, when Run returns or when relist retires the set.
type informerSet struct {
	factory  informers.SharedInformerFactory
	svcs     cache.SharedIndexInformer
	slices   cache.SharedIndexInformer
	stop     chan struct{}
	stopOnce sync.Once
}

// newInformerSet builds unstarted Service and EndpointSlice informers over client,
// with a 0 resync period (see Watcher).
func newInformerSet(client kubernetes.Interface) *informerSet {
	f := informers.NewSharedInformerFactory(client, 0)
	return &informerSet{
		factory: f,
		svcs:    f.Core().V1().Services().Informer(),
		slices:  f.Discovery().V1().EndpointSlices().Informer(),
		stop:    make(chan struct{}),
	}
}

// close stops the set's informers. It is idempotent.
func (s *informerSet) close() {
	s.stopOnce.Do(func() { close(s.stop) })
}

// informers returns the current informer set.
func (w *Watcher) informers() *informerSet {
	return w.inf.Load()
}

// NewWatcher builds a Watcher over client for the given Proxy. It wires Service
// and EndpointSlice informers but does not start them; call Run.
func NewWatcher(client kubernetes.Interface, proxy *Proxy, log *slog.Logger, opts ...WatcherOption) *Watcher {
	if log == nil {
		log = slog.Default()
	}
	w := &Watcher{
		proxy:            proxy,
		client:           client,
		log:              log,
		eTPLocalWarned:   make(map[string]bool),
		antiEntropy:      DefaultAntiEntropyInterval,
		lister:           clientLister{client: client},
		confirmDelay:     antiEntropyConfirmDelay,
		relistBackoff:    relistBackoffInitial,
		relistRetryDelay: relistRetryInitial,
		now:              time.Now,
		divWarned:        make(map[PortKey]bool),
		repairedFromLive: make(map[string]bool),
	}
	w.inf.Store(newInformerSet(client))
	for _, o := range opts {
		o(w)
	}
	return w
}

// Run starts the informers and blocks until ctx is cancelled. It registers event
// handlers that reconcile the affected Service on any Service or EndpointSlice
// change, waits for cache sync, and then runs the anti-entropy pass every
// interval until ctx is done.
func (w *Watcher) Run(ctx context.Context) error {
	set := w.informers()
	if err := w.addHandlers(set); err != nil {
		return err
	}
	set.factory.Start(set.stop)
	if !cache.WaitForCacheSync(ctx.Done(), set.svcs.HasSynced, set.slices.HasSynced) {
		set.close()
		return fmt.Errorf("informer cache sync failed")
	}
	if w.applyStore(ctx, set) {
		w.setSynced(true)
	}
	if w.antiEntropy > 0 {
		w.runAntiEntropy(ctx)
	} else {
		<-ctx.Done()
	}
	// runAntiEntropy has returned, so no relist can swap the set after this load.
	w.setSynced(false)
	w.informers().close()
	return ctx.Err()
}

// Synced reports whether the routing table reflects a fully synced informer
// store: true once the initial Service and EndpointSlice informers have synced
// and every Service in their store has been applied to the table, false before
// that, while a relist is replacing the informers (until the fresh set has
// synced and been applied), and after Run returns. A caller comparing
// Proxy.VIPStates against the API should wait for it. It never blocks.
func (w *Watcher) Synced() bool {
	return w.synced.Load()
}

// setSynced records the sync signal on the Watcher and on its Proxy.
func (w *Watcher) setSynced(v bool) {
	w.synced.Store(v)
	if w.proxy != nil {
		w.proxy.synced.Store(v)
	}
}

// applyStore reconciles every Service in set's store and waits until the proxy's
// workers have installed the result. It reports false if ctx ended first.
func (w *Watcher) applyStore(ctx context.Context, set *informerSet) bool {
	for key := range storeView(set).svcs {
		w.reconcileStored(key)
	}
	if w.proxy == nil {
		return ctx.Err() == nil
	}
	return w.proxy.barrier(ctx) == nil
}

// addHandlers registers the Service and EndpointSlice handlers on set. Each
// handler acts only while set is the current informer set: a set being synced by
// relist stays silent until it is swapped in (relist then reconciles everything
// from it), and a retired set's late events are dropped.
func (w *Watcher) addHandlers(set *informerSet) error {
	// gated and gatedUpdate run fn only while set is current, holding swapMu shared
	// for the whole delivery so relist cannot swap mid-event (see swapMu).
	gatedUpdate := func(fn func(oldObj, obj any)) func(oldObj, obj any) {
		return func(oldObj, obj any) {
			w.swapMu.RLock()
			defer w.swapMu.RUnlock()
			if w.informers() == set {
				fn(oldObj, obj)
			}
		}
	}
	gated := func(fn func(any)) func(any) {
		run := gatedUpdate(func(_, obj any) { fn(obj) })
		return func(obj any) { run(nil, obj) }
	}
	svcHandler := cache.ResourceEventHandlerFuncs{
		AddFunc:    gated(w.onService),
		UpdateFunc: gatedUpdate(w.onServiceUpdate),
		DeleteFunc: gated(w.onServiceDelete),
	}
	if _, err := set.svcs.AddEventHandler(svcHandler); err != nil {
		return fmt.Errorf("add service handler: %w", err)
	}

	onSlice := gated(w.onSlice)
	sliceHandler := cache.ResourceEventHandlerFuncs{
		AddFunc:    onSlice,
		UpdateFunc: gatedUpdate(w.onSliceUpdate),
		DeleteFunc: onSlice,
	}
	if _, err := set.slices.AddEventHandler(sliceHandler); err != nil {
		return fmt.Errorf("add endpointslice handler: %w", err)
	}
	return nil
}

// onService recomputes desired state for a changed Service and reconciles each of
// its ports. It first runs the throttled externalTrafficPolicy:Local observability
// Warn (warnExternalLocal) — done HERE, on the single Service-informer goroutine,
// not in reconcileService (which the EndpointSlice informer also drives on a second
// goroutine, where the throttle map would race). Routing is unchanged by the Warn.
func (w *Watcher) onService(obj any) {
	svc, ok := obj.(*corev1.Service)
	if !ok {
		return
	}
	w.warnExternalLocal(svc)
	w.reconcileService(svc)
}

// onServiceUpdate is onService for an updated Service: it also tears down every
// port the old object was served on and the new one is not (a port removed or
// renumbered, a changed protocol or ClusterIP, or a Service the proxy no longer
// serves). The teardowns are sent first, so a NodePort that moves with a
// renumbered port is being released by the time the new port binds it; the port
// worker retries a bind that still finds it taken. A changed nodePort alone makes
// no key stale: the port's own worker compares it (syncNodePort).
func (w *Watcher) onServiceUpdate(oldObj, obj any) {
	svc, ok := obj.(*corev1.Service)
	if !ok {
		return
	}
	w.warnExternalLocal(svc)
	old, _ := oldObj.(*corev1.Service) // nil has no ports to tear down
	w.replacePorts(svc, lostKeys(old, svc))
}

// replacePorts tears down the stale keys and delivers svc's current ports, as one
// step under svc's reconcile stripe.
func (w *Watcher) replacePorts(svc *corev1.Service, stale []PortKey) {
	func() {
		mu := w.serviceStripe(svc.Namespace + "/" + svc.Name)
		mu.Lock()
		defer mu.Unlock()
		for _, k := range stale {
			w.proxy.ReconcileDelete(k)
		}
		w.applyService(svc, w.slicesForService(svc.Namespace, svc.Name))
	}()
	w.reclaim(stale, nil)
}

// reclaim reconciles every stored Service that is served on one of the keys just
// torn down. A ClusterIP released by one Service can already belong to another,
// and after an informer re-list the new owner's event may have been handled before
// the old owner's: the teardown then closed the new owner's port. It is called
// with no stripe held, because the new owner has its own. A Service skip reports
// true for is left out; a nil skip leaves out none.
func (w *Watcher) reclaim(torn []PortKey, skip func(*corev1.Service) bool) {
	if len(torn) == 0 {
		return
	}
	for _, item := range w.informers().svcs.GetStore().List() {
		svc, ok := item.(*corev1.Service)
		if !ok || (skip != nil && skip(svc)) {
			continue
		}
		if slices.ContainsFunc(servedKeys(svc), func(k PortKey) bool { return slices.Contains(torn, k) }) {
			w.reconcileStored(svc.Namespace + "/" + svc.Name)
		}
	}
}

// servedKeys returns the routing-table key of every port the proxy serves for
// svc; none for a nil or unserved Service (see serviceToVIP).
func servedKeys(svc *corev1.Service) []PortKey {
	vip, _, _, ok, _ := serviceToVIP(svc)
	if !ok {
		return nil
	}
	keys := make([]PortKey, 0, len(vip.Ports))
	for _, p := range vip.Ports {
		keys = append(keys, PortKey{ClusterIP: vip.ClusterIP, Port: p.Port, Protocol: defaultProto(p.Protocol)})
	}
	return keys
}

// lostKeys returns the keys old is served on and cur is not. Either may be nil.
func lostKeys(old, cur *corev1.Service) []PortKey {
	served := servedKeys(cur)
	return slices.DeleteFunc(servedKeys(old), func(k PortKey) bool { return slices.Contains(served, k) })
}

// warnExternalLocal emits a once-per-episode Warn when svc requests
// externalTrafficPolicy:Local on a served NodePort — the one configuration k3sm's
// userspace proxy cannot honor. It reads eTP SOLELY for this signal; routing is
// unaffected (the NodePort path already delivers Cluster semantics). The throttle
// (eTPLocalWarned) fires once per CONTIGUOUS eTP:Local-on-NodePort episode: the
// entry is cleared when the Service is observed no longer in that state (a
// Local->Cluster->Local flip re-warns) and on delete (delete+recreate re-warns, no
// leak).
//
// This is COMPLEMENTARY to k3sm's admission-side VAP
// pkg/policy.EnsureExternalTrafficPolicyLocalWarn: this datapath Warn gives
// node-local observability at the exact point traffic diverges and is
// defense-in-depth for the independent darwin-net module, which must not assume the
// k3sm control plane installed the VAP. It is not the sole surfacing.
//
// CONCURRENCY: called only from onService (the single Service-informer handler
// goroutine); eTPMu guards eTPLocalWarned anyway as defense-in-depth (see the
// field doc). Never call this from reconcileService — the EndpointSlice informer drives that on a separate
// goroutine.
func (w *Watcher) warnExternalLocal(svc *corev1.Service) {
	key := svc.Namespace + "/" + svc.Name
	vip, _, _, ok, unhonored := serviceToVIP(svc)
	if !ok || !unhonored {
		// No longer eTP:Local-on-NodePort (or not served): end the episode so a
		// later flip back to Local warns again.
		w.eTPMu.Lock()
		delete(w.eTPLocalWarned, key)
		w.eTPMu.Unlock()
		return
	}
	w.eTPMu.Lock()
	already := w.eTPLocalWarned[key]
	if !already {
		w.eTPLocalWarned[key] = true
	}
	w.eTPMu.Unlock()
	if already {
		return
	}
	var nodePorts []int32
	for _, p := range vip.Ports {
		if p.NodePort != 0 {
			nodePorts = append(nodePorts, p.NodePort)
		}
	}
	w.log.Warn("externalTrafficPolicy:Local requested but not honored: k3sm serves NodePort with Cluster semantics — the userspace splice re-originates from the node mesh-egress /32, so the client source IP is not preserved and node-local endpoint selection is not applied",
		"service", key, "externalTrafficPolicy", "Local", "delivered", "Cluster", "nodePorts", nodePorts)
}

// onServiceDelete tears down every port a deleted Service owned.
func (w *Watcher) onServiceDelete(obj any) {
	svc, ok := toService(obj)
	if !ok {
		return
	}
	// End any eTP:Local warn episode so a delete+recreate warns again (no map leak).
	// Shares the single Service-informer goroutine with onService; eTPMu guards it
	// as defense-in-depth regardless (see the eTPLocalWarned field doc).
	w.eTPMu.Lock()
	delete(w.eTPLocalWarned, svc.Namespace+"/"+svc.Name)
	w.eTPMu.Unlock()
	w.deleteServicePorts(svc)
}

// deleteServicePorts tears down every port svc owned, under its reconcile stripe.
func (w *Watcher) deleteServicePorts(svc *corev1.Service) {
	w.dropKeys(svc.Namespace+"/"+svc.Name, servedKeys(svc))
}

// dropKeys tears down keys, which the Service key owned, under its reconcile
// stripe.
func (w *Watcher) dropKeys(key string, keys []PortKey) {
	if len(keys) == 0 {
		return
	}
	func() {
		// Same stripe as reconcileService: a delete racing a slice-driven recompute
		// must not be overtaken by that recompute's already-snapshotted backend set.
		mu := w.serviceStripe(key)
		mu.Lock()
		defer mu.Unlock()
		for _, k := range keys {
			w.proxy.ReconcileDelete(k)
		}
	}()
	w.reclaim(keys, nil)
}

// dropUnexplained tears down every routing-table key that its owning Service is
// not served on, either in live (the pass's own API read) or in the informer store
// as it is now. Either one is enough to keep the key: live covers a Service the
// store lacks, and the store one that is newer than live. The event handlers remove
// such keys as they arise; this is the backstop for one they missed, run by an
// anti-entropy pass that found both views serving the same ports with the same
// Ready backends and nodePorts. Keys installed without a Service name are not the
// Watcher's and stay.
func (w *Watcher) dropUnexplained(live serviceView) {
	if w.proxy == nil {
		return
	}
	for _, st := range w.proxy.VIPStates() {
		if st.Name == "" {
			continue
		}
		key, owner := st.Key(), st.Namespace+"/"+st.Name
		if slices.Contains(servedKeys(live.svcs[owner]), key) || slices.Contains(servedKeys(w.storedService(owner)), key) {
			continue
		}
		w.log.Warn("removing a routed Service port that no Service has", "service", owner, "vip", key.String(), "backends", len(st.Backends))
		// A Service that took the key over since the read above gets it back: it is
		// in the store before its own event delivers it, so reclaim sees it.
		w.dropKeys(owner, []PortKey{key})
	}
}

// onSliceUpdate is onSlice for an updated EndpointSlice: when its service-name
// label changed or went away, the Service the old label named is reconciled too,
// so it drops the backends it had from the slice.
func (w *Watcher) onSliceUpdate(oldObj, obj any) {
	w.onSlice(obj)
	old, okOld := toSlice(oldObj)
	sl, ok := toSlice(obj)
	if okOld && ok && old.Labels[discoveryv1.LabelServiceName] != sl.Labels[discoveryv1.LabelServiceName] {
		// The store already holds the new object, so this recompute leaves it out.
		w.onSlice(old)
	}
}

// onSlice maps a changed EndpointSlice back to its owning Service (via the
// kubernetes.io/service-name label) and reconciles it.
func (w *Watcher) onSlice(obj any) {
	sl, ok := toSlice(obj)
	if !ok {
		return
	}
	svcName := sl.Labels[discoveryv1.LabelServiceName]
	if svcName == "" {
		return
	}
	w.reconcileStored(sl.Namespace + "/" + svcName)
}

// storedService returns the Service the current informer store holds under key
// ("namespace/name"), or nil.
func (w *Watcher) storedService(key string) *corev1.Service {
	item, exists, err := w.informers().svcs.GetStore().GetByKey(key)
	if err != nil || !exists {
		return nil
	}
	svc, _ := item.(*corev1.Service)
	return svc
}

// reconcileStored is reconcileService for the Service the store holds under key,
// read under the Service's stripe (see reconcileMu). It does nothing when the
// store has no such Service.
func (w *Watcher) reconcileStored(key string) {
	mu := w.serviceStripe(key)
	mu.Lock()
	defer mu.Unlock()
	svc := w.storedService(key)
	if len(servedKeys(svc)) == 0 {
		return
	}
	w.applyService(svc, w.slicesForService(svc.Namespace, svc.Name))
}

// reconcileService recomputes each port's backend set from the cached
// EndpointSlices (or the Service's static override) and reconciles it through
// the proxy, carrying the Service's internalTrafficPolicy (so the routing table
// can filter to node-local backends) and its ClientIP session-affinity config.
func (w *Watcher) reconcileService(svc *corev1.Service) {
	if _, _, _, ok, _ := serviceToVIP(svc); !ok {
		return
	}
	// Snapshot and deliver under the Service's stripe so a slower goroutine cannot
	// land an older backend set on top of a newer one (see reconcileMu).
	mu := w.serviceStripe(svc.Namespace + "/" + svc.Name)
	mu.Lock()
	defer mu.Unlock()
	w.applyService(svc, w.slicesForService(svc.Namespace, svc.Name))
}

// applyService delivers svc's per-port backend sets, derived from slices (or the
// static override), to the proxy. The caller holds svc's reconcile stripe.
func (w *Watcher) applyService(svc *corev1.Service, slices []*discoveryv1.EndpointSlice) {
	vip, policy, affinity, ok, _ := serviceToVIP(svc)
	if !ok {
		return
	}
	key := svc.Namespace + "/" + svc.Name
	ref := serviceRef{Namespace: svc.Namespace, Name: svc.Name}
	for i := range vip.Ports {
		p := vip.Ports[i]
		eps, src := w.backendsForPort(key, slices, p.Name)
		if err := w.proxy.reconcileServicePort(ref, vip.ClusterIP, &p, policy, affinity, eps, src); err != nil {
			w.log.Error("reconcile service port", "service", key, "port", p.Port, "err", err)
		}
	}
}

// backendsForPort resolves one Service port's backend set: the Service's static
// override when one is pinned (WithStaticBackends — the override replaces the
// slice-derived set entirely, so a stray slice for an overridden Service can
// never shadow or split the pinned backend), else the Ready endpoints matched
// from the cached EndpointSlices by port name. It also returns which of the two
// the set came from: only the override may carry a loopback address.
func (w *Watcher) backendsForPort(key string, slices []*discoveryv1.EndpointSlice, portName string) ([]netv1.Endpoint, endpointSource) {
	if eps, ok := w.static[key]; ok {
		return eps, endpointsStatic
	}
	return endpointsForPort(slices, portName), endpointsFromSlices
}

// reconcileStripes is the width of the per-Service reconcile lock table. It is a
// power of two comfortably above the Service count of a k3sm node, so unrelated
// Services almost never share a stripe, while the table stays a fixed-size array
// with no per-Service allocation and no lifecycle to leak on Service delete.
const reconcileStripes = 32

// serviceStripe returns the reconcile lock guarding the Service key
// "namespace/name". The hash is FNV-1a, inlined to keep the data path
// allocation-free; a collision costs only mutual exclusion between two unrelated
// Services, never correctness.
func (w *Watcher) serviceStripe(key string) *sync.Mutex {
	const (
		fnvOffset32 = 2166136261
		fnvPrime32  = 16777619
	)
	h := uint32(fnvOffset32)
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= fnvPrime32
	}
	return &w.reconcileMu[h%reconcileStripes]
}

// slicesForService returns the cached EndpointSlices labeled for the Service.
func (w *Watcher) slicesForService(namespace, name string) []*discoveryv1.EndpointSlice {
	var out []*discoveryv1.EndpointSlice
	for _, item := range w.informers().slices.GetStore().List() {
		sl, ok := item.(*discoveryv1.EndpointSlice)
		if !ok || sl.Namespace != namespace {
			continue
		}
		if sl.Labels[discoveryv1.LabelServiceName] == name {
			out = append(out, sl)
		}
	}
	return out
}

// toService extracts a Service from an informer object, unwrapping a
// DeletedFinalStateUnknown tombstone.
func toService(obj any) (*corev1.Service, bool) {
	if svc, ok := obj.(*corev1.Service); ok {
		return svc, true
	}
	if tomb, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		if svc, ok := tomb.Obj.(*corev1.Service); ok {
			return svc, true
		}
	}
	return nil, false
}

// toSlice extracts an EndpointSlice from an informer object, unwrapping a
// DeletedFinalStateUnknown tombstone.
func toSlice(obj any) (*discoveryv1.EndpointSlice, bool) {
	if sl, ok := obj.(*discoveryv1.EndpointSlice); ok {
		return sl, true
	}
	if tomb, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		if sl, ok := tomb.Obj.(*discoveryv1.EndpointSlice); ok {
			return sl, true
		}
	}
	return nil, false
}
