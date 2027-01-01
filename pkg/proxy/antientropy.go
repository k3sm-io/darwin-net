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
	"maps"
	"slices"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

const (
	// antiEntropyConfirmDelay is how long a pass waits before re-listing to
	// confirm a divergence. A store that is only a watch delivery behind the LIST
	// catches up well inside it, so it is not repaired from a list that may by then
	// be the older of the two.
	antiEntropyConfirmDelay = time.Second
	// antiEntropyListTimeout bounds one uncached LIST round (all pages).
	antiEntropyListTimeout = 20 * time.Second
	// antiEntropyPageSize is the LIST page size.
	antiEntropyPageSize = 500
	// divergenceSample caps how many missing and how many extra backends one
	// divergence Warn lists; the full counts ride beside them.
	divergenceSample = 8
	// relistBackoffInitial and relistBackoffMax bound how soon after one relist
	// the next may run; the backoff doubles per relist and resets once a clean
	// pass follows an elapsed backoff.
	relistBackoffInitial = time.Minute
	relistBackoffMax     = 15 * time.Minute
	// relistRetryInitial and relistRetryMax bound how soon after a relist that
	// failed the next may start; the delay doubles per failure. It is shorter than
	// the backoff above, because the store still diverges. It resets when a relist
	// succeeds, and once a clean pass follows an elapsed delay.
	relistRetryInitial = 30 * time.Second
	relistRetryMax     = 5 * time.Minute
	// relistSyncTimeout bounds the wait for a replacement informer set to sync.
	relistSyncTimeout = time.Minute
)

// liveLister reads Services and EndpointSlices from the API server rather than
// from this process's informer store, and returns each list's resourceVersion (the snapshot
// the list was served at). The anti-entropy pass compares it against the
// informer store; tests replace it.
type liveLister interface {
	listServices(ctx context.Context) ([]corev1.Service, string, error)
	listEndpointSlices(ctx context.Context) ([]discoveryv1.EndpointSlice, string, error)
}

// clientLister is the production liveLister: paginated LISTs with
// ResourceVersion "", a consistent read at the latest resourceVersion (the API
// server may serve it from its watch cache once that has caught up, under
// ConsistentListFromCache).
type clientLister struct {
	client kubernetes.Interface
}

func (l clientLister) listServices(ctx context.Context) ([]corev1.Service, string, error) {
	return listAll(ctx, func(ctx context.Context, opts metav1.ListOptions) ([]corev1.Service, metav1.ListMeta, error) {
		list, err := l.client.CoreV1().Services(metav1.NamespaceAll).List(ctx, opts)
		if err != nil {
			return nil, metav1.ListMeta{}, err
		}
		return list.Items, list.ListMeta, nil
	})
}

func (l clientLister) listEndpointSlices(ctx context.Context) ([]discoveryv1.EndpointSlice, string, error) {
	return listAll(ctx, func(ctx context.Context, opts metav1.ListOptions) ([]discoveryv1.EndpointSlice, metav1.ListMeta, error) {
		list, err := l.client.DiscoveryV1().EndpointSlices(metav1.NamespaceAll).List(ctx, opts)
		if err != nil {
			return nil, metav1.ListMeta{}, err
		}
		return list.Items, list.ListMeta, nil
	})
}

// listAll pages through one LIST and returns the items and the first page's
// resourceVersion. The first page carries ResourceVersion "" (a consistent read);
// continuation pages are served from that same snapshot.
func listAll[T any](ctx context.Context, page func(context.Context, metav1.ListOptions) ([]T, metav1.ListMeta, error)) ([]T, string, error) {
	var (
		out []T
		rv  string
	)
	opts := metav1.ListOptions{ResourceVersion: "", Limit: antiEntropyPageSize}
	for {
		items, meta, err := page(ctx, opts)
		if err != nil {
			return nil, "", err
		}
		if opts.Continue == "" {
			rv = meta.ResourceVersion
		}
		out = append(out, items...)
		if meta.Continue == "" {
			return out, rv, nil
		}
		opts.Continue = meta.Continue
	}
}

// serviceView is one source's Services and their EndpointSlices, keyed by the
// Service's "namespace/name". svcRV and sliceRV are the live lists'
// resourceVersions; a store view leaves them empty.
type serviceView struct {
	svcs    map[string]*corev1.Service
	slices  map[string][]*discoveryv1.EndpointSlice
	svcRV   string
	sliceRV string
}

func newServiceView() serviceView {
	return serviceView{
		svcs:   make(map[string]*corev1.Service),
		slices: make(map[string][]*discoveryv1.EndpointSlice),
	}
}

func (v serviceView) addService(svc *corev1.Service) {
	v.svcs[svc.Namespace+"/"+svc.Name] = svc
}

func (v serviceView) addSlice(sl *discoveryv1.EndpointSlice) {
	name := sl.Labels[discoveryv1.LabelServiceName]
	if name == "" {
		return
	}
	key := sl.Namespace + "/" + name
	v.slices[key] = append(v.slices[key], sl)
}

// portOwners returns the routing-table key of every port any Service of v is
// served on, with that Service's "namespace/name".
func (v serviceView) portOwners() map[PortKey]string {
	out := make(map[PortKey]string, len(v.svcs))
	for key, svc := range v.svcs {
		for _, k := range servedKeys(svc) {
			out[k] = key
		}
	}
	return out
}

// listLive reads the live view through the lister.
func (w *Watcher) listLive(ctx context.Context) (serviceView, error) {
	ctx, cancel := context.WithTimeout(ctx, antiEntropyListTimeout)
	defer cancel()
	svcs, svcRV, err := w.lister.listServices(ctx)
	if err != nil {
		return serviceView{}, err
	}
	slices, sliceRV, err := w.lister.listEndpointSlices(ctx)
	if err != nil {
		return serviceView{}, err
	}
	v := newServiceView()
	v.svcRV, v.sliceRV = svcRV, sliceRV
	for i := range svcs {
		v.addService(&svcs[i])
	}
	for i := range slices {
		v.addSlice(&slices[i])
	}
	return v, nil
}

// storeView reads the informer store of set.
func storeView(set *informerSet) serviceView {
	v := newServiceView()
	for _, item := range set.svcs.GetStore().List() {
		if svc, ok := item.(*corev1.Service); ok {
			v.addService(svc)
		}
	}
	for _, item := range set.slices.GetStore().List() {
		if sl, ok := item.(*discoveryv1.EndpointSlice); ok {
			v.addSlice(sl)
		}
	}
	return v
}

// backendSets returns the Ready backend set the proxy would install for each of
// key's served ports under view: APIBackendSets over that one Service.
func (w *Watcher) backendSets(key string, v serviceView) map[PortKey]BackendSet {
	svc := v.svcs[key]
	if svc == nil {
		return nil
	}
	return APIBackendSets([]*corev1.Service{svc}, v.slices[key], w.static)
}

// portDivergence is one Service port on which the views the pass compares
// disagree. Its Divergence holds the Ready backends, with the live list as Want
// and the informer store as Have; they may be equal, when only the nodePort or the
// presence of the port differs.
type portDivergence struct {
	Divergence
	// inLive and inStore report which of the two views serves the port.
	inLive, inStore bool
	// liveNodePort and storeNodePort are the nodePort each view serves the port on,
	// 0 for none. proxyNodePort is the one the proxy has for it (see
	// Proxy.nodePorts), and the live one when the proxy has no such port.
	liveNodePort, storeNodePort, proxyNodePort int32
}

// diverges reports whether anything about the port differs.
func (d portDivergence) diverges() bool {
	return d.storeDiverges() || d.nodePortDiffers()
}

// nodePortDiffers reports whether the store or the proxy has another nodePort for
// the port than the live list.
func (d portDivergence) nodePortDiffers() bool {
	return d.storeNodePort != d.liveNodePort || d.proxyNodePort != d.liveNodePort
}

// storeDiverges reports whether the informer store differs from the live list for
// the port. When it does not, a diverging port differs in the proxy's nodePort
// only.
func (d portDivergence) storeDiverges() bool {
	return d.inLive != d.inStore || len(d.Missing)+len(d.Extra) > 0 || d.storeNodePort != d.liveNodePort
}

// portIn names the view or views that serve the port, for the log.
func (d portDivergence) portIn() string {
	switch {
	case d.inLive && d.inStore:
		return "API and store"
	case d.inLive:
		return "API only"
	default:
		return "store only"
	}
}

// servedNodePorts returns the nodePort of every port the proxy serves for svc, 0
// for a port without one.
func servedNodePorts(svc *corev1.Service) map[PortKey]int32 {
	vip, _, _, ok, _ := serviceToVIP(svc)
	if !ok {
		return nil
	}
	out := make(map[PortKey]int32, len(vip.Ports))
	for i := range vip.Ports {
		p := &vip.Ports[i]
		out[PortKey{ClusterIP: vip.ClusterIP, Port: p.Port, Protocol: defaultProto(p.Protocol)}] = servedNodePort(p)
	}
	return out
}

// divergences compares live against store per Service and returns the diverging
// Services' differing ports, keyed by "namespace/name". It compares each Service's
// served ports and, per port, the Ready backend set and the nodePort. The live
// nodePort is also compared with the one the proxy has: a Service event is what
// changes it there, so a lost one leaves the old NodePort listener open. The store
// is compared as well because a repair fixes the proxy and not the store, and the
// port must keep diverging until the store has the change too.
//
// DiffBackendSets alone compares only backends, and takes a port missing from one
// view for one with no Ready backend.
func (w *Watcher) divergences(live, store serviceView) map[string][]portDivergence {
	keys := make(map[string]struct{}, len(live.svcs)+len(store.svcs))
	for k := range live.svcs {
		keys[k] = struct{}{}
	}
	for k := range store.svcs {
		keys[k] = struct{}{}
	}
	var proxied map[PortKey]int32
	if w.proxy != nil {
		proxied = w.proxy.nodePorts()
	}
	out := make(map[string][]portDivergence)
	for k := range keys {
		want, have := w.backendSets(k, live), w.backendSets(k, store)
		backends := make(map[PortKey]Divergence)
		for _, d := range DiffBackendSets(want, have) {
			backends[d.Key] = d
		}
		liveNodePorts, storeNodePorts := servedNodePorts(live.svcs[k]), servedNodePorts(store.svcs[k])
		ports := maps.Clone(want)
		if ports == nil {
			ports = make(map[PortKey]BackendSet, len(have))
		}
		maps.Copy(ports, have)
		for _, key := range slices.SortedFunc(maps.Keys(ports), comparePortKey) {
			d := portDivergence{
				Divergence:    Divergence{Key: key, Want: want[key], Have: have[key]},
				liveNodePort:  liveNodePorts[key],
				storeNodePort: storeNodePorts[key],
			}
			if diff, ok := backends[key]; ok {
				d.Divergence = diff
			}
			_, d.inLive = want[key]
			_, d.inStore = have[key]
			d.proxyNodePort = d.liveNodePort
			if np, ok := proxied[key]; ok {
				d.proxyNodePort = np
			}
			if d.diverges() {
				out[k] = append(out[k], d)
			}
		}
	}
	return out
}

// runAntiEntropy runs antiEntropyPass every interval until ctx is done.
func (w *Watcher) runAntiEntropy(ctx context.Context) {
	t := time.NewTicker(w.antiEntropy)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.antiEntropyPass(ctx)
		}
	}
}

// antiEntropyPass compares an uncached LIST against the informer store. On a
// divergence that survives a confirming re-list it reports each diverging port
// (a Warn once per key per episode, Debug while it persists), repairs each
// diverging Service from the live objects unless the circuit breaker holds, and
// replaces the informers (at most once per divergence episode, with a backoff)
// so the store itself converges. When the store agrees with the list and only the
// proxy has another nodePort, the stored Service is delivered again and the
// informers stay. Without a divergence, that is when both views serve the same
// ports with the same Ready backends and nodePorts, and the proxy has those
// nodePorts, it checks the routing table's keys against them instead
// (dropUnexplained); while there is one, the table may rightly hold live ports the
// store lacks. Nothing else of a Service is compared (its traffic policy or
// affinity). It reports whether a divergence was found.
func (w *Watcher) antiEntropyPass(ctx context.Context) bool {
	live, err := w.listLive(ctx)
	if err != nil {
		w.log.Warn("anti-entropy list failed; the informer store is unchecked this interval", "err", err)
		return false
	}
	store := storeView(w.informers())
	divs := w.divergences(live, store)
	if len(divs) > 0 && w.confirmDelay > 0 {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(w.confirmDelay):
		}
		if live, err = w.listLive(ctx); err != nil {
			w.log.Warn("anti-entropy confirming list failed", "err", err)
			return false
		}
		store = storeView(w.informers())
		divs = w.divergences(live, store)
	}
	w.settleRepaired(divs)
	w.endKeyEpisodes(divs)
	if len(divs) == 0 {
		w.dropUnexplained(live)
		w.endEpisode()
		return false
	}
	w.reportDivergences(divs)
	if w.breakerTripped(live, store, divs) {
		if !w.breakerWarned {
			w.breakerWarned = true
			w.log.Warn("anti-entropy repair withheld: the live list would remove backends from most Services at once; leaving the routing table as it is and relisting",
				"liveServices", len(live.svcs), "storeServices", len(store.svcs), "divergingServices", len(divs))
		} else {
			w.log.Debug("anti-entropy repair still withheld", "liveServices", len(live.svcs), "storeServices", len(store.svcs))
		}
		w.maybeRelist(ctx)
		return true
	}
	w.repairDiverging(live, divs)
	if !anyStoreDivergence(divs) {
		w.endEpisode() // the store has converged: there is nothing to relist for
		return true
	}
	w.maybeRelist(ctx)
	return true
}

// anyStoreDivergence reports whether the informer store differs from the live list
// on any port of divs.
func anyStoreDivergence(divs map[string][]portDivergence) bool {
	for _, ds := range divs {
		if slices.ContainsFunc(ds, portDivergence.storeDiverges) {
			return true
		}
	}
	return false
}

// reportDivergences logs each diverging port: a Warn the first time a key
// diverges in its episode, Debug on later passes while it persists. Each line says
// which view has the port and gives a backend count for that view only, the
// nodePorts when they differ, and at most divergenceSample missing and extra
// backends beside their counts.
func (w *Watcher) reportDivergences(divs map[string][]portDivergence) {
	for key, ds := range divs {
		for _, d := range ds {
			args := []any{"service", key, "vip", d.Key.String(), "portIn", d.portIn()}
			if d.inStore {
				args = append(args, "storeBackends", len(d.Have))
			}
			if d.inLive {
				args = append(args, "liveBackends", len(d.Want))
			}
			if d.nodePortDiffers() {
				args = append(args, "storeNodePort", d.storeNodePort, "liveNodePort", d.liveNodePort, "proxyNodePort", d.proxyNodePort)
			}
			if len(d.Missing) > 0 {
				args = append(args, "missing", sample(d.Missing), "missingCount", len(d.Missing))
			}
			if len(d.Extra) > 0 {
				args = append(args, "extra", sample(d.Extra), "extraCount", len(d.Extra))
			}
			if w.divWarned[d.Key] {
				w.log.Debug("service backend set divergence persists", args...)
				continue
			}
			w.divWarned[d.Key] = true
			if !d.storeDiverges() {
				w.log.Warn("the proxy has another nodePort for a Service port than the API server; delivering the Service again", args...)
				continue
			}
			w.log.Warn("service backend set in the informer store diverges from the API server; repairing from a live list", args...)
		}
	}
}

// sample returns at most divergenceSample leading elements of s.
func sample(s []string) []string {
	return s[:min(len(s), divergenceSample)]
}

// endKeyEpisodes ends the per-key Warn episode of every key not diverging now.
func (w *Watcher) endKeyEpisodes(divs map[string][]portDivergence) {
	now := make(map[PortKey]bool)
	for _, ds := range divs {
		for _, d := range ds {
			now[d.Key] = true
		}
	}
	for k := range w.divWarned {
		if !now[k] {
			delete(w.divWarned, k)
		}
	}
}

// breakerTripped reports whether repairing divs from live would be destructive
// enough to look like a broken source rather than lost events: the live list
// holds no Service while the store holds some, or more than half of the store's
// Services that have a Ready backend would lose at least one. An API server
// restarted on an empty or restored datastore must not empty the node's routing
// table in one pass; the relist the pass still requests is what then converges.
func (w *Watcher) breakerTripped(live, store serviceView, divs map[string][]portDivergence) bool {
	if len(live.svcs) == 0 && len(store.svcs) > 0 {
		return true
	}
	withReady, losing := 0, 0
	for key := range store.svcs {
		if !anyBackend(w.backendSets(key, store)) {
			continue
		}
		withReady++
		for _, d := range divs[key] {
			if len(d.Extra) > 0 {
				losing++
				break
			}
		}
	}
	return withReady > 0 && 2*losing > withReady
}

// anyBackend reports whether any set in sets is non-empty.
func anyBackend(sets map[PortKey]BackendSet) bool {
	for _, s := range sets {
		if len(s) > 0 {
			return true
		}
	}
	return false
}

// repairDiverging brings the routing table to the live view for every diverging
// Service, in name order: first every delete, then every apply, so no delete can
// follow the apply of a Service that took a port over. The applies include the
// live owner of each port a delete spared, whether or not that owner diverges
// itself: the port may still have the stale Service's backends. A Service whose
// stored ports all agree with the live view is delivered from the store.
func (w *Watcher) repairDiverging(live serviceView, divs map[string][]portDivergence) {
	owners := live.portOwners()
	keys := slices.Sorted(maps.Keys(divs))
	var torn []PortKey
	takers := make(map[string]bool)
	for _, key := range keys {
		deleted, spared := w.repairDeletes(key, live, divs[key], owners)
		torn = append(torn, deleted...)
		for _, owner := range spared {
			takers[owner] = true
		}
	}
	// A Service that took a deleted port over after the live list was read gets it
	// back. One that diverges and is not newer than that list is the stale owner,
	// which the store still holds: it must not.
	w.reclaim(torn, func(svc *corev1.Service) bool {
		_, diverges := divs[svc.Namespace+"/"+svc.Name]
		return diverges && !rvNewer(svc.ResourceVersion, live.svcRV)
	})
	for owner := range takers {
		if _, ok := divs[owner]; !ok {
			keys = append(keys, owner)
		}
	}
	slices.Sort(keys)
	for _, key := range keys {
		if ds := divs[key]; len(ds) > 0 && !slices.ContainsFunc(ds, portDivergence.storeDiverges) {
			w.reconcileStored(key)
			continue
		}
		if !w.repairService(key, live) && takers[key] {
			// The store has the newer view of this owner, and its event may have been
			// delivered before the stale Service's: deliver that view again.
			w.reconcileStored(key)
		}
	}
}

// repairDeletes tears down the diverging ports of the Service key that no live
// Service serves, and returns them. owners is the live view's portOwners: a
// PortKey does not name its owner, so a port the stored Service lost may already
// be another live Service's. Such a port is spared and its owner returned, for the
// caller to apply: it need not diverge, and nothing else would deliver it. Like
// repairService it skips a Service whose stored object is newer than the live
// lists.
func (w *Watcher) repairDeletes(key string, live serviceView, ds []portDivergence, owners map[PortKey]string) (deleted []PortKey, spared []string) {
	mu := w.serviceStripe(key)
	mu.Lock()
	defer mu.Unlock()
	if obj, _ := w.storeNewerThan(key, live); obj != "" {
		return nil, nil // repairService logs it
	}
	for _, d := range ds {
		owner, ok := owners[d.Key]
		switch {
		case !ok:
			w.proxy.ReconcileDelete(d.Key)
			deleted = append(deleted, d.Key)
		case owner != key:
			spared = append(spared, owner)
		}
	}
	return deleted, spared
}

// repairService delivers the live ports of the Service key with their live
// backend sets and nodePorts; each port's worker moves or closes its NodePort
// listeners (see Proxy.syncNodePort), and repairDeletes has removed the ports the
// Service no longer has. It holds the Service's reconcile stripe, like every other
// delivery, and first re-checks the store under it: when the store already holds a
// newer object for the Service than the live lists were served at (a watch event
// landed in the confirm gap), the store wins, the repair is skipped and it
// returns false.
func (w *Watcher) repairService(key string, live serviceView) bool {
	mu := w.serviceStripe(key)
	mu.Lock()
	defer mu.Unlock()
	if obj, rv := w.storeNewerThan(key, live); obj != "" {
		w.log.Debug("anti-entropy repair skipped: the store already holds a newer object",
			"service", key, "object", obj, "resourceVersion", rv)
		return false
	}
	if svc := live.svcs[key]; svc != nil {
		w.applyService(svc, live.slices[key])
	}
	w.repairedFromLive[key] = true
	return true
}

// storeNewerThan returns the kind/name and resourceVersion of the first object
// the current store holds for Service key that is newer than the live list it
// would be repaired from, or "" when there is none. resourceVersions are compared
// as integers (etcd and kine both issue them so); a value that does not parse is
// not treated as newer, and the relist that follows the repair is the backstop.
func (w *Watcher) storeNewerThan(key string, live serviceView) (string, string) {
	set := w.informers()
	if item, ok, err := set.svcs.GetStore().GetByKey(key); err == nil && ok {
		if svc, ok := item.(*corev1.Service); ok && rvNewer(svc.ResourceVersion, live.svcRV) {
			return "Service/" + svc.Name, svc.ResourceVersion
		}
	}
	ns, name, err := cache.SplitMetaNamespaceKey(key)
	if err != nil {
		return "", ""
	}
	for _, sl := range w.slicesForService(ns, name) {
		if rvNewer(sl.ResourceVersion, live.sliceRV) {
			return "EndpointSlice/" + sl.Name, sl.ResourceVersion
		}
	}
	return "", ""
}

// rvNewer reports whether resourceVersion a is strictly newer than b, when both
// are integers.
func rvNewer(a, b string) bool {
	x, errA := strconv.ParseUint(a, 10, 64)
	y, errB := strconv.ParseUint(b, 10, 64)
	return errA == nil && errB == nil && x > y
}

// settleRepaired re-delivers, from the store, every Service last repaired from a
// live list that no longer diverges, so the table follows the store again (a
// delete the store observed after the list leaves no repaired backend behind).
func (w *Watcher) settleRepaired(divs map[string][]portDivergence) {
	for key := range w.repairedFromLive {
		if _, still := divs[key]; still {
			continue
		}
		delete(w.repairedFromLive, key)
		w.reconcileStored(key)
	}
}

// maybeRelist replaces the informers unless this divergence episode already did
// or the backoff since the previous relist has not elapsed. A relist that fails
// does not count for either: the first diverging pass after the retry delay tries
// again. That delay runs from the end of the failed attempt, which may itself have
// waited relistSyncTimeout with Synced false.
func (w *Watcher) maybeRelist(ctx context.Context) {
	now := w.now()
	if w.episodeRelisted || now.Before(w.nextRelist) || now.Before(w.nextRelistRetry) {
		return
	}
	if !w.relist(ctx) {
		w.nextRelistRetry = w.now().Add(w.relistRetryDelay)
		w.relistRetryDelay = min(2*w.relistRetryDelay, relistRetryMax)
		return
	}
	w.episodeRelisted = true
	w.nextRelist = w.now().Add(w.relistBackoff)
	w.relistBackoff = min(2*w.relistBackoff, relistBackoffMax)
	w.relistRetryDelay = relistRetryInitial
}

// endEpisode records a pass that found the store in agreement with the API: the
// next store divergence starts a new episode, and the backoff and the retry delay
// each reset once elapsed without one in between.
func (w *Watcher) endEpisode() {
	w.episodeRelisted = false
	w.breakerWarned = false
	now := w.now()
	if !now.Before(w.nextRelist) {
		w.relistBackoff = relistBackoffInitial
	}
	if !now.Before(w.nextRelistRetry) {
		w.relistRetryDelay = relistRetryInitial
	}
}

// relist replaces the informer set with a freshly listed one and reconciles every
// Service from it. The new set's handlers stay silent until it has synced and is
// swapped in; the old set keeps serving events until then, and is stopped right
// after. The swap holds swapMu exclusively, so no handler of the old set is
// delivering across it. A port the old store held but no Service in the new one
// has (a lost Service delete or update) is torn down; one that went to another
// Service stays open and is taken over when that Service is applied. It reports
// whether the swap happened.
func (w *Watcher) relist(ctx context.Context) bool {
	old := w.informers()
	next := newInformerSet(w.client)
	if err := w.addHandlers(next); err != nil {
		w.log.Warn("anti-entropy relist: register handlers", "err", err)
		return false
	}
	// Not synced until the fresh set is applied. A failed sync keeps the old set,
	// which is still synced and applied, so it restores the signal.
	wasSynced := w.synced.Load()
	w.setSynced(false)
	next.factory.Start(next.stop)
	syncCtx, cancel := context.WithTimeout(ctx, relistSyncTimeout)
	defer cancel()
	if !cache.WaitForCacheSync(syncCtx.Done(), next.svcs.HasSynced, next.slices.HasSynced) {
		next.close()
		w.setSynced(wasSynced)
		w.log.Warn("anti-entropy relist: replacement informers did not sync; keeping the current ones")
		return false
	}
	w.swapMu.Lock()
	w.inf.Store(next)
	w.swapMu.Unlock()
	old.close()
	w.relists.Add(1)

	fresh := storeView(next)
	owners := fresh.portOwners()
	for key, svc := range storeView(old).svcs {
		w.dropKeys(key, slices.DeleteFunc(servedKeys(svc), func(k PortKey) bool {
			_, ok := owners[k]
			return ok
		}))
	}
	if w.applyStore(ctx, next) {
		w.setSynced(true)
	}
	clear(w.repairedFromLive)
	w.log.Info("replaced the service informers after a store divergence", "services", len(fresh.svcs))
	return true
}
