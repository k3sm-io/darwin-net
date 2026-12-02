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
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	netv1 "k3sm.io/apis/net/v1"
)

// TestRoutingTableConcurrentPicksAndWriters hammers the table from every side at
// once — Pick, PickSticky with affinity off and on, PickStickyCluster, a writer
// toggling one port's affinity mode, a writer deleting and restoring another, a
// transport-override writer, and the sweeper — and asserts, under -race, the two
// things the lock split must keep true:
//
//  1. Every pick returns a member of that key's Ready set (or ErrNoBackends while
//     the deleted key is absent): a reader never sees a torn generation. For the
//     port whose membership shrinks and grows with affinity on, the set is the
//     union: from outside a pick, a hit validated against a stale generation is
//     indistinguishable from a reconcile that landed after the validation, so the
//     hit-path re-load is pinned by TestPickStickyHitRevalidatesUnderAffMu and this
//     writer's job is to run that path, and count conservation, under -race.
//  2. Once the writers stop, affinityCount equals the summed cardinality of the
//     affinity map, and no port whose final state is affinity-off or absent holds a
//     binding: the store-then-purge order plus the pick's re-validation closes the
//     window in which a pick could resurrect a purged binding.
func TestRoutingTableConcurrentPicksAndWriters(t *testing.T) {
	t.Parallel()
	tbl := NewRoutingTable(netip.MustParsePrefix("100.64.0.0/24"))
	mk := func(ip string) PortKey { return PortKey{ClusterIP: ip, Port: 80, Protocol: netv1.ProtocolTCP} }
	toggled, churned, sticky, plain, shrinking := mk("10.43.0.1"), mk("10.43.0.2"), mk("10.43.0.3"), mk("10.43.0.4"), mk("10.43.0.5")
	eps := func(base int) []netv1.Endpoint {
		out := make([]netv1.Endpoint, 4)
		for i := range out {
			out[i] = netv1.Endpoint{IP: netip.AddrFrom4([4]byte{100, 64, 0, byte(base + i)}).String(), Port: 8080, Ready: true}
		}
		return out
	}
	allowed := map[PortKey]map[string]bool{}
	for key, base := range map[PortKey]int{toggled: 10, churned: 20, sticky: 30, plain: 40, shrinking: 50} {
		e := eps(base)
		allowed[key] = endpointIPSet(e)
		aff := affinityConfig{}
		if key == sticky || key == toggled || key == shrinking {
			aff = clientIPAffinity(time.Hour)
		}
		tbl.SetEndpointsPolicy(key, e, trafficCluster, aff)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	fail := make(chan string, 64)
	report := func(msg string) {
		select {
		case fail <- msg:
		default:
		}
	}
	check := func(key PortKey, be backend, err error) {
		if err != nil {
			if key == churned && errors.Is(err, ErrNoBackends) {
				return
			}
			report(key.String() + ": " + err.Error())
			return
		}
		if !allowed[key][be.Addr().Addr().String()] {
			report(key.String() + ": picked " + be.Addr().String() + " outside the Ready set")
		}
	}
	spawn := func(n int, f func(i int)) {
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
						f(i)
					}
				}
			}(i)
		}
	}
	clientOf := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{100, 64, 9, byte(i + 1)}) }

	// Readers.
	spawn(4, func(i int) { be, err := tbl.Pick(plain); check(plain, be, err) })
	spawn(4, func(i int) { be, err := tbl.PickSticky(sticky, clientOf(i), time.Now()); check(sticky, be, err) })
	spawn(4, func(i int) { be, err := tbl.PickSticky(toggled, clientOf(i), time.Now()); check(toggled, be, err) })
	spawn(4, func(i int) { be, err := tbl.PickSticky(shrinking, clientOf(i), time.Now()); check(shrinking, be, err) })
	spawn(2, func(i int) {
		be, err := tbl.PickStickyCluster(churned, clientOf(i), time.Now())
		check(churned, be, err)
	})
	spawn(2, func(i int) { _ = tbl.transportAddr(netip.AddrPortFrom(netip.AddrFrom4([4]byte{100, 64, 0, 10}), 8080)) })

	// Writers.
	var flips int
	spawn(1, func(int) {
		flips++
		aff := affinityConfig{}
		if flips%2 == 0 {
			aff = clientIPAffinity(time.Hour)
		}
		tbl.SetEndpointsPolicy(toggled, eps(10), trafficCluster, aff)
	})
	var shrinks int
	spawn(1, func(int) {
		shrinks++
		e := eps(50)
		if shrinks%2 == 0 {
			e = e[1:3] // membership changes, affinity stays on: the one reconcile that purges nothing
		}
		tbl.SetEndpointsPolicy(shrinking, e, trafficCluster, clientIPAffinity(time.Hour))
	})
	spawn(1, func(int) {
		tbl.Delete(churned)
		tbl.SetEndpointsPolicy(churned, eps(20), trafficCluster, clientIPAffinity(time.Hour))
	})
	spawn(1, func(int) {
		tbl.SetTransportOverrides(liveOnly(map[netip.Addr]netip.Addr{netip.AddrFrom4([4]byte{100, 64, 0, 10}): netip.AddrFrom4([4]byte{192, 168, 64, 10})}))
		tbl.SetTransportOverrides(nil)
	})
	spawn(1, func(int) { tbl.SweepExpired(time.Now()) })

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()
	select {
	case msg := <-fail:
		t.Fatalf("concurrent pick violated the Ready-set invariant: %s", msg)
	default:
	}

	// Count conservation and the purge invariant, read with every goroutine joined.
	sum := 0
	snap := tbl.load()
	for key, binds := range tbl.affinity {
		sum += len(binds)
		st := snap.states[key]
		if st == nil || st.affinityMode != affinityClientIP {
			if len(binds) != 0 {
				t.Fatalf("%s holds %d bindings but its final state is affinity-off or absent (a pick resurrected a purged binding)", key, len(binds))
			}
		}
	}
	if got := tbl.affinityBindings(); got != sum {
		t.Fatalf("affinityCount = %d, summed map cardinality = %d (count conservation broken)", got, sum)
	}
}

// degradeWarns returns the captured Warns activePool logs when an iTP:Local port
// fails open under a zero or invalid node podCIDR (routing degraded to Cluster).
func degradeWarns(h *captureHandler) []slog.Record {
	var out []slog.Record
	for _, r := range h.warns() {
		if r.Message == "internalTrafficPolicy:Local routing degraded to Cluster: node podCIDR is unset/invalid so backend locality is unknown; routing to ALL backends instead of dropping" {
			out = append(out, r)
		}
	}
	return out
}

// TestFailOpenWarnsOncePerBackendSet pins the warn-once in activePool. Under a zero
// podCIDR an internalTrafficPolicy: Local port fails open to all backends and logs
// the degrade Warn exactly once per installed backend set, however many picks race
// for it. Each round installs a backend set that differs from the one before, which
// installs a new portState and arms one Warn. It then releases its picks together as
// goroutines, so they contend for the compare-and-swap on portState.warned. Each
// round's Warn must name the key and the backend count of the set it fired for. The
// test does not call t.Parallel: it runs before the package's parallel tests resume,
// so its picks have free CPUs and overlap.
//
// Non-vacuity: replace the compare-and-swap with a Load, then the Warn, then a Store,
// and a round goes red whenever two picks load false before the first Store; over the
// rounds that happens in nearly every run on more than one CPU. Make warned a plain
// bool again, as it was before #89 under the table lock, and -race reports the
// unsynchronized read and write. On a single CPU the picks rarely overlap, so the
// count seldom catches the first variant; -race still reports the second.
func TestFailOpenWarnsOncePerBackendSet(t *testing.T) {
	key := keyFor("10.43.0.10", 80)
	tbl := NewRoutingTable(netip.Prefix{}) // locality unknowable: iTP:Local fails open
	h := &captureHandler{}
	tbl.log = slog.New(h)

	sets := [][]netv1.Endpoint{
		{{IP: "100.64.0.5", Port: 8080, Ready: true}, {IP: "100.64.1.5", Port: 8080, Ready: true}},
		{{IP: "100.64.0.5", Port: 8080, Ready: true}, {IP: "100.64.1.5", Port: 8080, Ready: true}, {IP: "100.64.2.5", Port: 8080, Ready: true}},
	}
	const picks, rounds = 64, 16
	for r := range rounds {
		eps := sets[r%len(sets)] // differs from the previous round's set
		tbl.SetEndpointsPolicy(key, eps, trafficLocal, affinityConfig{})
		before := len(degradeWarns(h))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range picks {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if _, err := tbl.Pick(key); err != nil {
					t.Errorf("Pick under a zero podCIDR = %v, want a backend (fail-open)", err)
				}
			}()
		}
		close(start)
		wg.Wait()
		warns := degradeWarns(h)
		if got := len(warns) - before; got != 1 {
			t.Fatalf("round %d, %d picks released together: %d fail-open Warns, want 1", r, picks, got)
		}
		last := warns[len(warns)-1]
		for k, want := range map[string]string{"key": key.String(), "backends": fmt.Sprint(len(eps))} {
			if v, ok := attr(last, k); !ok || v != want {
				t.Errorf("round %d: Warn %s = %q (present %v), want %q", r, k, v, ok, want)
			}
		}
	}
}
