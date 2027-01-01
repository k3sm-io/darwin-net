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
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	netv1 "k3sm.io/apis/net/v1"
)

// These tests pin what ends an accept or read loop: only its socket being closed
// on purpose. They run in synctest bubbles, so every back-off passes in virtual
// time, and on in-memory listeners.

// acceptErr is errno as the net package reports it from Accept.
func acceptErr(errno syscall.Errno) error {
	return &net.OpError{Op: "accept", Net: "tcp4", Err: os.NewSyscallError("accept", errno)}
}

// scriptedListener is a fakeListener whose first Accept calls follow a script: an
// error is returned at once, a nil entry and every call past the script wait for a
// connection.
//
// Locking discipline: script and calls are guarded by mu.
type scriptedListener struct {
	*fakeListener

	mu     sync.Mutex
	script []error
	calls  []time.Time
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	l.calls = append(l.calls, time.Now())
	var err error
	if len(l.script) > 0 {
		err, l.script = l.script[0], l.script[1:]
	}
	l.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return l.fakeListener.Accept()
}

// acceptedAt returns when each Accept call was made.
func (l *scriptedListener) acceptedAt() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.calls)
}

// scriptedNet opens scriptedListeners. It is both a binder and, through open, a
// listenNodePort.
//
// Locking discipline: asked and bound are guarded by mu; scripts and refuse are
// set before the first open and read-only after it.
type scriptedNet struct {
	// scripts holds, per address, the script of each listener opened there in turn.
	scripts map[string][][]error
	// refuse, per address, says whether the bind of that number (from 0) fails.
	refuse map[string]func(attempt int) bool

	mu    sync.Mutex
	asked map[string]int
	bound map[string][]*scriptedListener
}

func newScriptedNet(scripts map[string][][]error) *scriptedNet {
	return &scriptedNet{
		scripts: scripts,
		refuse:  make(map[string]func(int) bool),
		asked:   make(map[string]int),
		bound:   make(map[string][]*scriptedListener),
	}
}

func (n *scriptedNet) open(network, address string) (net.Listener, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	attempt := n.asked[address]
	n.asked[address]++
	if refuse := n.refuse[address]; refuse != nil && refuse(attempt) {
		return nil, &net.OpError{Op: "listen", Net: network, Err: syscall.EADDRNOTAVAIL}
	}
	l := &scriptedListener{fakeListener: newFakeListener(network, address)}
	if i := len(n.bound[address]); i < len(n.scripts[address]) {
		l.script = slices.Clone(n.scripts[address][i])
	}
	n.bound[address] = append(n.bound[address], l)
	return l, nil
}

// Listen matches binder.
func (n *scriptedNet) Listen(_ context.Context, network string, addr netip.AddrPort) (net.Listener, error) {
	return n.open(network, addr.String())
}

// at returns every listener opened at address, and fails the test unless there are
// exactly want.
func (n *scriptedNet) at(t *testing.T, address string, want int) []*scriptedListener {
	t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	if got := len(n.bound[address]); got != want {
		t.Fatalf("%d listeners were opened at %s, want %d", got, address, want)
	}
	return slices.Clone(n.bound[address])
}

// recordsAt returns the records h holds at level.
func recordsAt(h *captureHandler, level slog.Level) []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []slog.Record
	for _, r := range h.records {
		if r.Level == level {
			out = append(out, r)
		}
	}
	return out
}

// wantLogged fails the test unless h holds exactly n records at level, each naming
// addr.
func wantLogged(t *testing.T, h *captureHandler, level slog.Level, n int, addr string) {
	t.Helper()
	recs := recordsAt(h, level)
	if len(recs) != n {
		t.Fatalf("%d %v records, want %d: %v", len(recs), level, n, recs)
	}
	for _, r := range recs {
		if got, _ := attr(r, "addr"); got != addr {
			t.Errorf("%v record %q has addr %q, want %q", level, r.Message, got, addr)
		}
		if got, ok := attr(r, "err"); !ok || got == "" {
			t.Errorf("%v record %q does not carry the error", level, r.Message)
		}
	}
}

// pass lets d of virtual time go by and waits for the bubble to settle.
func pass(d time.Duration) {
	<-time.NewTimer(d).C
	synctest.Wait()
}

// wantID reads id from c, a client connection, and closes it.
func wantID(t *testing.T, c net.Conn, id string) {
	t.Helper()
	defer c.Close()
	got := make([]byte, len(id))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read through the proxy: %v", err)
	}
	if string(got) != id {
		t.Fatalf("read %q through the proxy, want %q", got, id)
	}
}

const (
	loopVIP         = "10.43.0.90"
	loopClusterAddr = "10.43.0.90:443"
	loopNodeAddr    = ":30443"
	loopBackendID   = "apiserver"
)

var loopKey = PortKey{ClusterIP: loopVIP, Port: 443, Protocol: netv1.ProtocolTCP}

// startLoopService runs a Proxy on n serving one TCP Service port, with a NodePort
// and one backend.
func startLoopService(t *testing.T, n *scriptedNet, alias aliasManager, h *captureHandler, opts ...Option) *Proxy {
	t.Helper()
	backends := newFakeTCPNet()
	backends.add(t, "10.42.0.5:6444", loopBackendID)
	base := []Option{
		withAliasManager(alias), withBinder(n), withListenNodePort(n.open),
		withDialBackend(backends.dial), WithLogger(slog.New(h)),
	}
	p := New(NewRoutingTable(netip.Prefix{}), append(base, opts...)...)
	startProxy(t, p)
	reconcileLoopService(t, p)
	return p
}

// reconcileLoopService delivers startLoopService's Service port to p, as an event
// for it would.
func reconcileLoopService(t *testing.T, p *Proxy) {
	t.Helper()
	port := &netv1.ServicePort{Port: loopKey.Port, Protocol: loopKey.Protocol, NodePort: 30443}
	if err := p.Reconcile(loopVIP, port, []netv1.Endpoint{{IP: "10.42.0.5", Port: 6444, Ready: true}}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	synctest.Wait()
}

// wantErrorCounts fails the test unless h's Warn records carry exactly these error
// counts, in order.
func wantErrorCounts(t *testing.T, h *captureHandler, want ...string) {
	t.Helper()
	var got []string
	for _, r := range recordsAt(h, slog.LevelWarn) {
		n, _ := attr(r, "errors")
		got = append(got, n)
	}
	if !slices.Equal(got, want) {
		t.Errorf("error counts on the Warn records = %v, want %v", got, want)
	}
}

// repeatErr is n times err.
func repeatErr(err error, n int) []error { return slices.Repeat([]error{err}, n) }

// wantBackoff fails the test unless the waits that followed l's first calls are
// want; a 0 stands for a call that waited for a connection and is not checked.
func wantBackoff(t *testing.T, l *scriptedListener, want []time.Duration) {
	t.Helper()
	at := l.acceptedAt()
	if len(at) != len(want)+1 {
		t.Fatalf("Accept was called %d times, want %d", len(at), len(want)+1)
	}
	for i, w := range want {
		if got := at[i+1].Sub(at[i]); w != 0 && got != w {
			t.Errorf("wait after Accept call %d = %v, want %v", i, got, w)
		}
	}
}

// burstWaits is the back-off of ten temporary errors in a row.
var burstWaits = []time.Duration{
	5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond,
	160 * time.Millisecond, 320 * time.Millisecond, 640 * time.Millisecond, time.Second, time.Second,
}

// TestServeSurvivesATemporaryAcceptError pins that running out of file descriptors
// does not end a Service's accept loop: it logs at a limited rate, backs off, and
// serves the next connection on the same listener. Before, the loop returned on the
// first error and left the socket open, so the address was dead until a restart.
func TestServeSurvivesATemporaryAcceptError(t *testing.T) {
	t.Parallel()
	for name, addr := range map[string]string{"ClusterIP": loopClusterAddr, "NodePort": loopNodeAddr} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				// Ten errors, a connection, two errors.
				script := append(repeatErr(acceptErr(syscall.EMFILE), len(burstWaits)), nil)
				script = append(script, repeatErr(acceptErr(syscall.ENFILE), 2)...)
				n := newScriptedNet(map[string][][]error{addr: {script}})
				h := &captureHandler{}
				startLoopService(t, n, newNoopAliasManager(), h)
				l := n.at(t, addr, 1)[0]

				wantID(t, l.connect(t), loopBackendID)
				wantID(t, l.connect(t), loopBackendID)
				synctest.Wait()

				// Every error falls within one throttle interval of the first.
				wantLogged(t, h, slog.LevelWarn, 1, addr)
				wantErrorCounts(t, h, "1")
				wantLogged(t, h, slog.LevelError, 0, addr)
				waits := append(slices.Clone(burstWaits), 0, 5*time.Millisecond, 10*time.Millisecond, 0)
				wantBackoff(t, l, waits)
				if l.isClosed() {
					t.Error("the listener was closed")
				}
			})
		})
	}

	t.Run("a long outage keeps leaving lines", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			// The ninth error comes at 1.275 s and each later one a second after the
			// last, so the lines fall at 0, 10.275 and 20.275 s.
			n := newScriptedNet(map[string][][]error{loopClusterAddr: {repeatErr(acceptErr(syscall.EMFILE), 30)}})
			h := &captureHandler{}
			startLoopService(t, n, newNoopAliasManager(), h)
			wantID(t, n.at(t, loopClusterAddr, 1)[0].connect(t), loopBackendID)
			wantLogged(t, h, slog.LevelWarn, 3, loopClusterAddr)
			wantErrorCounts(t, h, "1", "17", "10")
		})
	})

	t.Run("alternating errors and connections log one line", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			const pairs = 20
			script := slices.Repeat([]error{acceptErr(syscall.EMFILE), nil}, pairs)
			n := newScriptedNet(map[string][][]error{loopClusterAddr: {script}})
			h := &captureHandler{}
			startLoopService(t, n, newNoopAliasManager(), h)
			l := n.at(t, loopClusterAddr, 1)[0]
			for range pairs {
				wantID(t, l.connect(t), loopBackendID)
			}
			wantLogged(t, h, slog.LevelWarn, 1, loopClusterAddr)
		})
	})

	for name, script := range map[string][]error{
		"closed while waiting for a connection": nil,
		"closed during a back-off":              repeatErr(acceptErr(syscall.EMFILE), 1000),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				n := newScriptedNet(map[string][][]error{loopClusterAddr: {script}})
				h := &captureHandler{}
				p := startLoopService(t, n, newNoopAliasManager(), h)
				l := n.at(t, loopClusterAddr, 1)[0]
				pass(3 * time.Second)
				warns := len(recordsAt(h, slog.LevelWarn))

				p.ReconcileDelete(loopKey)
				synctest.Wait()
				if !l.isClosed() {
					t.Fatal("the deleted port's listener is open")
				}
				calls := len(l.acceptedAt())
				pass(time.Minute)
				if got := len(l.acceptedAt()); got != calls {
					t.Errorf("Accept was called %d more times after the close", got-calls)
				}
				n.at(t, loopClusterAddr, 1) // not reopened
				if got := len(recordsAt(h, slog.LevelWarn)); got != warns {
					t.Errorf("the close logged %d Warn records", got-warns)
				}
				wantLogged(t, h, slog.LevelError, 0, loopClusterAddr)
			})
		})
	}
}

// TestBrokenServiceListenerIsReopened pins the other half: an accept error that is
// not temporary closes the listener, so the kernel stops accepting into a queue
// nobody reads, and the port's worker opens it again after a growing delay. The
// port's other listener and the VIP's alias are left alone.
func TestBrokenServiceListenerIsReopened(t *testing.T) {
	t.Parallel()
	broken := []error{acceptErr(syscall.EINVAL)}
	tests := []struct {
		name        string
		addr, other string
	}{
		{name: "ClusterIP", addr: loopClusterAddr, other: loopNodeAddr},
		{name: "NodePort", addr: loopNodeAddr, other: loopClusterAddr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				// The first three listeners break at once, the fourth works.
				n := newScriptedNet(map[string][][]error{tt.addr: {broken, broken, broken}})
				h, alias := &captureHandler{}, newNoopAliasManager()
				startLoopService(t, n, alias, h)

				if !n.at(t, tt.addr, 1)[0].isClosed() {
					t.Fatal("the broken listener is still open")
				}
				wantLogged(t, h, slog.LevelError, 1, tt.addr)

				pass(openRetryMax)
				ls := n.at(t, tt.addr, 4)
				for i, want := range []time.Duration{openRetryInitial, 2 * openRetryInitial, 4 * openRetryInitial} {
					if got := ls[i+1].acceptedAt()[0].Sub(ls[i].acceptedAt()[0]); got != want {
						t.Errorf("listener %d was reopened after %v, want %v", i, got, want)
					}
				}
				wantLogged(t, h, slog.LevelError, 3, tt.addr)
				wantID(t, ls[3].connect(t), loopBackendID)

				other := n.at(t, tt.other, 1)[0]
				if other.isClosed() {
					t.Errorf("the listener at %s was closed too", tt.other)
				}
				wantID(t, other.connect(t), loopBackendID)
				if got := alias.removes(netip.MustParseAddr(loopVIP)); got != 0 {
					t.Errorf("the VIP's alias was removed %d times", got)
				}
			})
		})
	}
}

// TestBrokenNodePortAddressLeavesItsSiblings pins that a NodePort bound on several
// addresses loses only the one whose socket broke, for as long as that one cannot be
// bound again, and that the address set can still be changed meanwhile.
func TestBrokenNodePortAddressLeavesItsSiblings(t *testing.T) {
	t.Parallel()
	const badAddr, goodAddr, newAddr = "100.64.1.1:30443", "127.0.0.1:30443", "100.64.1.2:30443"
	tests := []struct {
		name string
		// rebinds says whether the broken address can be bound again.
		rebinds   bool
		wantBound int
	}{
		{name: "reopened", rebinds: true, wantBound: 2},
		{name: "never bound again", wantBound: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				n := newScriptedNet(map[string][][]error{badAddr: {{acceptErr(syscall.EINVAL)}}})
				n.refuse[badAddr] = func(attempt int) bool { return attempt > 0 && !tt.rebinds }
				h := &captureHandler{}
				p := startLoopService(t, n, newNoopAliasManager(), h, WithNodePortAddresses(addrs("100.64.1.1", "127.0.0.1")...))
				if !n.at(t, badAddr, 1)[0].isClosed() {
					t.Fatal("the broken listener is still open")
				}

				good := n.at(t, goodAddr, 1)[0]
				for _, d := range []time.Duration{0, openRetryInitial, 2 * openRetryMax} {
					pass(d)
					if good.isClosed() {
						t.Fatalf("the healthy address was closed within %v more", d)
					}
					wantID(t, good.connect(t), loopBackendID)
				}
				bad := n.at(t, badAddr, tt.wantBound)
				if tt.rebinds {
					wantID(t, bad[1].connect(t), loopBackendID)
					if got := bad[1].acceptedAt()[0].Sub(bad[0].acceptedAt()[0]); got != openRetryInitial {
						t.Errorf("the broken address was reopened after %v, want %v", got, openRetryInitial)
					}
				}

				if err := p.SetNodePortAddresses(addrs("100.64.1.1", "127.0.0.1", "100.64.1.2")...); err != nil {
					t.Fatalf("add an address: %v", err)
				}
				wantID(t, n.at(t, newAddr, 1)[0].connect(t), loopBackendID)
				n.at(t, goodAddr, 1) // never rebound
				n.at(t, loopClusterAddr, 1)
			})
		})
	}
}

// TestEventDuringTheReopenDelay pins what an event does to a broken socket that is
// waiting to be reopened: a delete cancels that, and any other event reopens it at
// once.
func TestEventDuringTheReopenDelay(t *testing.T) {
	t.Parallel()
	for name, addr := range map[string]string{"ClusterIP": loopClusterAddr, "NodePort": loopNodeAddr} {
		script := map[string][][]error{addr: {{acceptErr(syscall.EINVAL)}}}
		t.Run(name+" deleted", func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				n, alias := newScriptedNet(script), newNoopAliasManager()
				p := startLoopService(t, n, alias, &captureHandler{})
				p.ReconcileDelete(loopKey)
				pass(2 * openRetryMax)
				for _, a := range []string{loopClusterAddr, loopNodeAddr} {
					if !n.at(t, a, 1)[0].isClosed() {
						t.Errorf("the deleted port's listener at %s is open", a)
					}
				}
				if got := alias.removes(netip.MustParseAddr(loopVIP)); got != 1 {
					t.Errorf("the VIP's alias was removed %d times, want 1", got)
				}
			})
		})
		t.Run(name+" updated", func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				n := newScriptedNet(script)
				p := startLoopService(t, n, newNoopAliasManager(), &captureHandler{})
				reconcileLoopService(t, p)
				wantID(t, n.at(t, addr, 2)[1].connect(t), loopBackendID)
				pass(2 * openRetryMax)
				n.at(t, addr, 2)
			})
		})
	}
}

// TestPodRelaySurvivesAcceptErrors pins both halves for the vm pod relay: a
// temporary error is retried on the same listener, any other one closes it and has
// the relay open the port again.
func TestPodRelaySurvivesAcceptErrors(t *testing.T) {
	t.Parallel()
	const addr = "100.64.0.7:8080"
	tests := []struct {
		name   string
		script []error
		// wait is how long until the working listener is open, wantOpened how many
		// were opened by then.
		wait                  time.Duration
		wantOpened            int
		wantWarns, wantErrors int
	}{
		{name: "temporary", script: repeatErr(acceptErr(syscall.EMFILE), 4), wantOpened: 1, wantWarns: 1},
		{name: "broken", script: []error{acceptErr(syscall.EINVAL)}, wait: openRetryInitial, wantOpened: 2, wantErrors: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				n := newScriptedNet(map[string][][]error{addr: {tt.script}})
				h := &captureHandler{}
				backends := newRelayBackends()
				guest := backends.add(t, "192.168.64.5:8080", "guest")
				tbl := NewRoutingTable(netip.Prefix{})
				p := New(tbl, withAliasManager(newNoopAliasManager()), withBinder(n), withDialBackend(backends.dial),
					WithVMNetPrefix(netip.MustParsePrefix("192.168.64.0/24")), WithLogger(slog.New(h)))
				startProxy(t, p)
				tbl.SetTransportOverrides(map[netip.Addr]VMPodTransport{
					netip.MustParseAddr("100.64.0.7"): {Live: netip.MustParseAddr("192.168.64.5"), Ports: []uint16{8080}},
				})
				synctest.Wait()
				first := n.at(t, addr, 1)[0]
				if tt.wantErrors > 0 && !first.isClosed() {
					t.Fatal("the broken listener is still open")
				}
				if tt.wait > 0 {
					pass(tt.wait)
				}

				ls := n.at(t, addr, tt.wantOpened)
				wantID(t, ls[len(ls)-1].connectFrom(t, netip.MustParseAddrPort("100.64.0.1:40000")), guest.banner)
				wantLogged(t, h, slog.LevelWarn, tt.wantWarns, addr)
				wantLogged(t, h, slog.LevelError, tt.wantErrors, addr)
			})
		})
	}
}

// TestPodRelayRetriesArePerPod pins that a pod whose listener keeps breaking delays
// no other pod: not the first reopen of another broken listener, and not a bind
// retry that is already due sooner.
func TestPodRelayRetriesArePerPod(t *testing.T) {
	t.Parallel()
	const flappingAddr, otherAddr = "100.64.0.7:8080", "100.64.0.8:8080"
	flapping := map[netip.Addr]VMPodTransport{
		netip.MustParseAddr("100.64.0.7"): {Live: netip.MustParseAddr("192.168.64.5"), Ports: []uint16{8080}},
	}
	both := maps.Clone(flapping)
	both[netip.MustParseAddr("100.64.0.8")] = VMPodTransport{Live: netip.MustParseAddr("192.168.64.6"), Ports: []uint16{8080}}
	// Undisturbed, its listeners break at 0, 0.25, 0.75, 1.75, 3.75 and 7.75 s, and
	// the next delay is 8 s.
	breaksSixTimes := slices.Repeat([][]error{{acceptErr(syscall.EINVAL)}}, 6)
	start := func(t *testing.T, n *scriptedNet, pods map[netip.Addr]VMPodTransport) *RoutingTable {
		t.Helper()
		tbl := NewRoutingTable(netip.Prefix{})
		p := New(tbl, withAliasManager(newNoopAliasManager()), withBinder(n), withDialBackend(newRelayBackends().dial),
			WithVMNetPrefix(netip.MustParsePrefix("192.168.64.0/24")), WithLogger(slog.New(slog.DiscardHandler)))
		startProxy(t, p)
		tbl.SetTransportOverrides(pods)
		synctest.Wait()
		return tbl
	}

	t.Run("first break of another pod", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			// Fifteen temporary errors last 8.275 s; then the socket breaks.
			late := append(repeatErr(acceptErr(syscall.EMFILE), 15), acceptErr(syscall.EINVAL))
			n := newScriptedNet(map[string][][]error{flappingAddr: breaksSixTimes, otherAddr: {late}})
			start(t, n, both)
			pass(openRetryMax)
			ls := n.at(t, otherAddr, 2)
			calls := ls[0].acceptedAt()
			if got := ls[1].acceptedAt()[0].Sub(calls[len(calls)-1]); got != openRetryInitial {
				t.Errorf("the other pod's listener was reopened after %v, want %v", got, openRetryInitial)
			}
		})
	})

	t.Run("pending bind retry of another pod", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			n := newScriptedNet(map[string][][]error{flappingAddr: breaksSixTimes})
			n.refuse[otherAddr] = func(attempt int) bool { return attempt == 0 }
			tbl := start(t, n, flapping)
			pass(7600 * time.Millisecond)
			// This generation reopens the flapping listener at once, which breaks for
			// the sixth time, and fails to bind the new pod's.
			tbl.SetTransportOverrides(both)
			added := time.Now()
			synctest.Wait()
			n.at(t, flappingAddr, 6)
			n.at(t, otherAddr, 0)
			pass(openRetryInitial)
			if got := n.at(t, otherAddr, 1)[0].acceptedAt()[0].Sub(added); got != openRetryInitial {
				t.Errorf("the other pod's bind was retried after %v, want %v", got, openRetryInitial)
			}
		})
	})
}

// scriptedVIPConn is a fakeVIPConn whose first reads return errs. Only the relay's
// dispatcher reads it.
type scriptedVIPConn struct {
	*fakeVIPConn
	errs []error
}

func (c *scriptedVIPConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	if len(c.errs) > 0 {
		err := c.errs[0]
		c.errs = c.errs[1:]
		return 0, netip.AddrPort{}, err
	}
	return c.fakeVIPConn.ReadFromUDPAddrPort(b)
}

// TestUDPRelaySurvivesReadErrors pins both halves for the UDP VIP socket.
func TestUDPRelaySurvivesReadErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name                  string
		errs                  []error
		wantBound             int
		wantWarns, wantErrors int
	}{
		{name: "temporary", errs: repeatErr(acceptErr(syscall.ENOBUFS), 4), wantBound: 1, wantWarns: 1},
		{name: "broken", errs: []error{acceptErr(syscall.EBADF)}, wantBound: 2, wantErrors: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				bound := make(chan *scriptedVIPConn, 4)
				errs := tt.errs
				listen := func(ap netip.AddrPort) (udpVIPConn, error) {
					c := &scriptedVIPConn{fakeVIPConn: newFakeVIPConn(ap), errs: errs}
					errs = nil // only the port's worker binds
					bound <- c
					return c, nil
				}
				h := &captureHandler{}
				p := New(NewRoutingTable(netip.Prefix{}), withAliasManager(newNoopAliasManager()),
					withListenUDP(listen), WithLogger(slog.New(h)))
				startProxy(t, p)
				// No backend: a datagram is read and dropped, which is all this needs.
				port := &netv1.ServicePort{Port: int32(fakeRelayVIP.Port()), Protocol: netv1.ProtocolUDP}
				if err := p.Reconcile(fakeRelayVIP.Addr().String(), port, nil); err != nil {
					t.Fatalf("reconcile: %v", err)
				}
				pass(openRetryInitial)

				if got := len(bound); got != tt.wantBound {
					t.Fatalf("the VIP socket was bound %d times, want %d", got, tt.wantBound)
				}
				var conn *scriptedVIPConn
				for i := range tt.wantBound {
					conn = <-bound
					if last := i == tt.wantBound-1; conn.closed() == last {
						t.Fatalf("VIP socket %d closed = %v, want %v", i, conn.closed(), !last)
					}
				}
				conn.deliver(t, netip.MustParseAddrPort("10.42.0.20:5000"), "ping")
				wantLogged(t, h, slog.LevelWarn, tt.wantWarns, fakeRelayVIP.String())
				wantLogged(t, h, slog.LevelError, tt.wantErrors, fakeRelayVIP.String())
			})
		})
	}
}

// refusedUpstream is a fakeUpstream whose reads fail as those of a connected UDP
// socket do once the backend answered with port unreachable.
type refusedUpstream struct{ *fakeUpstream }

func (u refusedUpstream) Read([]byte) (int, error) {
	return 0, &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("read", syscall.ECONNREFUSED)}
}

// TestUDPFlowWithABrokenUpstreamIsReplaced pins that a flow whose reader ended is
// not kept: before, the client's datagrams went on into it and no reply ever came
// back while the client kept sending.
func TestUDPFlowWithABrokenUpstreamIsReplaced(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		be := newFakeUDPBackend(true)
		budget := newUDPBudget(MaxUDPFlows, MaxUDPFlows)
		r := newFakeRelay(be, time.Minute, maxUDPFlowsPerSource, budget)
		r.dial = func(laddr, raddr *net.UDPAddr) (udpUpstream, error) {
			up, err := be.dial(laddr, raddr)
			if err == nil && be.dials() == 1 {
				return refusedUpstream{be.upstream(0)}, nil
			}
			return up, err
		}
		r.start()
		defer func() { _ = r.Close() }()
		conn := r.conn.(*fakeVIPConn)
		client := netip.MustParseAddrPort("10.42.0.20:5000")

		conn.deliver(t, client, "one")
		synctest.Wait()
		if got := r.flowCount(); got != 0 {
			t.Fatalf("%d flows after the upstream broke, want 0", got)
		}
		if got, src := budget.liveTotal(), r.perSourceTotal(); got != 0 || src != 0 {
			t.Errorf("the ended flow is still counted: budget %d, per source %d", got, src)
		}
		if !be.upstream(0).closed() {
			t.Error("the broken upstream socket was not closed")
		}

		conn.deliver(t, client, "two")
		if got := conn.reply(t); string(got.data) != "two" || got.addr != client {
			t.Errorf("reply = %q to %v, want %q to %v", got.data, got.addr, "two", client)
		}
	})
}

// replyDroppingConn is a fakeVIPConn whose first reply write fails, as one does when
// the socket buffer is full.
type replyDroppingConn struct {
	*fakeVIPConn
	writes atomic.Int32
}

func (c *replyDroppingConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if c.writes.Add(1) == 1 {
		return 0, &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendto", syscall.ENOBUFS)}
	}
	return c.fakeVIPConn.WriteToUDPAddrPort(b, addr)
}

// TestUDPFlowSurvivesAFailedReply pins that a reply that cannot be written is lost
// alone: the flow goes on relaying, and is swept once idle like any other.
func TestUDPFlowSurvivesAFailedReply(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		be := newFakeUDPBackend(true)
		budget := newUDPBudget(MaxUDPFlows, MaxUDPFlows)
		r := newFakeRelay(be, udpFlowIdleTimeout, maxUDPFlowsPerSource, budget)
		conn := r.conn.(*fakeVIPConn)
		failing := &replyDroppingConn{fakeVIPConn: conn}
		r.conn = failing
		r.start()
		defer func() { _ = r.Close() }()
		client := netip.MustParseAddrPort("10.42.0.20:5000")

		conn.deliver(t, client, "one")
		synctest.Wait()
		if got := failing.writes.Load(); got != 1 {
			t.Fatalf("%d replies were written, want the one that fails", got)
		}
		if got := r.flowCount(); got != 1 {
			t.Fatalf("%d flows after a failed reply, want 1", got)
		}
		conn.deliver(t, client, "two")
		if got := conn.reply(t); string(got.data) != "two" {
			t.Errorf("reply = %q, want %q", got.data, "two")
		}
		if got := be.dials(); got != 1 {
			t.Errorf("the backend was dialed %d times, want 1", got)
		}

		pass(2 * udpFlowIdleTimeout)
		if got, live := r.flowCount(), budget.liveTotal(); got != 0 || live != 0 {
			t.Errorf("idle flow not swept: %d flows, budget %d", got, live)
		}
		if !be.upstream(0).closed() {
			t.Error("the swept flow's upstream socket is open")
		}
	})
}
