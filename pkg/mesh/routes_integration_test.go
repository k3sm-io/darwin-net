//go:build integration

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

package mesh

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"k3sm.io/apis/k3smtest"
	"k3sm.io/darwin-net/pkg/podnet"
)

// The test node's /24. It is deliberately not 100.64.0.0/24 (which
// TestMeshDeviceBringUpOnRealUTUN uses) so the two root-gated tests never contend
// for the same lo0 alias or the same route.
var (
	routeTestSelf    = netip.MustParsePrefix("100.66.0.0/24")
	routeTestPeer    = netip.MustParsePrefix("100.66.9.0/24")
	routeTestPeerSrc = netip.MustParseAddr("100.66.9.5")
	routeTestHost    = netip.MustParsePrefix("100.66.9.7/32")
)

// TestKernelRoutesLandOnlyWithAUTUNAddress is the hardware-level root-cause pin for
// the defect the mesh shipped with: a per-peer route bound to an ADDRESSLESS utun
// is rejected by the kernel with ENETUNREACH. The applier then drove route(8),
// which prints that complaint and STILL EXITS 0 — so an applier that trusted the
// exit status logged "routes=1" with an empty kernel table and sent every
// cross-node packet to the host's default gateway.
//
// It asserts both halves against the real kernel: addressless -> the routing
// socket refuses the write with ENETUNREACH and the route is absent from the table
// read-back; with the utun carrying podnet.MeshLinkIP -> the same request lands and
// the read-back proves it. It is root-gated (k3smtest.SkipUnless on root) and does NOT run
// in the unit pass.
func TestKernelRoutesLandOnlyWithAUTUNAddress(t *testing.T) {
	requireRoot(t)
	ctx := context.Background()
	rt := kernelRouteTable{}

	_, iface := newTestUTUN(t)

	// (1) Addressless: the routing socket reports the refusal synchronously, and
	// the kernel table is the verdict regardless: it must NOT hold the route.
	report, err := rt.Add(ctx, Route{Prefix: routeTestPeer, Interface: iface})
	t.Logf("addressless add reported: %q", report)
	if !errors.Is(err, unix.ENETUNREACH) {
		t.Errorf("addressless add err = %v, want the kernel's ENETUNREACH from the routing-socket write", err)
	}
	if routeIsOn(t, rt, routeTestPeer, iface) {
		t.Fatalf("a route landed on the addressless %s; this test's premise (and the fix it guards) no longer holds", iface)
	}

	// (2) With the utun carrying its own point-to-point address, the same add lands.
	linkIP, err := podnet.MeshLinkIP(routeTestSelf)
	if err != nil {
		t.Fatalf("MeshLinkIP: %v", err)
	}
	mustRun(t, "ifconfig", iface, "inet", linkIP.String(), linkIP.String(), "netmask", "255.255.255.255", "up")
	if report, err := rt.Add(ctx, Route{Prefix: routeTestPeer, Interface: iface}); err != nil {
		t.Fatalf("add %s -> %s: %v (%s)", routeTestPeer, iface, err, report)
	}
	t.Cleanup(func() { _, _ = rt.Delete(context.Background(), Route{Prefix: routeTestPeer, Interface: iface}) })
	if !routeIsOn(t, rt, routeTestPeer, iface) {
		t.Fatalf("route %s is absent from the kernel table on %s even with the link address %s assigned", routeTestPeer, iface, linkIP)
	}

	// (3) The read-back also refuses the wrong interface: the same prefix is not
	// reported on lo0, so a route that landed elsewhere can never satisfy the mesh.
	if routeIsOn(t, rt, routeTestPeer, "lo0") {
		t.Fatalf("route %s is reported on lo0; the read-back is not interface-scoped", routeTestPeer)
	}

	// (4) Deleting it removes it from the table, so teardown is leak-free.
	if _, err := rt.Delete(ctx, Route{Prefix: routeTestPeer, Interface: iface}); err != nil {
		t.Fatalf("delete %s -> %s: %v", routeTestPeer, iface, err)
	}
	if routeIsOn(t, rt, routeTestPeer, iface) {
		t.Fatalf("route %s survived its delete on %s", routeTestPeer, iface)
	}
}

// TestInboundTunnelTrafficToTheMeshIPIsAnswered pins the local-delivery half of the
// datapath against the real kernel: with the mesh-egress source on lo0 and the peer
// route on the utun, an ICMP echo request that arrives ON THE UTUN addressed to
// this node's mesh IP is delivered, answered, and the reply is routed back OUT the
// utun. It reproduces the live-lab symptom (a decrypted echo request drew no reply)
// and pins its actual cause: the reply path needs the peer route, which never
// landed. It also pins the address placement — the mesh IP must stay on lo0, since
// an address on the utun is reached over the utun and stops being loopback-dialable
// by the node's own processes.
//
// The utun here is bare (no wireguard), which is exactly what makes the assertion
// possible: a packet written to the tun fd is what wireguard would hand the kernel
// after decryption. Cross-node reachability between two real Macs remains the
// two-Mac lab gate's job.
func TestInboundTunnelTrafficToTheMeshIPIsAnswered(t *testing.T) {
	requireRoot(t)
	ctx := context.Background()
	rt := kernelRouteTable{}
	requireNoLiveMesh(t, rt)

	dev, iface := newTestUTUN(t)

	linkIP, err := podnet.MeshLinkIP(routeTestSelf)
	if err != nil {
		t.Fatalf("MeshLinkIP: %v", err)
	}
	meshIP, err := podnet.MeshEgressIP(routeTestSelf)
	if err != nil {
		t.Fatalf("MeshEgressIP: %v", err)
	}
	mustRun(t, "ifconfig", iface, "inet", linkIP.String(), linkIP.String(), "netmask", "255.255.255.255", "up")
	mustRun(t, "ifconfig", "lo0", "alias", meshIP.String()+"/32")
	t.Cleanup(func() { _ = exec.Command("ifconfig", "lo0", "-alias", meshIP.String()).Run() })

	if _, err := rt.Add(ctx, Route{Prefix: routeTestPeer, Interface: iface}); err != nil {
		t.Fatalf("add peer route: %v", err)
	}
	t.Cleanup(func() { _, _ = rt.Delete(context.Background(), Route{Prefix: routeTestPeer, Interface: iface}) })
	if !routeIsOn(t, rt, routeTestPeer, iface) {
		t.Fatalf("peer route %s did not land on %s", routeTestPeer, iface)
	}

	// The mesh IP stays locally bindable and loopback-dialable (the node's control
	// plane listens on it); an address moved onto the utun would not be.
	ln, err := net.Listen("tcp", net.JoinHostPort(meshIP.String(), "0"))
	if err != nil {
		t.Fatalf("bind the mesh IP: %v", err)
	}
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("same-node dial of the mesh IP %s: %v (the mesh IP is no longer loopback-reachable)", ln.Addr(), err)
	}
	_ = conn.Close()
	_ = ln.Close()

	replies := make(chan []byte, 4)
	go func() {
		bufs := [][]byte{make([]byte, 2048)}
		sizes := make([]int, 1)
		for {
			n, err := dev.Read(bufs, sizes, 4)
			if err != nil {
				return
			}
			if n > 0 {
				p := make([]byte, sizes[0])
				copy(p, bufs[0][4:4+sizes[0]])
				replies <- p
			}
		}
	}()

	req := icmpEchoRequest(routeTestPeerSrc, meshIP)
	frame := make([]byte, 4+len(req))
	copy(frame[4:], req)
	if _, err := dev.Write([][]byte{frame}, 4); err != nil {
		t.Fatalf("inject the decrypted echo request: %v", err)
	}

	deadline := time.After(5 * time.Second)
	for {
		select {
		case p := <-replies:
			if len(p) < 21 || p[9] != 1 /* ICMP */ || p[20] != 0 /* echo reply */ {
				continue // unrelated traffic on the tunnel
			}
			src, _ := netip.AddrFromSlice(p[12:16])
			dst, _ := netip.AddrFromSlice(p[16:20])
			if src != meshIP || dst != routeTestPeerSrc {
				t.Fatalf("echo reply src/dst = %s -> %s, want %s -> %s", src, dst, meshIP, routeTestPeerSrc)
			}
			return
		case <-deadline:
			t.Fatalf("no ICMP echo reply left %s within 5s: an echo request that arrived on the tunnel for this node's mesh IP %s was not answered", iface, meshIP)
		}
	}
}

// TestKernelRouteTableAnswersPresentAndAbsent pins, against the real kernel, the
// two errnos the routing-socket path maps and the host-route shape, which the
// unit tests pin only against a fake writer. Each case starts from an empty
// table on the utun and leaves it empty. Root-gated, like its siblings.
func TestKernelRouteTableAnswersPresentAndAbsent(t *testing.T) {
	requireRoot(t)
	ctx := context.Background()
	rt := kernelRouteTable{}
	// A deliberately conservative skip: the fixed test prefixes sit inside the
	// cluster pod range, and the kernel refuses an add only when a peer owns
	// exactly the same /24, but a host with any pod-range route on a utun is a
	// running node, and a result there says more about that node than about this
	// code. Skip and say so, like the inbound-tunnel test does.
	requireNoLiveMesh(t, rt)

	_, iface := newTestUTUN(t)
	linkIP, err := podnet.MeshLinkIP(routeTestSelf)
	if err != nil {
		t.Fatalf("MeshLinkIP: %v", err)
	}
	mustRun(t, "ifconfig", iface, "inet", linkIP.String(), linkIP.String(), "netmask", "255.255.255.255", "up")

	// mustAdd installs prefix and removes it when the case ends, so a failing
	// assertion in one case cannot leak a route into the next.
	mustAdd := func(t *testing.T, prefix netip.Prefix) {
		t.Helper()
		if report, err := rt.Add(ctx, Route{Prefix: prefix, Interface: iface}); err != nil {
			t.Fatalf("add %s: %v (%s)", prefix, err, report)
		}
		t.Cleanup(func() { _, _ = rt.Delete(context.Background(), Route{Prefix: prefix, Interface: iface}) })
		if !routeIsOn(t, rt, prefix, iface) {
			t.Fatalf("route %s is absent from the table on %s after its add", prefix, iface)
		}
	}

	t.Run("a second add of a present route is refused with EEXIST and the route stays", func(t *testing.T) {
		mustAdd(t, routeTestPeer)
		report, err := rt.Add(ctx, Route{Prefix: routeTestPeer, Interface: iface})
		if !errors.Is(err, unix.EEXIST) {
			t.Fatalf("second add err = %v (report %q), want EEXIST", err, report)
		}
		if !routeIsOn(t, rt, routeTestPeer, iface) {
			t.Fatalf("route %s left %s after the refused second add", routeTestPeer, iface)
		}
	})

	t.Run("a delete of an absent route is not an error and the route stays absent", func(t *testing.T) {
		if routeIsOn(t, rt, routeTestPeer, iface) {
			t.Fatalf("route %s is on %s before the case starts", routeTestPeer, iface)
		}
		if report, err := rt.Delete(ctx, Route{Prefix: routeTestPeer, Interface: iface}); err != nil {
			t.Fatalf("delete of an absent route err = %v (report %q), want nil: ESRCH is the idempotent case", err, report)
		}
		if routeIsOn(t, rt, routeTestPeer, iface) {
			t.Fatalf("route %s appeared after a delete", routeTestPeer)
		}
	})

	t.Run("a host route lands as a /32 and deletes", func(t *testing.T) {
		mustAdd(t, routeTestHost)
		// A belt-and-braces check: mustAdd already requires the exact /32, so a
		// read-back that only showed the /24 fails there first. This negative
		// catches the remaining case, a table that shows both the /32 and its
		// containing /24 at once.
		if routeIsOn(t, rt, routeTestPeer, iface) {
			t.Fatalf("the /32 add reads back as its /24 %s; the read-back lost the prefix length", routeTestPeer)
		}
		if _, err := rt.Delete(ctx, Route{Prefix: routeTestHost, Interface: iface}); err != nil {
			t.Fatalf("delete %s: %v", routeTestHost, err)
		}
		if routeIsOn(t, rt, routeTestHost, iface) {
			t.Fatalf("host route %s survived its delete", routeTestHost)
		}
	})
}

// requireNoLiveMesh skips a datapath test on a host whose own mesh is up: a live
// node holds the mesh-egress alias on lo0 and steers the peer range over its own
// utun, so an echo injected on this test's bare utun is answered by that node's
// stack, not by the path under test. The test needs a Mac with nothing up; saying
// so is better than a timeout that reads as a datapath failure.
//
// It fires on any host with a mesh utun up, because the utun's own link address
// sits in the pod range. Once a single-Mac server brings its mesh utun up, the
// skip becomes the ordinary outcome on a dev host with a running server: run
// these tests with the node stopped, not against a live cluster.
func requireNoLiveMesh(t *testing.T, rt kernelRouteTable) {
	t.Helper()
	have, err := rt.List(context.Background())
	if err != nil {
		t.Fatalf("list kernel routes: %v", err)
	}
	for _, r := range have {
		if podnet.ClusterPodCIDR.Contains(r.Prefix.Addr()) && strings.HasPrefix(r.Interface, "utun") {
			t.Skipf("a live mesh owns %s on %s; this test needs a Mac with no k3sm node up", r.Prefix, r.Interface)
		}
	}
}

// requireRoot gates a test that cannot run unprivileged (it creates a utun, assigns
// addresses and installs kernel routes) on the root capability: a skip on an unprivileged machine,
// a failure when K3SM_CI_REQUIRE names root.
func requireRoot(t *testing.T) {
	t.Helper()
	k3smtest.SkipUnless(t, k3smtest.Root)
}

// newTestUTUN creates a real utun for the duration of the test and returns it with
// its resolved name. Closing the tun destroys the interface, and with it every
// address and route the test put on it.
func newTestUTUN(t *testing.T) (tun.Device, string) {
	t.Helper()
	dev, err := tun.CreateTUN("utun", MTU)
	if err != nil {
		t.Fatalf("create utun: %v", err)
	}
	t.Cleanup(func() { _ = dev.Close() })
	name, err := dev.Name()
	if err != nil {
		t.Fatalf("resolve utun name: %v", err)
	}
	return dev, name
}

// routeIsOn reports whether the kernel's own routing table currently holds prefix
// bound to iface. It is the read-back the applier trusts, exercised here against
// the real kernel.
func routeIsOn(t *testing.T, rt kernelRouteTable, prefix netip.Prefix, iface string) bool {
	t.Helper()
	have, err := rt.List(context.Background())
	if err != nil {
		t.Fatalf("list kernel routes: %v", err)
	}
	for _, r := range have {
		if r.Prefix == prefix.Masked() && r.Interface == iface {
			return true
		}
	}
	return false
}

// mustRun runs a privileged setup command, failing the test with its output.
func mustRun(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
}

// icmpEchoRequest builds a complete IPv4 ICMP echo request, the packet wireguard
// hands the kernel after decrypting a peer's ping of this node's mesh IP.
func icmpEchoRequest(src, dst netip.Addr) []byte {
	icmp := make([]byte, 16)
	icmp[0] = 8 // echo request
	binary.BigEndian.PutUint16(icmp[4:], 0x6b33)
	binary.BigEndian.PutUint16(icmp[6:], 1)
	copy(icmp[8:], "k3sm-mesh")
	binary.BigEndian.PutUint16(icmp[2:], onesComplementChecksum(icmp))

	ip := make([]byte, 20)
	ip[0] = 0x45 // IPv4, 5-word header
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(icmp)))
	binary.BigEndian.PutUint16(ip[4:], 0x6b33)
	ip[8] = 64 // TTL
	ip[9] = 1  // ICMP
	s, d := src.As4(), dst.As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	binary.BigEndian.PutUint16(ip[10:], onesComplementChecksum(ip))
	return append(ip, icmp...)
}

// onesComplementChecksum is the internet checksum (RFC 1071) over b.
func onesComplementChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
