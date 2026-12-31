<!-- readme-header:start -->
<p align="center">
  <img src="./brand/readme/hero.svg" width="100%" alt="k3sm darwin net pod networking macOS"/>
</p>

<p align="center">
  <a href="README.md"><img src="./brand/readme/nav-build-order.svg" alt="Build Order"/></a>&nbsp;
  <a href="README.md#packages"><img src="./brand/readme/nav-packages.svg" alt="Packages"/></a>&nbsp;
  <a href="docs/EGRESS-DATAPATH.md"><img src="./brand/readme/nav-egress-datapath.svg" alt="Egress Datapath"/></a>&nbsp;
  <a href="shim/getaddrinfo_shim.c"><img src="./brand/readme/nav-dns-shim.svg" alt="DNS Shim"/></a>
</p>

<p align="center">
  <a href="shim/getaddrinfo_shim.c"><img src="./brand/readme/card-dns-shim.svg" width="48.8%" alt="DNS Bind Egress Shim"/></a>&nbsp;
  <a href="docs/EGRESS-DATAPATH.md"><img src="./brand/readme/card-egress-packages.svg" width="48.8%" alt="Egress Datapath Packages"/></a>
</p>

---
<!-- readme-header:end -->

# darwin-net

`darwin-net` is the pod-networking module of [k3sm](https://github.com/k3sm-io/k3sm), a
Kubernetes distribution for macOS on Apple Silicon. Kubernetes pods on k3sm are native Darwin
processes with no network namespace, so there is no kernel dataplane to hook the way flannel or
kube-proxy do on Linux. This module builds the same functions in userspace instead: an IP for
every pod (a `/32` alias on `lo0`), a Service proxy that load-balances ClusterIP and NodePort
traffic, a WireGuard mesh that connects pod networks across nodes, and a DNS shim that resolves
cluster names inside a pod process. It is the macOS analog of flannel, kube-proxy, and a CNI
plugin combined, built without a dependency on a container network namespace.

## Where this fits in the build

k3sm is built from four Go repositories. [`apis`](https://github.com/k3sm-io/apis) holds the
shared gRPC and CRD types and depends on nothing else. `darwin-net` and
[`runtimed`](https://github.com/k3sm-io/runtimed) each import `apis` and build independently of
each other: `darwin-net` handles pod networking, `runtimed` handles the sandboxed process
runtime. [`k3sm`](https://github.com/k3sm-io/k3sm) imports both to assemble the control plane, the
node agent, and the CLI into one binary.

```
apis  →  darwin-net, runtimed  →  k3sm
```

Nothing outside this repository depends on `darwin-net` reaching back into `k3sm` or `runtimed`;
the `PodNetwork` interface in `pkg/podnet` is the seam the runtime calls into, not the other way
around.

## Packages

| Package | What it does |
|---|---|
| [`pkg/podnet`](pkg/podnet) | IP-per-pod allocation: carves each node's `/24` out of the cluster pod CIDR, hands out `/32` addresses, and plumbs them onto `lo0`. Implements `PodNetwork`, the seam the runtime calls on pod setup and teardown. Also selects the guest-networking path for VM-backed pods. |
| [`pkg/proxy`](pkg/proxy) | The userspace Service proxy: one listening socket per ClusterIP:port, bound on a dedicated `lo0` alias, plus a NodePort listener where a port declares one. Load-balances to Ready backends from the Services and EndpointSlices APIs, with ClientIP session affinity and a NetworkPolicy L4 subset (see "NetworkPolicy" below). An endpoint at a loopback, unspecified, link-local, multicast or broadcast address is refused and logged. |
| [`pkg/mesh`](pkg/mesh) | A WireGuard mesh over a root-created `utun` that routes (never NATs) pod traffic between nodes. Peers, endpoints, and pod CIDRs come from the `MeshPeer` CRD in `apis`, watched and reconciled continuously. It also probes the peers on a direct Thunderbolt link with ICMP echoes (every 5 s, dead after 3 misses), so a cable whose far end sleeps or hangs is noticed. |
| [`pkg/dns`](pkg/dns) | Pod DNS: the pure-Go reference resolver (`ndots`/search-domain expansion) that the `getaddrinfo` shim mirrors, the per-pod DNS config the shim consumes, and `/etc/resolv.conf` rendering for Linux VM guests. |
| [`pkg/ingress`](pkg/ingress) | An in-process L7 HTTP(S) reverse proxy fronting the ClusterIP VIPs the Service proxy already owns: host/path routing, in-memory-only TLS termination, no bundled Traefik or nginx binary. |
| [`pkg/netbind`](pkg/netbind) | The shared listener-bind seam used by the Service proxy and the ingress proxy: bind directly, or ask the root daemon to bind and adopt the resulting socket over `SCM_RIGHTS`. |
| [`pkg/netd`](pkg/netd) | The logic of the root network daemon: `lo0` alias management, the WireGuard `utun` and its routes, and privileged port binds, plus the interconnect aliases on `bridge0`. See "Privilege split" below. |
| [`pkg/linkenum`](pkg/linkenum) | Enumerates a Mac's Thunderbolt ports for the interconnect reporter: each receptacle, the network interface it presents as, the domain at each end of a cable, and the RDMA device a port carries. Unprivileged, exec-only, no cgo. |
| [`pkg/linkwatch`](pkg/linkwatch) | Reports network-interface link changes (up, down, vanished), so a Thunderbolt cable plugged or pulled is noticed without waiting for a periodic resync. A 2-second unprivileged poll is the mandatory source. |
| [`pkg/tcpseg`](pkg/tcpseg) | Clamps the TCP maximum segment size of connections opened and accepted toward pod and Service addresses, so a flow negotiated over the loopback cannot carry loopback-sized segments onto a smaller link. |
| [`pkg/netpol`](pkg/netpol) | Evaluates `networking.k8s.io/v1` NetworkPolicy objects as a pure function: separate Ingress and Egress verdicts for one connection, from the objects the caller hands in, with no informer, I/O, clock or state. It enforces nothing: nothing in this module's datapath calls it yet. |
| [`shim/getaddrinfo_shim.c`](shim/getaddrinfo_shim.c) | A `DYLD_INSERT_LIBRARIES` dylib, built with `clang` rather than cgo, that interposes `getaddrinfo`, `bind`, `connect`, and `sendto` inside a pod process: it resolves cluster names by querying the cluster DNS server over the cluster DNS VIP (applying `ndots`/search expansion), rewrites a wildcard bind onto the pod's own IP, pins an outbound connection's source address for mesh-egress traffic, and, through `connect` and `sendto`, carries the loopback rung that reaches the pod's own listener. |

[`docs/EGRESS-DATAPATH.md`](docs/EGRESS-DATAPATH.md) is a reference record of the egress datapath: the chain a pod's outbound request takes and the host-side addresses and listeners involved, cited from the code. It records the path; it enforces nothing.

## Privilege split

macOS requires root for `lo0` alias creation, `utun` device creation, and binding a port below
1024. The mesh loads no `pf` rule; on teardown it only flushes the `io.k3sm.mesh` anchor an older
release may have loaded. `pkg/netd` is the only component in this repository that performs those
operations. It ships as a library, not a standalone binary: in deployment the single `k3sm` binary
re-execs itself in a "netd" mode and imports `netd.Server` to run it. Everything else,
`pkg/podnet`, `pkg/proxy`, `pkg/mesh`, `pkg/ingress`, runs as an unprivileged user and reaches the
daemon over a Unix socket when it needs a privileged operation.

The protocol (`pkg/netd/wire`) is a closed, versioned set of verbs: `EnsureAlias`,
`RemoveAlias`, `ConfigureMesh`, `RemoveMesh`, `BindPort`, `Hello`, `EnsureInterconnectAlias`,
`RemoveInterconnectAlias`, `ApplyUpdate` and `MeshPeerStats`. Each carries only typed scalars (an
IP, a port, a slot, a typed peer list). `MeshPeerStats` is read-only: it reports the last WireGuard
handshake the mesh device completed with each peer. It never accepts raw route, `pf`, or WireGuard configuration text.
`ApplyUpdate` is the one verb that names a filesystem path: the release archive the unprivileged
agent downloaded. It installs only what the cluster's update signer authorised. The request
carries the payload the update controller wrote on the Node (version, archive sha256, signing
policy, downgrade permission), an ECDSA signature over it, and the signer's certificate, which
must chain to the cluster CA the daemon was started with (`--cluster-ca`, system roots excluded)
and name the update signer with the Code Signing extended key usage. Only the server holds that CA's key, so a node writing its own
annotation, or a process running as the service user with a tarball of its own, cannot authorise
an update; the server is already root-equivalent on every node it manages, as in k3s. The daemon
then hashes the archive itself (opened without following symlinks, owned by the service user)
against the signed digest, extracts it itself into a fresh root-only staging directory (regular
files of the known build set only), requires every member of the set to be a Mach-O (the
`cp-payload` version markers aside), checks each one's code signature against the installed
binary's team with `/usr/bin/codesign`, refuses a downgrade the payload does not allow,
and only then runs the staged `k3sm install --from-staging`, the one binary of the set it ever
runs. A team counts only behind a Developer ID signature: the file must also satisfy the
Developer ID requirement (`anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6]
exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists`, with the leaf issued to
that team), so an ad-hoc, Apple Development or non-Apple-anchored signature counts as no team.
A daemon whose `--cluster-ca` file is absent at start (a fresh server install starts it before
the cluster PKI exists) re-reads it on each `ApplyUpdate` and refuses until it loads. The daemon never downloads anything. The daemon does not trust its caller:
it re-derives and re-validates every parameter (CIDR containment, route sets, port authorization)
against the same logic in `pkg/podnet` and `pkg/mesh`, then renders the privileged artifacts
itself. Every connection is authenticated at accept time by peer credential (`LOCAL_PEERCRED`)
against the authorized service user; anything else is closed. The only file descriptor that ever
crosses the socket is the listening socket `BindPort` hands back to its caller over `SCM_RIGHTS`:
no descriptor is ever accepted inbound.

Each unprivileged consumer keeps a direct, non-daemon implementation of its own seam for a
run-as-root mode, and a daemon-backed implementation for normal deployment, selected with a single
constructor option.

## NetworkPolicy: what is actually enforced

`pkg/proxy` implements a NetworkPolicy ingress subset at its own accept paths. Because it evaluates
after the routing table picks a backend, it can only see traffic that transits a Service VIP: once
a pod has its own routable IP, direct pod-to-pod traffic (including all headless and StatefulSet
traffic, which resolves to pod IPs rather than a VIP) bypasses the proxy entirely and is not
covered. `ipBlock` peers, all egress rules, named ports, port ranges, and the rule's protocol field
are not evaluated and are widened rather than enforced strictly. This is a routing-time hint on
Service-mediated traffic, not a tenant isolation boundary; every pod on a node shares one process
user, so isolating an untrusted workload is a job for a separate, VM-backed runtime class, not for
this policy subset.

## Build and test

`darwin-net` is pure Go, built with `CGO_ENABLED=0`. It targets darwin/arm64 and Go 1.26.x.

```sh
gofmt -l .                  # must print nothing
go vet ./...
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go test ./...
go mod tidy                 # must produce no diff
```

`hack/ci.sh` runs the same gate in one command. Beyond the commands above it checks the license
headers, vets and compiles the `integration`-tagged tests, runs the pinned `staticcheck` (non-test
code only, `-tests=false`), runs `hack/verify-deps.sh` (the dependency graph against
`hack/deps.lock`, the cooldown and the malicious-package check), and runs the pinned `govulncheck`:

```sh
hack/ci.sh
```

The `getaddrinfo` shim (`shim/getaddrinfo_shim.c`) is a separate C dylib, built with `clang` rather
than the Go toolchain:

```sh
hack/build-shim.sh
```

The root-gated and live-datapath tests (`lo0` alias churn, a real `utun`, the mesh datapath) carry
the `integration` build tag, so they are not part of `go test ./...`. `hack/ci.sh` vets and compiles
them but does not run them; run them under `sudo` with `-tags integration`. A root check in such a
test goes through `k3smtest.SkipUnless(t, k3smtest.Root)`, never a raw root check; `hack/ci.sh`
fails on the latter. Everything else runs as an ordinary unit test, with no network access and no
privilege.

Shared types and CRDs used by this repo live in
[`k3sm.io/apis`](https://github.com/k3sm-io/apis), not here.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the contribution workflow. Every commit must carry a
`Signed-off-by` line certifying the [Developer Certificate of Origin](DCO): add it with
`git commit -s`. Licensed under the [Apache License 2.0](LICENSE); see also
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and [SECURITY.md](SECURITY.md).
