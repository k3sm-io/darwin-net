//go:build darwin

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

package podnet

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// probePodIP stands for the pod address. 127.0.0.1 exists on every host, so the
// test needs no alias and no root; the "loopback" the pod dials is then ::1.
const probePodIP = "127.0.0.1"

// The load of one case: enough overlapping probes that a shim whose probes read
// each other as listeners fails at once.
const (
	probeThreads     = 8
	probeRounds      = 250
	probeProcs       = 2
	probeProcsRounds = 2000
)

// probeCaseTimeout only bounds a hung harness; no case waits for it.
const probeCaseTimeout = 2 * time.Minute

// TestLoopbackProbeConcurrentDials is the gate for the loopback rung's probe:
// a dial to loopback must never take another dial's probe for a listener. It
// builds the REAL shim with hack/build-shim.sh and injects it into a C dialler.
//
// K3SM_POD_IP is 127.0.0.1, this process listens on [::1]:P, and the dialler
// dials [::1]:P from dual-stack sockets. The shim then probes 127.0.0.1:P: a
// dial it passes through reaches the listener, and a dial it moves goes to
// 127.0.0.1:P, where nothing listens unless the case put a listener there.
//
// The frozen cases are the deterministic gate: a socket with the probe's own
// options stays bound to 127.0.0.1:P for the whole case, and every dial must
// still pass through.
func TestLoopbackProbeConcurrentDials(t *testing.T) {
	dylib, harness := buildProbeHarness(t)

	type held int
	const (
		heldNone   held = iota
		heldFrozen      // this process, which has no shim, binds 127.0.0.1:P like a probe
		heldListen      // the same socket, listening
	)
	tests := []struct {
		name            string
		network         string
		held            held
		own             []string // the dialler's own socket: kind, address
		procs           int
		threads, rounds int
		trace           []string // non-empty turns K3SM_BIND_DEBUG on; %d is the port
		wantEarly       string
		wantPod         bool // every dial reaches the pod listener, not [::1]:P
	}{
		{
			name: "frozen probe in another process/tcp", network: "tcp", held: heldFrozen,
			procs: 1, threads: 1, rounds: 3,
			trace: []string{"-> LOOPBACK-PASSTHROUGH (no pod socket on 127.0.0.1:%d)"},
		},
		{
			// A cross-process SO_REUSEPORT datagram listener is this same socket,
			// so this case also records the known limit for UDP.
			name: "frozen probe in another process/udp", network: "udp", held: heldFrozen,
			procs: 1, threads: 1, rounds: 3,
			trace: []string{"-> LOOPBACK-PASSTHROUGH (no pod socket on 127.0.0.1:%d)"},
		},
		{
			// TCP only: a bound datagram socket already receives, so in the
			// dialling process it is a listener, not a frozen probe.
			name: "frozen probe in the dialling process/tcp", network: "tcp",
			own: []string{"frozen", probePodIP}, procs: 1, threads: 1, rounds: 3,
			trace: []string{
				"caller set SO_REUSEPORT",
				"-> LOOPBACK-PASSTHROUGH (no pod socket on 127.0.0.1:%d)",
			},
		},
		{name: "threads of one process/tcp", network: "tcp", procs: 1, threads: probeThreads, rounds: probeRounds},
		{name: "threads of one process/udp", network: "udp", procs: 1, threads: probeThreads, rounds: probeRounds},
		{name: "two processes/tcp", network: "tcp", procs: probeProcs, threads: 1, rounds: probeProcsRounds},
		{name: "two processes/udp", network: "udp", procs: probeProcs, threads: 1, rounds: probeProcsRounds},

		// The controls: a real pod listener is still found under the same load.
		{
			name: "ordinary pod listener/tcp", network: "tcp", own: []string{"plain", "0.0.0.0"},
			procs: 1, threads: probeThreads, rounds: probeRounds, wantPod: true,
		},
		{
			name: "ordinary pod listener/udp", network: "udp", own: []string{"plain", "0.0.0.0"},
			procs: 1, threads: probeThreads, rounds: probeRounds, wantPod: true,
		},
		{
			// One early dial meets the socket between bind and listen. It passes
			// through, and must not make the shim forget the socket.
			name: "own reuseport listener/tcp wildcard", network: "tcp", own: []string{"reuseport", "0.0.0.0"},
			procs: 1, threads: probeThreads, rounds: probeRounds, wantEarly: "loop", wantPod: true,
		},
		{
			name: "own reuseport listener/tcp dual-stack wildcard", network: "tcp", own: []string{"reuseport", "::"},
			procs: 1, threads: probeThreads, rounds: probeRounds, wantEarly: "loop", wantPod: true,
		},
		{
			name: "own reuseport listener/tcp pod address", network: "tcp", own: []string{"reuseport", probePodIP},
			procs: 1, threads: probeThreads, rounds: probeRounds, wantEarly: "loop", wantPod: true,
		},
		{
			name: "own reuseport listener/tcp mapped pod address", network: "tcp",
			own:   []string{"reuseport", "::ffff:" + probePodIP},
			procs: 1, threads: probeThreads, rounds: probeRounds, wantEarly: "loop", wantPod: true,
		},
		{
			name: "own reuseport listener/udp", network: "udp", own: []string{"reuseport", "0.0.0.0"},
			procs: 1, threads: probeThreads, rounds: probeRounds, wantPod: true,
		},
		{
			// KNOWN LIMIT, recorded and not wished for: the probe cannot tell
			// another process's SO_REUSEPORT listener from another probe, so the
			// dial passes through. If the shim learns to find it, flip wantPod.
			name: "reuseport listener in another process is not found/tcp", network: "tcp", held: heldListen,
			procs: 1, threads: probeThreads, rounds: probeRounds,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			port := listenProbeLoopback(t, tc.network)
			if tc.held != heldNone {
				fd := holdLikeProbe(t, tc.network, port)
				if tc.held == heldListen {
					if err := unix.Listen(fd, 128); err != nil {
						t.Fatalf("listen on %s:%d: %v", probePodIP, port, err)
					}
				}
			}

			args := []string{tc.network, strconv.Itoa(port), strconv.Itoa(tc.threads), strconv.Itoa(tc.rounds)}
			args = append(args, tc.own...)
			wantEarly := tc.wantEarly
			if wantEarly == "" {
				wantEarly = "none"
			}
			dials := tc.threads * tc.rounds
			loop, pod := dials, 0
			if tc.wantPod {
				loop, pod = 0, dials
			}
			want := fmt.Sprintf("RESULT EARLY=%s DIALS=%d LOOP=%d POD=%d FAILED=0 ERRNO=0", wantEarly, dials, loop, pod)

			for i, run := range runProbeDiallers(t, dylib, harness, tc.procs, len(tc.trace) > 0, args) {
				if run.result != want {
					t.Errorf("dialler %d:\n got %s\nwant %s\nstderr:\n%s", i, run.result, want, run.stderr)
				}
				for _, line := range tc.trace {
					if strings.Contains(line, "%d") {
						line = fmt.Sprintf(line, port)
					}
					if !strings.Contains(run.stderr, line) {
						t.Errorf("dialler %d: trace lacks %q:\n%s", i, line, run.stderr)
					}
				}
			}
		})
	}
}

// buildProbeHarness builds the shim and the dialler, and returns their paths. It
// skips only when this toolchain cannot emit the shim's slices at all, decided by
// compiling a throwaway dylib; hack/verify-shim-not-skipped.sh turns that skip
// red on a Mac that has clang.
func buildProbeHarness(t *testing.T) (dylib, harness string) {
	t.Helper()
	if _, err := exec.LookPath("clang"); err != nil {
		t.Skipf("SKIP: clang not on PATH, cannot build the shim: %v", err)
	}
	work := t.TempDir()
	src := filepath.Join(work, "slices.c")
	if err := os.WriteFile(src, []byte("int k3sm_slices(void) { return 0; }\n"), 0o644); err != nil {
		t.Fatalf("write the slice check: %v", err)
	}
	if out, err := exec.Command("clang", "-arch", "arm64", "-arch", "arm64e", "-arch", "x86_64", "-dynamiclib",
		"-o", filepath.Join(work, "slices.dylib"), src).CombinedOutput(); err != nil {
		t.Skipf("SKIP: this toolchain cannot emit the shim's slices: %v\n%s", err, out)
	}

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	if out, err := exec.Command("bash", filepath.Join(root, "hack", "build-shim.sh"), work).CombinedOutput(); err != nil {
		t.Fatalf("build-shim.sh: %v\n%s", err, out)
	}
	harness = filepath.Join(work, "probecases")
	if out, err := exec.Command("clang", "-O2", "-Wall", "-Wextra", "-o", harness,
		filepath.Join(root, "pkg", "podnet", "testdata", "probecases.c")).CombinedOutput(); err != nil {
		t.Fatalf("compile probecases.c: %v\n%s", err, out)
	}
	return filepath.Join(work, "libk3sm_getaddrinfo_shim.dylib"), harness
}

// listenProbeLoopback serves network on [::1] at a kernel-assigned port that is
// free on probePodIP too, and returns the port. A TCP connection is accepted and
// closed; a datagram is echoed.
func listenProbeLoopback(t *testing.T, network string) int {
	t.Helper()
	const attempts = 50
	for range attempts {
		var port int
		var closer io.Closer
		var serve func()
		if network == "udp" {
			c, err := net.ListenPacket("udp6", "[::1]:0")
			if err != nil {
				t.Fatalf("listen on ::1: %v", err)
			}
			port, closer = c.LocalAddr().(*net.UDPAddr).Port, c
			serve = func() {
				buf := make([]byte, 16)
				for {
					n, from, err := c.ReadFrom(buf)
					if err != nil {
						return
					}
					_, _ = c.WriteTo(buf[:n], from) // a lost echo fails the dialler's own check
				}
			}
		} else {
			l, err := net.Listen("tcp6", "[::1]:0")
			if err != nil {
				t.Fatalf("listen on ::1: %v", err)
			}
			port, closer = l.Addr().(*net.TCPAddr).Port, l
			serve = func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					_ = c.Close()
				}
			}
		}
		if !probeAddrFree(t, network, port) {
			_ = closer.Close()
			continue
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			serve()
		}()
		t.Cleanup(func() {
			_ = closer.Close()
			<-done
		})
		return port
	}
	t.Fatalf("no port free on both ::1 and %s in %d attempts", probePodIP, attempts)
	return 0
}

// probeSocket binds a socket to probePodIP:port, with both reuse options when
// reuse is set, and returns its descriptor.
func probeSocket(t *testing.T, network string, port int, reuse bool) (int, error) {
	t.Helper()
	typ := unix.SOCK_STREAM
	if network == "udp" {
		typ = unix.SOCK_DGRAM
	}
	fd, err := unix.Socket(unix.AF_INET, typ, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	unix.CloseOnExec(fd)
	if reuse {
		for _, opt := range []int{unix.SO_REUSEADDR, unix.SO_REUSEPORT} {
			if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, opt, 1); err != nil {
				_ = unix.Close(fd)
				t.Fatalf("setsockopt %#x: %v", opt, err)
			}
		}
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// probeAddrFree reports whether nothing holds probePodIP:port.
func probeAddrFree(t *testing.T, network string, port int) bool {
	t.Helper()
	fd, err := probeSocket(t, network, port, false)
	if err != nil {
		return false
	}
	_ = unix.Close(fd)
	return true
}

// holdLikeProbe keeps a socket with the probe's options bound to probePodIP:port
// until the test ends. This process has no shim, so nothing records the socket.
func holdLikeProbe(t *testing.T, network string, port int) int {
	t.Helper()
	fd, err := probeSocket(t, network, port, true)
	if err != nil {
		t.Fatalf("hold %s:%d: %v", probePodIP, port, err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

// probeRun is what one dialler reported.
type probeRun struct {
	result string // its RESULT line
	stderr string
}

// runProbeDiallers starts procs diallers with the shim injected, waits until all
// are ready, releases them together by closing the pipe they share as stdin, and
// returns what each printed.
func runProbeDiallers(t *testing.T, dylib, harness string, procs int, debug bool, args []string) []probeRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), probeCaseTimeout)
	defer cancel()
	gate, release, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer func() { _ = gate.Close() }()
	defer func() { _ = release.Close() }() // a second close after the release below is harmless

	env := []string{"PATH=/usr/bin:/bin", "DYLD_INSERT_LIBRARIES=" + dylib, EnvPodIP + "=" + probePodIP}
	if debug {
		env = append(env, EnvBindDebug+"=1")
	}
	type dialler struct {
		cmd    *exec.Cmd
		out    *bufio.Reader
		stderr bytes.Buffer
	}
	diallers := make([]*dialler, procs)
	for i := range diallers {
		d := &dialler{cmd: exec.CommandContext(ctx, harness, args...)}
		d.cmd.Env, d.cmd.Stdin, d.cmd.Stderr = env, gate, &d.stderr
		stdout, err := d.cmd.StdoutPipe()
		if err != nil {
			t.Fatalf("stdout pipe: %v", err)
		}
		d.out = bufio.NewReader(stdout)
		if err := d.cmd.Start(); err != nil {
			t.Fatalf("start dialler %d: %v", i, err)
		}
		t.Cleanup(func() {
			if d.cmd.ProcessState == nil { // a failure returned before the Wait below
				_ = d.cmd.Process.Kill()
				_ = d.cmd.Wait()
			}
		})
		diallers[i] = d
	}
	for i, d := range diallers {
		if line, err := d.out.ReadString('\n'); err != nil || line != "READY\n" {
			_ = d.cmd.Process.Kill()
			_ = d.cmd.Wait() // also ends the copy into stderr, so it can be read
			t.Fatalf("dialler %d is not ready: %q, %v\nstderr:\n%s", i, line, err, d.stderr.String())
		}
	}
	if err := release.Close(); err != nil {
		t.Fatalf("release the diallers: %v", err)
	}
	runs := make([]probeRun, procs)
	for i, d := range diallers {
		out, readErr := io.ReadAll(d.out)
		err := d.cmd.Wait()
		if readErr != nil || err != nil {
			t.Fatalf("dialler %d: %v (read: %v)\nstdout:\n%s\nstderr:\n%s", i, err, readErr, out, d.stderr.String())
		}
		runs[i] = probeRun{result: strings.TrimSpace(string(out)), stderr: d.stderr.String()}
	}
	return runs
}
