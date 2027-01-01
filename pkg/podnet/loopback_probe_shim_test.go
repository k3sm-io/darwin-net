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
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// probePodIP stands for the pod address. 127.0.0.1 exists on every host, so the
// test needs no alias and no root; the "loopback" the pod dials is then ::1.
const probePodIP = "127.0.0.1"

// probeCaseTimeout only bounds a hung harness; no case waits for it.
const probeCaseTimeout = 2 * time.Minute

// TestLoopbackProbeConcurrentDials is the gate for the loopback rung's probe:
// dials to loopback must not take each other's probes for a listener, and must
// still find every real one. It builds the REAL shim with hack/build-shim.sh
// and injects it into a C dialler. Every socket of the test lives in that C
// program (testdata/probecases.c), which also plays the processes around the
// pod; this file opens none.
//
// K3SM_POD_IP is 127.0.0.1, a server process without the shim listens on
// [::1]:P, and the dialler dials [::1]:P from dual-stack sockets. The shim then
// probes 127.0.0.1:P: a dial it passes through reaches the listener, and a dial
// it moves goes to 127.0.0.1:P, where nothing listens unless the case put a
// listener there.
//
// The "nobody holds" cases carry a proof by rate. No socket arrangement makes an
// unserialized probe fail every time, because what it misreads is another probe
// that lives for microseconds. They allow 1% of the dials to fail: a dial that
// runs out of its wait budget on a loaded machine probes unguarded and may be
// wrong. A model of both protocols under this load gave 31% misread dials
// without the guard and 0.02% with it. Every other case is exact.
func TestLoopbackProbeConcurrentDials(t *testing.T) {
	dylib, harness := buildProbeHarness(t)

	tests := []struct {
		name            string
		network         string
		onGuardPort     bool     // dial the guard port itself, with a foreign socket on it
		guardTaken      bool     // a foreign socket holds the guard port for the whole case
		other           string   // a listener of the server process, which has no shim: plain or reuseport
		own             []string // a listener of the dialler: kind, address
		procs           int
		threads, rounds int
		forks           int
		contended       bool // dials race for a port nobody holds: see the 1% above
		wantPod         bool // every dial reaches the 127.0.0.1 listener, not [::1]:P
	}{
		{name: "nobody holds the port, threads/tcp", network: "tcp", procs: 1, threads: 4, rounds: 500, contended: true},
		{name: "nobody holds the port, threads/udp", network: "udp", procs: 1, threads: 4, rounds: 500, contended: true},
		{name: "nobody holds the port, processes/tcp", network: "tcp", procs: 4, threads: 1, rounds: 1000, contended: true},
		{name: "nobody holds the port, processes/udp", network: "udp", procs: 4, threads: 1, rounds: 1000, contended: true},
		{name: "fork during dials/tcp", network: "tcp", procs: 1, threads: 2, rounds: 500, forks: 32, contended: true},
		// With the guard taken, one thread sits on the in-process lock for a whole
		// wait while the others run out of theirs and probe without it, which is
		// when a fork once copied a probe into a child.
		{name: "fork during dials, many threads, guard port taken/tcp", network: "tcp", guardTaken: true, procs: 1, threads: 16, rounds: 250, forks: 32, contended: true},

		// A probe that shared the port with SO_REUSEPORT would miss these two.
		{name: "reuseport listener in another process/tcp", network: "tcp", other: "reuseport", procs: 2, threads: 4, rounds: 100, wantPod: true},
		{name: "reuseport listener in another process/udp", network: "udp", other: "reuseport", procs: 2, threads: 4, rounds: 100, wantPod: true},
		{name: "plain listener in another process/tcp", network: "tcp", other: "plain", procs: 2, threads: 4, rounds: 100, wantPod: true},
		{name: "plain listener in another process/udp", network: "udp", other: "plain", procs: 2, threads: 4, rounds: 100, wantPod: true},
		{name: "own plain listener/tcp", network: "tcp", own: []string{"plain", "0.0.0.0"}, procs: 1, threads: 4, rounds: 100, wantPod: true},
		{name: "own plain dual-stack listener/tcp", network: "tcp", own: []string{"plain", "::"}, procs: 1, threads: 4, rounds: 100, wantPod: true},
		{name: "own plain listener/udp", network: "udp", own: []string{"plain", "0.0.0.0"}, procs: 1, threads: 4, rounds: 100, wantPod: true},
		{name: "own reuseport listener/tcp", network: "tcp", own: []string{"reuseport", "0.0.0.0"}, procs: 1, threads: 4, rounds: 100, wantPod: true},

		// Without the guard a dial probes repeatedly, and must still be right.
		{name: "guard port taken, nobody holds the port/tcp", network: "tcp", guardTaken: true, procs: 1, threads: 1, rounds: 20},
		{name: "guard port taken, nobody holds the port/udp", network: "udp", guardTaken: true, procs: 1, threads: 1, rounds: 20},
		{name: "guard port taken, listener/tcp", network: "tcp", guardTaken: true, other: "reuseport", procs: 1, threads: 1, rounds: 20, wantPod: true},
		{name: "guard port taken, listener/udp", network: "udp", guardTaken: true, other: "plain", procs: 1, threads: 1, rounds: 20, wantPod: true},

		// The guard port itself is bound here, and must not read as a listener.
		{name: "dial to the guard port/udp", network: "udp", onGuardPort: true, procs: 1, threads: 1, rounds: 3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			guard := 0
			if tc.guardTaken || tc.onGuardPort || tc.forks > 0 {
				guard = probeGuardPort(t)
			}
			serverPort, heldGuard, leakGuard, other := 0, 0, guard, tc.other
			if tc.guardTaken || tc.onGuardPort {
				heldGuard = guard
				leakGuard = 0 // the server holds it, so it says nothing about a child
			}
			if tc.onGuardPort {
				serverPort = guard
			}
			if other == "" {
				other = "none"
			}
			port := startProbeServer(t, harness, tc.network, serverPort, other, heldGuard)

			dials := tc.threads*tc.rounds + tc.forks
			maxFail := 0
			if tc.contended {
				maxFail = dials / 100
			}
			args := []string{tc.network}
			for _, n := range []int{port, tc.threads, tc.rounds, maxFail, tc.forks, leakGuard} {
				args = append(args, strconv.Itoa(n))
			}
			args = append(args, tc.own...)

			// No trace in a case that forks: a child of a threaded process must not
			// touch stdio, and the trace writes to stderr.
			trace := tc.guardTaken && tc.forks == 0
			for i, run := range runProbeDiallers(t, dylib, harness, tc.procs, trace, args) {
				var planned, loop, pod, failed, errno, leak int
				if _, err := fmt.Sscanf(run.result, "RESULT DIALS=%d LOOP=%d POD=%d FAILED=%d ERRNO=%d LEAK=%d",
					&planned, &loop, &pod, &failed, &errno, &leak); err != nil {
					t.Fatalf("dialler %d printed %q: %v\nstderr:\n%s", i, run.result, err, run.stderr)
				}
				t.Logf("dialler %d: %s", i, run.result)
				right, wrong := loop, pod
				if tc.wantPod {
					right, wrong = pod, loop
				}
				if failed > maxFail || wrong != 0 || right+failed != dials {
					t.Errorf("dialler %d: %d of %d dials reached the right listener, %d the wrong one, %d failed (first: %v); at most %d may fail",
						i, right, dials, wrong, failed, syscall.Errno(errno), maxFail)
				}
				if leak != 0 {
					t.Errorf("dialler %d: LEAK=%d: a forked child holds the guard (1), a probe of the dialled port (2) or both (3)", i, leak)
				}
				if want := fmt.Sprintf("probe guard %s:%d stayed busy", probePodIP, guard); trace && !strings.Contains(run.stderr, want) {
					t.Errorf("dialler %d: trace lacks %q:\n%s", i, want, run.stderr)
				}
			}
		})
	}
}

// probeGuardPort reads the guard port from the shim's source.
func probeGuardPort(t *testing.T) int {
	t.Helper()
	src, err := os.ReadFile(bindShimPath)
	if err != nil {
		t.Fatalf("read shim source %s: %v", bindShimPath, err)
	}
	m := regexp.MustCompile(`(?m)^#define K3SM_PROBE_GUARD_PORT (\d+)$`).FindSubmatch(src)
	if m == nil {
		t.Fatalf("%s defines no K3SM_PROBE_GUARD_PORT", bindShimPath)
	}
	port, err := strconv.Atoi(string(m[1]))
	if err != nil {
		t.Fatalf("K3SM_PROBE_GUARD_PORT: %v", err)
	}
	return port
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

// startProbeServer runs the C server role, without the shim, until the test ends
// and returns the port it listens on at [::1]. port 0 lets it choose one; other
// says what listens on probePodIP beside it; guard, when not 0, is held there.
func startProbeServer(t *testing.T, harness, network string, port int, other string, guard int) int {
	t.Helper()
	// Not t.Context(): that one ends before the cleanup below, and would kill the
	// server instead of letting it exit.
	ctx, cancel := context.WithTimeout(context.Background(), probeCaseTimeout)
	cmd := exec.CommandContext(ctx, harness, "serve", network, strconv.Itoa(port), other, strconv.Itoa(guard))
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatalf("server stdin: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatalf("server stdout: %v", err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start the server: %v", err)
	}
	t.Cleanup(func() {
		defer cancel()
		_ = stdin.Close() // end-of-file tells the server to exit
		if err := cmd.Wait(); err != nil {
			t.Errorf("server: %v\nstderr:\n%s", err, stderr.String())
		}
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("the server is not ready: %q, %v", line, err)
	}
	var got int
	if _, err := fmt.Sscanf(line, "READY %d", &got); err != nil {
		t.Fatalf("the server printed %q: %v", line, err)
	}
	return got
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
