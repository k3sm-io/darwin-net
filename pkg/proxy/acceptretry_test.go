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
	"io"
	"log/slog"
	"net"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// TestTemporaryAcceptError pins which accept errors are retried on the same
// socket.
func TestTemporaryAcceptError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		err  error
		want bool
	}{
		{acceptErr(syscall.EMFILE), true},
		{acceptErr(syscall.ENFILE), true},
		{acceptErr(syscall.ENOBUFS), true},
		{acceptErr(syscall.ENOMEM), true},
		{acceptErr(syscall.ECONNABORTED), true},
		{&net.OpError{Op: "accept", Net: "tcp4", Err: os.ErrDeadlineExceeded}, true},
		{fmt.Errorf("wrapped: %w", syscall.EMFILE), true},
		{acceptErr(syscall.EINVAL), false},
		{acceptErr(syscall.EBADF), false},
		{errors.New("accept: too many open files"), false},
		{net.ErrClosed, false},
		{io.EOF, false},
	}
	for _, tt := range tests {
		t.Run(tt.err.Error(), func(t *testing.T) {
			t.Parallel()
			if got := temporaryAcceptError(tt.err); got != tt.want {
				t.Errorf("temporaryAcceptError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

// TestRetryListenerCloseEndsTheBackoff pins that closing the listener ends a
// back-off wait at once instead of when its timer fires.
func TestRetryListenerCloseEndsTheBackoff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		raw := &scriptedListener{
			fakeListener: newFakeListener("tcp4", loopClusterAddr),
			script:       repeatErr(acceptErr(syscall.EMFILE), 1000),
		}
		l := newRetryListener(raw, slog.New(slog.DiscardHandler), time.Now)
		done := make(chan error, 1)
		go func() {
			_, err := l.Accept()
			done <- err
		}()
		pass(10 * time.Second) // well into the 1 s waits

		closedAt := time.Now()
		for range 2 {
			if err := l.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
		}
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Errorf("Accept = %v, want net.ErrClosed", err)
		}
		if waited := time.Since(closedAt); waited != 0 {
			t.Errorf("Accept returned %v after the close, want at once", waited)
		}
	})
}

// TestReopenBackoff pins the spacing of reopened sockets.
func TestReopenBackoff(t *testing.T) {
	t.Parallel()
	var b reopenBackoff
	now := time.Unix(1_000_000, 0)
	for i, want := range []time.Duration{
		250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second,
		8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second,
	} {
		if got := b.next(now); got != want {
			t.Errorf("delay %d = %v, want %v", i, got, want)
		}
		now = now.Add(want)
	}
	if got := b.next(now.Add(2 * openRetryMax)); got != openRetryInitial {
		t.Errorf("delay after a quiet time = %v, want %v", got, openRetryInitial)
	}
}
