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
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// acceptRetryInitial and acceptRetryMax bound the back-off between attempts after
// a temporary accept or read error: the delay doubles per consecutive error and
// starts over after a success. They are the values net/http uses.
const (
	acceptRetryInitial = 5 * time.Millisecond
	acceptRetryMax     = time.Second
)

// acceptWarnInterval throttles the temporary-error line of one socket: the first
// error is logged at once, then at most one line per interval while errors go on,
// whether or not accepts succeed in between.
const acceptWarnInterval = 10 * time.Second

// temporaryErrnos are the accept errors that say nothing about the listening
// socket: the process, the host or one aborted connection ran out of something,
// and a later attempt on the same socket can succeed.
var temporaryErrnos = []error{unix.EMFILE, unix.ENFILE, unix.ENOBUFS, unix.ENOMEM, unix.ECONNABORTED}

// temporaryAcceptError reports whether err is worth retrying on the same socket:
// one of temporaryErrnos, or a timeout.
func temporaryAcceptError(err error) bool {
	for _, errno := range temporaryErrnos {
		if errors.Is(err, errno) {
			return true
		}
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// acceptRetry decides what an accept or read loop does with an error, and holds
// the back-off and the log throttle for temporary ones. It belongs to one loop and
// is not safe for concurrent use.
type acceptRetry struct {
	log *slog.Logger
	// level is the level temporary errors are logged at.
	level slog.Level
	// now is the clock the throttle reads.
	now func() time.Time
	// delay is the last back-off wait, 0 after a success.
	delay time.Duration
	// lastLog is when the last line was logged, and unlogged how many temporary
	// errors came after it.
	lastLog  time.Time
	unlogged int
}

// check handles one error from the socket at addr. It returns nil when the loop
// must try again, after the back-off has passed; net.ErrClosed when the socket
// was closed on purpose, which closed being closed also says and which ends a
// wait at once; and err itself when the socket is broken. Temporary errors
// are logged at most once per acceptWarnInterval, with how many there were since
// the previous line.
func (r *acceptRetry) check(err error, addr net.Addr, closed <-chan struct{}) error {
	select {
	case <-closed:
		return net.ErrClosed
	default:
	}
	if errors.Is(err, net.ErrClosed) {
		return net.ErrClosed
	}
	if !temporaryAcceptError(err) {
		return err
	}
	r.unlogged++
	if now := r.now(); r.lastLog.IsZero() || now.Sub(r.lastLog) >= acceptWarnInterval {
		r.log.Log(context.Background(), r.level, "temporary accept or read error; retrying with back-off", "addr", addr.String(), "errors", r.unlogged, "err", err)
		r.lastLog, r.unlogged = now, 0
	}
	r.delay = min(max(2*r.delay, acceptRetryInitial), acceptRetryMax)
	t := time.NewTimer(r.delay)
	defer t.Stop()
	select {
	case <-closed:
		return net.ErrClosed
	case <-t.C:
		return nil
	}
}

// succeeded starts the back-off over. It leaves the log throttle alone.
func (r *acceptRetry) succeeded() { r.delay = 0 }

// retryListener is a net.Listener whose Accept retries temporary errors instead
// of returning them, so an accept loop over it ends only when the listener is
// closed (net.ErrClosed) or its socket is broken (any other error). Close also
// ends a back-off wait.
//
// Accept must be called from one goroutine; Close may be called from any, and
// more than once.
type retryListener struct {
	net.Listener
	retry  acceptRetry
	closed chan struct{}
	once   sync.Once
}

// newRetryListener wraps ln, logging through log and throttling by now.
func newRetryListener(ln net.Listener, log *slog.Logger, now func() time.Time) *retryListener {
	return &retryListener{
		Listener: ln,
		retry:    acceptRetry{log: log, level: slog.LevelWarn, now: now},
		closed:   make(chan struct{}),
	}
}

// Accept waits for the next connection.
func (l *retryListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err == nil {
			l.retry.succeeded()
			return c, nil
		}
		if err := l.retry.check(err, l.Addr(), l.closed); err != nil {
			return nil, err
		}
	}
}

// Close closes the listener and ends a back-off wait in Accept.
func (l *retryListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

// acceptFailed handles the error that ended an accept loop on ln and reports
// whether ln must be reopened. A listener closed on purpose needs nothing. Any
// other error is logged and ln is closed: left open, the kernel would go on
// completing handshakes into a queue nothing reads.
func (p *Proxy) acceptFailed(ln net.Listener, err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	p.logger().Error("accept failed; closing the listener to reopen it", "addr", ln.Addr().String(), "err", err)
	_ = ln.Close()
	return true
}

// signal wakes the reader of ch, a channel with a buffer of one, without blocking.
func signal(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// reopenBackoff spaces the reopening of sockets that broke, so one that breaks as
// soon as it is open does not spin. The zero value is ready; it belongs to one
// goroutine.
type reopenBackoff struct {
	delay time.Duration
	last  time.Time
}

// next returns how long to wait before reopening a socket that broke at now: the
// delay doubles from openRetryInitial to openRetryMax, and starts over once
// nothing has broken for twice openRetryMax.
func (b *reopenBackoff) next(now time.Time) time.Duration {
	if b.delay == 0 || now.Sub(b.last) > 2*openRetryMax {
		b.delay = openRetryInitial
	} else {
		b.delay = min(2*b.delay, openRetryMax)
	}
	b.last = now
	return b.delay
}
