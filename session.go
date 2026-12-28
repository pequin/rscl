// Copyright 2026 Vasiliy Vdovin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rscl

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pequin/rscl/internal/gzipx"
	"github.com/pequin/rscl/internal/http1"
)

const (
	// readBufferSize is the bufio.Reader size of a connection.
	readBufferSize = 32 << 10

	// closeNotifyTimeout bounds the TLS close_notify of Disconnect (D12).
	closeNotifyTimeout = time.Second

	// maxKeptWire is the largest compressed-body buffer a session keeps
	// between responses.
	maxKeptWire = 4 << 20
)

// session is one connection. Two goroutines serve it: the writer sends the
// queued requests one at a time, the reader waits in Peek, even when idle,
// and reads the responses.
//
// The outcome of a request is set once, by the first CAS on the call: the
// reader sets the response; the writer sets the error of the call in
// flight, because only it knows whether bytes of the request left; the end
// of the session fails the queued calls with ErrNotSent.
type session struct {
	conn       net.Conn // the connection, TLS on top for https
	raw        net.Conn // the transport under every TLS layer: closing it unblocks all I/O
	info       Info
	limit      int64
	queueLimit int
	connected  *atomic.Bool // the client's flag, cleared when the session ends

	q       queue
	pending atomic.Int64 // requests without an outcome, the one in flight included

	wake  chan struct{} // cap 1: the queue changed
	done  chan struct{} // cap 1: the reader finished a response and cleared the read deadline
	dying chan struct{} // closed when the session ends
	dead  chan struct{} // closed when both goroutines exited and every call has an outcome

	readerDone chan struct{} // closed when the reader exits

	mu       sync.Mutex
	inflight *call // set by the writer before it writes, cleared by the reader
	reason   error // why the session ended; set once
	exited   int   // goroutines that exited

	once sync.Once

	// Reader-owned.
	br   *bufio.Reader
	rd   *http1.Reader
	gz   gzipx.Decoder
	head http1.Head
	wire []byte // compressed body
}

func newSession(conn net.Conn, cfg *config, connected *atomic.Bool) *session {
	s := &session{
		connected:  connected,
		conn:       conn,
		raw:        conn,
		limit:      cfg.responseLimit,
		queueLimit: cfg.requestQueue,
		wake:       make(chan struct{}, 1),
		done:       make(chan struct{}, 1),
		dying:      make(chan struct{}),
		dead:       make(chan struct{}),
		readerDone: make(chan struct{}),
	}
	for {
		tc, ok := s.raw.(*tls.Conn)
		if !ok {
			break
		}
		s.raw = tc.NetConn()
	}
	s.info = Info{LocalAddr: conn.LocalAddr(), RemoteAddr: conn.RemoteAddr()}
	if tc, ok := conn.(*tls.Conn); ok {
		st := tc.ConnectionState()
		s.info.TLS = &st
	}
	s.br = bufio.NewReaderSize(conn, readBufferSize)
	s.rd = http1.NewReader(s.br, s.limit)
	return s
}

func (s *session) start() {
	go s.writer()
	go s.reader()
}

// isDead reports whether the session has ended completely.
func (s *session) isDead() bool {
	select {
	case <-s.dead:
		return true
	default:
		return false
	}
}

// isClosing reports whether the session is draining or has ended.
func (s *session) isClosing() bool {
	s.q.mu.Lock()
	defer s.q.mu.Unlock()
	return s.q.draining || s.q.closed
}

// enqueue queues c and wakes the writer.
func (s *session) enqueue(c *call) error {
	if err := s.q.push(c, s.queueLimit, &s.pending); err != nil {
		return err
	}
	s.signal(s.wake)
	return nil
}

func (s *session) signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// finish sets the outcome of c unless it is already set, and reports
// whether it did. A response that loses is released.
func (s *session) finish(c *call, resp *Response, err error) bool {
	if !c.finished.CompareAndSwap(false, true) {
		resp.Release()
		return false
	}
	c.resp, c.err = resp, err
	s.pending.Add(-1)
	c.ready <- struct{}{}
	return true
}

// unsent finishes a call taken out of the queue that never reached the
// writer's Write, and releases the reference of the one who took it.
func (s *session) unsent(c *call, err error) {
	putWire(c.wire)
	s.finish(c, nil, err)
	releaseCall(c)
}

// end ends the session for reason; only the first call counts. The queued
// requests get ErrNotSent before the goroutines are told, so every call has
// an outcome by the time both have exited. Unless graceful, the transport
// is closed at once.
func (s *session) end(reason error, graceful bool) (first bool) {
	s.once.Do(func() {
		first = true
		s.connected.Store(false)
		s.mu.Lock()
		s.reason = reason
		s.mu.Unlock()
		for _, c := range s.q.close() {
			s.unsent(c, wrap(ErrNotSent, reason))
		}
		close(s.dying)
	})
	if !graceful || !first {
		_ = s.raw.Close()
	}
	return first
}

// cause returns why the session ended.
func (s *session) cause() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reason
}

// exit marks a goroutine as exited; the last one closes dead.
func (s *session) exit() {
	s.mu.Lock()
	s.exited++
	last := s.exited == 2
	s.mu.Unlock()
	if last {
		close(s.dead)
	}
}

// callError is the error of the call in flight when the session ended for
// reason. sent reports whether any byte of the request may have reached
// the server.
func callError(reason error, sent bool) error {
	switch {
	case errors.Is(reason, ErrProtocol), errors.Is(reason, ErrResponseTooLarge):
		// The response to this call caused the end.
		return reason
	case !sent:
		return wrap(ErrNotSent, reason)
	case errors.Is(reason, ErrConnectionLost):
		return reason
	default:
		return wrap(ErrConnectionLost, reason)
	}
}

// ioError maps an I/O error of the call in flight to the end of the
// session.
func ioError(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return ErrTimeout
	}
	return wrap(ErrConnectionLost, err)
}

func (s *session) writer() {
	defer s.exit()
	var expired []*call
	for {
		c, exp, drained := s.q.next(time.Now(), expired[:0])
		expired = exp
		for i, e := range expired {
			s.unsent(e, wrap(ErrNotSent, ErrTimeout))
			expired[i] = nil
		}
		if c == nil {
			if drained {
				s.closeGracefully()
				return
			}
			select {
			case <-s.wake:
				continue
			case <-s.dying:
				return
			}
		}

		s.mu.Lock()
		reason := s.reason
		if reason == nil {
			s.inflight = c
		}
		s.mu.Unlock()
		if reason != nil {
			s.unsent(c, wrap(ErrNotSent, reason))
			return
		}

		// The read deadline also bounds the response; Go applies it to the
		// reader's Peek in progress.
		_ = s.conn.SetDeadline(c.deadline)
		n, err := s.conn.Write(*c.wire)
		putWire(c.wire)
		if err != nil {
			s.end(ioError(err), false)
			s.finish(c, nil, callError(s.cause(), n > 0))
			s.releaseInflight(c)
			return
		}
		select {
		case <-s.done:
			// The reader finished c before the signal and no longer
			// touches it.
			releaseCall(c)
		case <-s.dying:
			s.finish(c, nil, callError(s.cause(), true))
			s.releaseInflight(c)
			return
		}
	}
}

// releaseInflight releases the writer's reference to the call in flight
// once the reader, which may still hold it, has exited. The session has
// ended, so the reader's I/O fails and it exits soon.
func (s *session) releaseInflight(c *call) {
	<-s.readerDone
	releaseCall(c)
}

// closeGracefully ends a drained session: TLS close_notify, bounded by
// closeNotifyTimeout, then the transport is closed.
func (s *session) closeGracefully() {
	if !s.end(ErrClosed, true) {
		return
	}
	if tc, ok := s.conn.(*tls.Conn); ok {
		t := time.AfterFunc(closeNotifyTimeout, func() { _ = s.raw.Close() })
		_ = tc.Close()
		t.Stop()
	}
	_ = s.raw.Close()
}

func (s *session) reader() {
	defer s.exit()
	defer close(s.readerDone)
	for {
		_, err := s.br.Peek(1)
		s.mu.Lock()
		c := s.inflight
		s.mu.Unlock()
		switch {
		case err != nil && c == nil:
			// Closed between requests (or by us; then end is a no-op).
			s.end(serverClosed(err), false)
			return
		case err != nil:
			s.end(ioError(err), false)
			return
		case c == nil:
			s.end(fmt.Errorf("%w: %d bytes without a request", ErrProtocol, s.br.Buffered()), false)
			return
		}

		resp, closing, err := s.read()
		if err != nil {
			s.end(err, false)
			return
		}
		_ = s.conn.SetReadDeadline(time.Time{})
		s.mu.Lock()
		s.inflight = nil
		s.mu.Unlock()
		s.finish(c, resp, nil)
		if closing {
			s.end(ErrServerClosed, false)
			return
		}
		s.signal(s.done)
	}
}

// serverClosed is the end of a session closed by the server while idle.
func serverClosed(err error) error {
	if err == io.EOF {
		return ErrServerClosed // a clean close
	}
	return wrap(ErrServerClosed, err)
}

// read reads one response. closing reports that the server closes the
// connection after it.
func (s *session) read() (_ *Response, closing bool, err error) {
	h := &s.head
	if err := s.rd.ReadHead(h); err != nil {
		return nil, false, readError(err)
	}
	resp := getResponse()
	resp.Status = h.Status
	resp.header = append(resp.header[:0], h.Header...)
	if h.Gzip {
		s.wire, err = s.rd.ReadBody(h, s.wire[:0])
		if err == nil {
			resp.Body, err = s.gz.Decode(resp.Body[:0], s.wire, s.limit)
		}
		if cap(s.wire) > maxKeptWire {
			s.wire = nil
		}
	} else {
		resp.Body, err = s.rd.ReadBody(h, resp.Body[:0])
	}
	if err != nil {
		resp.Release()
		return nil, false, readError(err)
	}
	return resp, h.Close, nil
}

// readError maps an error of reading a response to the end of the session.
func readError(err error) error {
	switch {
	case errors.Is(err, http1.ErrProtocol):
		return mapError(ErrProtocol, http1.ErrProtocol.Error()+": ", err)
	case errors.Is(err, gzipx.ErrCorrupt):
		return mapError(ErrProtocol, "gzipx: ", err)
	case errors.Is(err, http1.ErrTooLarge):
		return mapError(ErrResponseTooLarge, http1.ErrTooLarge.Error()+": ", err)
	case errors.Is(err, gzipx.ErrTooLarge):
		return mapError(ErrResponseTooLarge, "gzipx: ", err)
	}
	return ioError(err)
}
