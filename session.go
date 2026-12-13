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
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Session teardown causes that have no underlying network error.
var (
	errClosedByCaller   = fmt.Errorf("%w: closed by caller", ErrConnectionClosed)
	errServerClose      = fmt.Errorf("%w: server requested connection close", ErrConnectionClosed)
	errUnsolicitedBytes = fmt.Errorf("%w: unsolicited bytes from server", ErrProtocol)
)

// result is the single outcome of a job.
type result struct {
	resp *Response
	err  error
}

// job is one request traveling through a session.
type job struct {
	method string
	req    *requestBuf   // owned by the queue, then by writeLoop
	resCh  chan result   // buffered (1); receives exactly one outcome
	doneCh chan struct{} // closed by readLoop when the exchange completes
	owned  atomic.Bool   // set by whoever claims the right to deliver
}

func newJob(method string, req *requestBuf) *job {
	return &job{
		method: method,
		req:    req,
		resCh:  make(chan result, 1),
		doneCh: make(chan struct{}),
	}
}

// claim reserves the right to deliver the job's outcome. Exactly one claim
// succeeds per job.
func (j *job) claim() bool {
	return j.owned.CompareAndSwap(false, true)
}

// deliver sends the outcome after a successful claim. It never blocks.
func (j *job) deliver(resp *Response, err error) {
	j.resCh <- result{resp: resp, err: err}
}

// session is one live connection. It is created by Connect and discarded
// after teardown; a Client starts a fresh session on every Connect.
type session struct {
	client     *Client
	conn       net.Conn
	br         *bufio.Reader // owned by readLoop
	bw         *bufio.Writer // owned by writeLoop
	queueCh    chan *job     // FIFO request queue
	inflightCh chan *job     // one-slot handoff from writeLoop to readLoop
	stop       chan struct{} // closed on teardown
	wg         sync.WaitGroup

	once     sync.Once
	err      error // teardown cause; written before stop is closed
	closeErr error // result of closing conn; written before stop is closed
}

func newSession(c *Client, conn net.Conn) *session {
	return &session{
		client:     c,
		conn:       conn,
		br:         bufio.NewReaderSize(conn, defaultReadBufferSize),
		bw:         bufio.NewWriterSize(conn, defaultWriteBufferSize),
		queueCh:    make(chan *job, defaultQueueSize),
		inflightCh: make(chan *job, 1),
		stop:       make(chan struct{}),
	}
}

// start launches the session goroutines.
func (s *session) start() {
	s.wg.Add(2)
	go s.writeLoop()
	go s.readLoop()
}

// enqueue appends j to the FIFO queue without blocking.
func (s *session) enqueue(j *job) error {
	select {
	case <-s.stop:
		return ErrConnectionClosed
	default:
	}
	select {
	case <-s.stop:
		return ErrConnectionClosed
	case s.queueCh <- j:
		return nil
	default:
		return ErrQueueFull
	}
}

// wait blocks until j has an outcome. If the session stops first and no
// one has claimed j, the caller claims it and returns the teardown cause.
func (s *session) wait(j *job) (*Response, error) {
	select {
	case r := <-j.resCh:
		return r.resp, r.err
	case <-s.stop:
		if j.claim() {
			return nil, s.err
		}
		r := <-j.resCh
		return r.resp, r.err
	}
}

// fail delivers the teardown cause to j unless it already has an outcome.
// It must only be called after teardown.
func (s *session) fail(j *job) {
	if j.claim() {
		j.deliver(nil, s.err)
	}
}

// teardown ends the session exactly once: it detaches the session from
// the Client, closes the stop channel and the connection, and fails every
// queued or handed-off job with cause.
func (s *session) teardown(cause error) {
	s.once.Do(func() {
		s.err = cause
		s.client.session.CompareAndSwap(s, nil)
		s.closeErr = closeTransport(s.conn)
		close(s.stop)
		for {
			select {
			case j := <-s.inflightCh:
				// writeLoop still owns j.req and returns it to the pool.
				s.fail(j)
				continue
			case j := <-s.queueCh:
				releaseRequestBuf(j.req)
				j.req = nil
				s.fail(j)
				continue
			default:
			}
			return
		}
	})
}

// writeLoop writes queued requests one at a time and waits for each
// exchange to complete before writing the next (no pipelining).
func (s *session) writeLoop() {
	defer s.wg.Done()
	for {
		select {
		case <-s.stop:
			return
		default:
		}
		var j *job
		select {
		case <-s.stop:
			return
		case j = <-s.queueCh:
		}
		// Hand the job to readLoop before writing so that a fast response
		// always has an owner.
		select {
		case s.inflightCh <- j:
		case <-s.stop:
			releaseRequestBuf(j.req)
			j.req = nil
			return
		}
		err := s.writeRequest(j)
		releaseRequestBuf(j.req)
		j.req = nil
		if err != nil {
			s.teardown(err)
			return
		}
		select {
		case <-j.doneCh:
		case <-s.stop:
			return
		}
	}
}

// writeRequest arms the write and response deadlines, flushes the
// encoded request, and disarms the write deadline once Flush succeeds so
// post-handshake TLS 1.3 control writes during idle or slow reads never hit
// a stale deadline.
func (s *session) writeRequest(j *job) error {
	now := time.Now()
	if err := s.conn.SetWriteDeadline(now.Add(defaultWriteTimeout)); err != nil {
		return connError(err)
	}
	if err := s.conn.SetReadDeadline(now.Add(defaultResponseTimeout)); err != nil {
		return connError(err)
	}
	if _, err := s.bw.Write(j.req.b); err != nil {
		return connError(err)
	}
	if err := s.bw.Flush(); err != nil {
		return connError(err)
	}
	if err := s.conn.SetWriteDeadline(time.Time{}); err != nil {
		return connError(err)
	}
	return nil
}

// readLoop reads responses for handed-off jobs. While idle it stays
// blocked in Peek so a server close or reset tears the session down at
// once.
func (s *session) readLoop() {
	defer s.wg.Done()
	var (
		st      parseState
		dec     bodyDecoder
		scratch []byte
	)
	for {
		if _, err := s.br.Peek(1); err != nil {
			s.teardown(connError(err))
			return
		}
		var j *job
		select {
		case j = <-s.inflightCh:
		default:
			s.teardown(errUnsolicitedBytes)
			return
		}

		resp, closeAfter, err := s.readResponse(j, &st, &dec, &scratch)
		if err == nil {
			if derr := s.conn.SetReadDeadline(time.Time{}); derr != nil {
				resp.Release()
				err = connError(derr)
			}
		}
		if err != nil {
			s.teardown(err)
			s.fail(j)
			close(j.doneCh)
			return
		}

		// Claim before a close-induced teardown so this completed job is
		// skipped by teardown and still receives its response.
		claimed := j.claim()
		if closeAfter {
			s.teardown(errServerClose)
		}
		if claimed {
			j.deliver(resp, nil)
		} else {
			resp.Release()
		}
		close(j.doneCh)
		if closeAfter {
			return
		}
	}
}

// readResponse parses one response for j and decodes its body. On error
// the pooled response has already been released.
func (s *session) readResponse(j *job, st *parseState, dec *bodyDecoder, scratch *[]byte) (*Response, bool, error) {
	resp := acquireResponse()
	enc, closeAfter, err := parseResponse(s.br, j.method, resp, scratch, st)
	if err == nil && enc != "" {
		resp.Body, err = dec.decode(resp.Body, *scratch, enc)
	}
	if cap(*scratch) > defaultMaxPooledBodyCap {
		*scratch = nil
	} else {
		*scratch = (*scratch)[:0]
	}
	if err != nil {
		resp.Release()
		return nil, false, err
	}
	return resp, closeAfter, nil
}

// connError maps a socket failure to ErrTimeout or ErrConnectionClosed,
// keeping the root cause checkable.
func connError(err error) error {
	if isTimeout(err) {
		return fmt.Errorf("%w: %w", ErrTimeout, err)
	}
	return fmt.Errorf("%w: %w", ErrConnectionClosed, err)
}
