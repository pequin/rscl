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
	"errors"
	"net"
	"sync"
	"sync/atomic"
)

// Client is a reusable HTTP/1.1 client bound to a single base URL. It owns
// at most one persistent keep-alive connection at a time and executes
// requests over it strictly sequentially in FIFO order.
//
// A Client holds no sockets and no goroutines while disconnected. It never
// connects, reconnects, or retries implicitly: the caller drives the
// connection lifecycle with Connect and Close. All methods are safe for
// concurrent use.
type Client struct {
	ep      endpoint
	headers Header // validated snapshot of the client-level headers
	initErr error  // base URL or header error reported by Connect

	mu          sync.Mutex // guards dialing and session publication/teardown
	dialing     *dialAttempt
	lastSession *session
	session     atomic.Pointer[session]
}

// New creates a reusable client for baseURL ("http://host[:port]" or
// "https://host[:port]") with optional client-level headers sent on every
// request. Pass nil when no client-level headers are needed. New snapshots
// headers, so later changes to them do not affect the Client. It opens no
// sockets and starts no goroutines; an invalid baseURL or header is
// reported by Connect.
func New(baseURL string, headers *Header) *Client {
	c := &Client{}
	ep, err := parseBaseURL(baseURL)
	if err != nil {
		c.initErr = err
		return c
	}
	c.ep = ep
	c.headers = headers.clone()
	if err := validateHeader(&c.headers); err != nil {
		c.initErr = err
	}
	return c
}

// Connect dials the base URL and starts a new session. It blocks until the
// TCP (and TLS) connection is established, bounded by an internal 5 second
// dial timeout, and never sends an HTTP request. It returns
// ErrAlreadyConnected while a session or another Connect is active, or
// ErrConnectionClosed if aborted by a concurrent Close.
func (c *Client) Connect() error {
	if c == nil {
		fatalFn("rscl: Connect called on a nil *Client")
		return ErrNotConnected
	}
	c.mu.Lock()
	if c.initErr != nil {
		err := c.initErr
		c.mu.Unlock()
		return err
	}
	if c.session.Load() != nil || c.dialing != nil {
		c.mu.Unlock()
		return ErrAlreadyConnected
	}
	da := newDialAttempt()
	c.dialing = da
	c.mu.Unlock()

	conn, err := dialAbortable(c.ep, da)

	c.mu.Lock()
	if da.isAborted() {
		c.mu.Unlock()
		if err == nil {
			closeQuietly(conn)
		}
		c.mu.Lock()
		c.dialing = nil
		close(da.doneCh)
		c.mu.Unlock()
		return errClosedByCaller
	}
	if err != nil {
		c.dialing = nil
		close(da.doneCh)
		c.mu.Unlock()
		return err
	}
	s := newSession(c, conn)
	c.dialing = nil
	c.lastSession = s
	c.session.Store(s)
	s.start()
	close(da.doneCh)
	c.mu.Unlock()
	return nil
}

// Close immediately aborts any in-flight Connect, tears down the active
// session, and waits for its background goroutines to exit. Concurrent
// Connect, queued, and in-flight requests return ErrConnectionClosed. Close is
// a no-op returning nil when not connected.
func (c *Client) Close() error {
	if c == nil {
		fatalFn("rscl: Close called on a nil *Client")
		return nil
	}
	var closeErr error
	for {
		c.mu.Lock()
		da := c.dialing
		active := c.session.Load()
		last := c.lastSession
		var dialConn net.Conn
		if da != nil {
			dialConn = da.markAborted()
		}
		c.mu.Unlock()

		if da == nil && active == nil && last == nil {
			return closeErr
		}
		if dialConn != nil {
			closeQuietly(dialConn)
		}
		if da != nil {
			<-da.doneCh
		}
		target := active
		if target == nil {
			target = last
		}
		if target != nil {
			target.teardown(errClosedByCaller)
			target.wg.Wait()
			if active != nil && active.closeErr != nil && !errors.Is(active.closeErr, net.ErrClosed) && closeErr == nil {
				closeErr = active.closeErr
			}
			c.mu.Lock()
			if c.lastSession == target {
				c.lastSession = nil
			}
			c.mu.Unlock()
		}
	}
}

// IsConnected reports whether a session is currently active.
func (c *Client) IsConnected() bool {
	if c == nil {
		fatalFn("rscl: IsConnected called on a nil *Client")
		return false
	}
	return c.session.Load() != nil
}

// Get sends a GET request. Pass nil headers or query when not needed.
func (c *Client) Get(path string, headers *Header, query *Query) (*Response, error) {
	return c.do("GET", path, nil, headers, query)
}

// Delete sends a DELETE request. Pass nil headers or query when not needed.
func (c *Client) Delete(path string, headers *Header, query *Query) (*Response, error) {
	return c.do("DELETE", path, nil, headers, query)
}

// Post sends a POST request with body (nil sends "Content-Length: 0").
// Pass nil headers or query when not needed.
func (c *Client) Post(path string, body []byte, headers *Header, query *Query) (*Response, error) {
	return c.do("POST", path, body, headers, query)
}

// Put sends a PUT request with body (nil sends "Content-Length: 0").
// Pass nil headers or query when not needed.
func (c *Client) Put(path string, body []byte, headers *Header, query *Query) (*Response, error) {
	return c.do("PUT", path, body, headers, query)
}

// do encodes the request on the caller's goroutine, enqueues it on the
// active session, and waits for its outcome. It never retains body,
// headers, or query.
func (c *Client) do(method, path string, body []byte, headers *Header, query *Query) (*Response, error) {
	if c == nil {
		fatalFn("rscl: " + method + " called on a nil *Client")
		return nil, ErrNotConnected
	}
	rb := acquireRequestBuf()
	var err error
	rb.b, err = appendRequest(rb.b, method, c.ep.hostHeader, path, &c.headers, headers, query, body)
	if err != nil {
		releaseRequestBuf(rb)
		return nil, err
	}
	s := c.session.Load()
	if s == nil {
		releaseRequestBuf(rb)
		return nil, ErrNotConnected
	}
	j := newJob(method, rb)
	if err := s.enqueue(j); err != nil {
		releaseRequestBuf(rb)
		return nil, err
	}
	return s.wait(j)
}
