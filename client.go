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
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/pequin/rscl/internal/dial"
)

// Client is a reusable HTTP/1.1 client of one host over at most one
// connection. Create it only with New; it must not be copied (log.Fatal).
type Client struct {
	self   *Client // detects copies
	origin *url.URL
	cfg    config

	mu         sync.Mutex
	sess       *session                // current or last session
	connecting context.CancelCauseFunc // non-nil while Connect dials
	connected  atomic.Bool             // a session is open and not closing
}

// Info describes an open session.
type Info struct {
	LocalAddr  net.Addr             // the source address; exchanges count rate limits per IP
	RemoteAddr net.Addr             // the server, or the proxy
	TLS        *tls.ConnectionState // nil for http://
}

// New creates a client for url, http://host[:port] or https://host[:port]
// with no path other than "/", no query, fragment or userinfo. It opens no
// connections and starts no goroutines. An invalid url or option is a
// programmer error: log.Fatal.
func New(url string, opts ...Option) *Client {
	u, err := parseURL(url)
	if err != nil {
		fatal("New: %v", err)
		return nil
	}
	cfg := defaultConfig()
	for i, o := range opts {
		if o == nil {
			fatal("New: option %d is nil", i)
			return nil
		}
		o.apply(&cfg)
	}
	hasUA := false
	for _, f := range cfg.header {
		hasUA = hasUA || f.Name == "User-Agent"
	}
	if !hasUA {
		cfg.header = append(cfg.header, http1Field("User-Agent", defaultUserAgent))
	}
	c := &Client{origin: u, cfg: cfg}
	c.self = c
	return c
}

// parseURL checks the client URL.
func parseURL(raw string) (*url.URL, error) {
	if strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return nil, fmt.Errorf("URL %q contains whitespace or control characters", raw)
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return nil, err
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, fmt.Errorf("URL %q: scheme must be http or https", raw)
	case u.Opaque != "" || u.Hostname() == "":
		return nil, fmt.Errorf("URL %q has no host", raw)
	case u.User != nil:
		return nil, fmt.Errorf("URL %q contains userinfo", raw)
	case u.Path != "" && u.Path != "/", u.RawQuery != "", u.ForceQuery, u.Fragment != "" || strings.Contains(raw, "#"):
		return nil, fmt.Errorf("URL %q must have no path, query or fragment; pass them in requests", raw)
	}
	if p := u.Port(); p != "" || strings.HasSuffix(u.Host, ":") {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("URL %q has an invalid port", raw)
		}
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// check terminates the process for a nil, copied or zero-value Client.
func (c *Client) check() {
	switch {
	case c == nil:
		fatal("method called on a nil *Client")
	case c.self != c:
		fatal("Client was copied or not created by New")
	}
}

// Connect opens a connection: DNS, TCP, the proxy tunnel and TLS (ALPN
// http/1.1), at most HandshakeTimeout. It sends no HTTP bytes.
//
// If the previous session is closing (Disconnect), Connect first waits for
// it to end and then connects.
//
// Errors: DNS, TCP, TLS and proxy errors (wrapping *net.OpError, x509
// errors and so on); ErrTimeout; ErrAborted (Disconnect or Abort was called
// from another goroutine); ErrAlreadyConnected (a session is open or
// another Connect is in progress).
func (c *Client) Connect() error {
	c.check()
	c.mu.Lock()
	for {
		if c.connecting != nil {
			c.mu.Unlock()
			return ErrAlreadyConnected
		}
		s := c.sess
		if s == nil || s.isDead() {
			break
		}
		if !s.isClosing() {
			c.mu.Unlock()
			return ErrAlreadyConnected
		}
		// D13: wait for the previous session to end.
		c.mu.Unlock()
		<-s.dead
		c.mu.Lock()
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	ctx, stop := context.WithTimeoutCause(ctx, c.cfg.handshakeTimeout, ErrTimeout)
	defer stop()
	c.connecting = cancel
	c.mu.Unlock()

	conn, err := dial.Dial(ctx, c.origin, dial.Config{TLS: c.cfg.tls, Proxy: c.cfg.proxy, Dial: c.cfg.dial})

	c.mu.Lock()
	defer c.mu.Unlock()
	c.connecting = nil
	if err == nil && ctx.Err() != nil {
		// Aborted or timed out right after the dial succeeded.
		_ = conn.Close()
		err = context.Cause(ctx)
	}
	if err != nil {
		return err
	}
	s := newSession(conn, &c.cfg, &c.connected)
	c.sess = s
	c.connected.Store(true)
	s.start()
	return nil
}

// Disconnect stops accepting requests (they get ErrNotConnected), waits for
// the outcome of every request queued before the call, and closes the
// connection. It has no timeout of its own: the deadlines of those requests
// bound it.
//
// It returns nil if the client closed the connection. If the session ended
// otherwise first, it returns why, as Wait does: ErrServerClosed,
// ErrConnectionLost, ErrProtocol, ErrTimeout or ErrResponseTooLarge. It
// returns ErrNotConnected without a session or a Connect in progress.
//
// Repeated and concurrent calls wait for the same end and return the same
// result. A call during Connect aborts it and returns nil (Connect returns
// ErrAborted).
func (c *Client) Disconnect() error {
	c.check()
	c.mu.Lock()
	if c.connecting != nil {
		c.connecting(ErrAborted)
		c.mu.Unlock()
		return nil
	}
	s := c.sess
	if s == nil || s.isDead() {
		c.mu.Unlock()
		return ErrNotConnected
	}
	c.connected.Store(false)
	s.q.drain()
	s.signal(s.wake)
	c.mu.Unlock()
	<-s.dead
	if err := s.cause(); err != ErrClosed {
		return err
	}
	return nil
}

// Abort closes the connection at once. The request in flight gets
// ErrConnectionLost (ErrNotSent if none of it was written) and the queued
// ones ErrNotSent, all wrapping ErrClosed. It returns ErrNotConnected
// without a session or a Connect in progress. A call during Connect aborts
// it and returns nil (Connect returns ErrAborted).
func (c *Client) Abort() error {
	c.check()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.connecting != nil {
		c.connecting(ErrAborted)
		return nil
	}
	s := c.sess
	if s == nil || s.isDead() {
		return ErrNotConnected
	}
	c.connected.Store(false)
	s.end(ErrClosed, false)
	return nil
}

// Wait blocks until the current session ends and returns why. It returns
// when every request of the session has its outcome and the session's
// goroutines have exited, so Connect may follow at once. If the session has
// already ended, Wait returns the reason at once, until the next Connect.
//
// The result is never nil:
//
//	ErrClosed           — you closed the session (Disconnect, Abort);
//	ErrServerClosed     — the server closed the connection between requests;
//	ErrConnectionLost   — the connection broke during a request (wraps the cause);
//	ErrTimeout          — a sent request timed out, so the connection was closed;
//	ErrProtocol         — the server violated HTTP/1.1;
//	ErrResponseTooLarge — a response exceeded ResponseLimit;
//	ErrNotConnected     — Connect has never succeeded or is in progress.
func (c *Client) Wait() error {
	c.check()
	c.mu.Lock()
	s := c.sess
	connecting := c.connecting != nil
	c.mu.Unlock()
	if connecting || s == nil {
		return ErrNotConnected
	}
	<-s.dead
	return s.cause()
}

// IsConnected reports whether a session is open and accepts requests.
func (c *Client) IsConnected() bool {
	c.check()
	return c.connected.Load()
}

// Pending returns how many requests of the current session wait for an
// outcome, the one in flight included.
func (c *Client) Pending() int {
	c.check()
	c.mu.Lock()
	s := c.sess
	c.mu.Unlock()
	if s == nil {
		return 0
	}
	return int(s.pending.Load())
}

// Info returns the parameters of the current session, or the zero value
// without one.
func (c *Client) Info() Info {
	c.check()
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.sess; s != nil && !s.isDead() {
		return s.info
	}
	return Info{}
}
