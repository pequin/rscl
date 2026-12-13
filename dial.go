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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// endpoint is a parsed base URL.
type endpoint struct {
	tls        bool
	addr       string // host:port for dialing, IPv6 literals in brackets
	hostHeader string // Host header value, default port omitted
	serverName string // hostname without port or brackets (TLS SNI)

	// rootCAs overrides the system certificate pool. It is nil in
	// production and set only by tests.
	rootCAs *x509.CertPool

	// dialNet overrides defaultDialNet when non-nil. It is nil in
	// production and set only by tests.
	dialNet dialFunc
}

// parseBaseURL parses an origin-only base URL ("http://host[:port]" or
// "https://host[:port]", optionally followed by a single "/").
func parseBaseURL(raw string) (endpoint, error) {
	u, err := url.Parse(raw)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return endpoint{}, fmt.Errorf("%w: %w", ErrInvalidURL, err)
	}
	var ep endpoint
	var defaultPort string
	switch u.Scheme {
	case "http":
		defaultPort = "80"
	case "https":
		ep.tls, defaultPort = true, "443"
	default:
		return endpoint{}, fmt.Errorf("%w: unsupported scheme %q", ErrInvalidURL, u.Scheme)
	}
	switch {
	case u.Opaque != "":
		return endpoint{}, fmt.Errorf("%w: missing \"//\" after scheme", ErrInvalidURL)
	case u.User != nil:
		return endpoint{}, fmt.Errorf("%w: userinfo is not allowed", ErrInvalidURL)
	case u.RawQuery != "" || u.ForceQuery:
		return endpoint{}, fmt.Errorf("%w: query is not allowed", ErrInvalidURL)
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return endpoint{}, fmt.Errorf("%w: fragment is not allowed", ErrInvalidURL)
	case (u.Path != "" && u.Path != "/") || (u.RawPath != "" && u.RawPath != "/"):
		return endpoint{}, fmt.Errorf("%w: path is not allowed", ErrInvalidURL)
	}

	var (
		host      string
		cleanHost string
		rawPort   string
	)
	if strings.HasPrefix(u.Host, "[") {
		closeIdx := strings.IndexByte(u.Host, ']')
		if closeIdx <= 1 {
			return endpoint{}, fmt.Errorf("%w: invalid ipv6 host literal", ErrInvalidURL)
		}
		host = u.Host[1:closeIdx]
		for i := 0; i < len(host); i++ {
			if host[i] < 0x20 || host[i] >= 0x7f || host[i] == '[' || host[i] == ']' {
				return endpoint{}, fmt.Errorf("%w: invalid ipv6 host literal", ErrInvalidURL)
			}
		}
		ip, ipErr := netip.ParseAddr(host)
		if ipErr != nil || !ip.Is6() {
			return endpoint{}, fmt.Errorf("%w: invalid ipv6 host literal", ErrInvalidURL)
		}
		cleanHost = ip.WithZone("").String()
		after := u.Host[closeIdx+1:]
		if after != "" {
			if after[0] != ':' {
				return endpoint{}, fmt.Errorf("%w: invalid host authority", ErrInvalidURL)
			}
			rawPort = after[1:]
			if rawPort == "" {
				return endpoint{}, fmt.Errorf("%w: empty port", ErrInvalidURL)
			}
		}
	} else {
		host = u.Host
		if colonIdx := strings.IndexByte(u.Host, ':'); colonIdx >= 0 {
			host = u.Host[:colonIdx]
			rawPort = u.Host[colonIdx+1:]
			if rawPort == "" {
				return endpoint{}, fmt.Errorf("%w: empty port", ErrInvalidURL)
			}
		}
		if host == "" {
			return endpoint{}, fmt.Errorf("%w: missing host", ErrInvalidURL)
		}
		if !isValidRegName(host) {
			return endpoint{}, fmt.Errorf("%w: invalid host", ErrInvalidURL)
		}
		cleanHost = host
	}

	port := defaultPort
	if rawPort != "" {
		for i := 0; i < len(rawPort); i++ {
			if rawPort[i] < '0' || rawPort[i] > '9' {
				return endpoint{}, fmt.Errorf("%w: invalid port", ErrInvalidURL)
			}
		}
		n, convErr := strconv.Atoi(rawPort)
		if convErr != nil || n < 1 || n > 65535 {
			return endpoint{}, fmt.Errorf("%w: invalid port", ErrInvalidURL)
		}
		port = strconv.Itoa(n)
	}

	ep.serverName = cleanHost
	ep.addr = net.JoinHostPort(host, port)
	if port == defaultPort {
		ep.hostHeader = cleanHost
		if strings.Contains(cleanHost, ":") {
			ep.hostHeader = "[" + cleanHost + "]"
		}
	} else {
		ep.hostHeader = net.JoinHostPort(cleanHost, port)
	}
	return ep, nil
}

// isValidRegName reports whether host is a non-empty ASCII hostname / IPv4
// literal using strictly RFC 3986 unreserved characters.
func isValidRegName(host string) bool {
	if host == "" {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		switch {
		case 'a' <= c && c <= 'z',
			'A' <= c && c <= 'Z',
			'0' <= c && c <= '9',
			c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}

// dialAttempt coordinates an in-flight Connect with a concurrent Close so
// Close can abort TCP dialing or TLS handshaking immediately without waiting
// for defaultDialTimeout.
type dialAttempt struct {
	mu      sync.Mutex
	aborted bool
	conn    net.Conn
	abortCh chan struct{}
	doneCh  chan struct{}
}

func newDialAttempt() *dialAttempt {
	return &dialAttempt{
		abortCh: make(chan struct{}),
		doneCh:  make(chan struct{}),
	}
}

// markAborted marks da aborted, closes abortCh to cancel an in-flight
// net.Dialer, and detaches any registered transport conn so the caller can
// close it outside locks.
func (da *dialAttempt) markAborted() net.Conn {
	if da == nil {
		return nil
	}
	da.mu.Lock()
	if da.aborted {
		da.mu.Unlock()
		return nil
	}
	da.aborted = true
	close(da.abortCh)
	c := da.conn
	da.conn = nil
	da.mu.Unlock()
	return c
}

// setConn registers c on da after TCP dial succeeds so a concurrent abort can
// interrupt the subsequent setup or TLS handshake. If da was already aborted,
// setConn closes c immediately and reports false.
func (da *dialAttempt) setConn(c net.Conn) bool {
	if da == nil {
		return true
	}
	da.mu.Lock()
	if da.aborted {
		da.mu.Unlock()
		closeQuietly(c)
		return false
	}
	da.conn = c
	da.mu.Unlock()
	return true
}

func (da *dialAttempt) clearConn() {
	if da == nil {
		return
	}
	da.mu.Lock()
	da.conn = nil
	da.mu.Unlock()
}

func (da *dialAttempt) isAborted() bool {
	if da == nil {
		return false
	}
	da.mu.Lock()
	aborted := da.aborted
	da.mu.Unlock()
	return aborted
}

func (da *dialAttempt) abortChan() <-chan struct{} {
	if da == nil {
		return nil
	}
	return da.abortCh
}

func isChanClosed(ch <-chan struct{}) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// dialFunc dials a single network and address within deadline, aborting early
// if abort is closed.
type dialFunc func(network, addr string, deadline time.Time, abort <-chan struct{}) (net.Conn, error)

// defaultDialNet dials using net.Dialer bounded by deadline and cancelable via
// abort without importing context.Context.
func defaultDialNet(network, addr string, deadline time.Time, abort <-chan struct{}) (net.Conn, error) {
	d := net.Dialer{
		Deadline: deadline,
		Cancel:   abort, //nolint:staticcheck // SA1019: rscl omits context.Context per spec so callers never trigger contextcheck
	}
	return d.Dial(network, addr)
}

// dial establishes the TCP (and, for https, TLS) connection to ep within
// defaultDialTimeout. It sends no HTTP bytes and never leaks the socket on
// failure.
func dial(ep endpoint) (net.Conn, error) {
	return dialAbortable(ep, nil)
}

func dialAbortable(ep endpoint, da *dialAttempt) (net.Conn, error) {
	fn := ep.dialNet
	if fn == nil {
		fn = defaultDialNet
	}
	return dialWith(ep, time.Now().Add(defaultDialTimeout), da, fn)
}

func dialWith(ep endpoint, deadline time.Time, da *dialAttempt, dialNet dialFunc) (net.Conn, error) {
	conn, err := dialTCPWith(ep, deadline, da.abortChan(), dialNet)
	if err != nil {
		if da.isAborted() {
			return nil, errClosedByCaller
		}
		if isTimeout(err) {
			return nil, fmt.Errorf("%w: dial %s: %w", ErrTimeout, ep.addr, err)
		}
		return nil, fmt.Errorf("rscl: dial %s: %w", ep.addr, err)
	}
	if !da.setConn(conn) {
		return nil, errClosedByCaller
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		if err := tc.SetNoDelay(true); err != nil {
			da.clearConn()
			closeQuietly(conn)
			if da.isAborted() {
				return nil, errClosedByCaller
			}
			return nil, fmt.Errorf("rscl: set tcp no delay on %s: %w", ep.addr, err)
		}
	}
	if !ep.tls {
		da.clearConn()
		if da.isAborted() {
			closeQuietly(conn)
			return nil, errClosedByCaller
		}
		return conn, nil
	}
	return handshakeTLSAbortable(conn, ep, deadline, da)
}

// dialTCP dials IPv4 first: IP literals use their own family, and domain
// names try tcp4 before falling back to tcp6 within the same deadline.
func dialTCP(ep endpoint, deadline time.Time) (net.Conn, error) {
	return dialTCPWith(ep, deadline, nil, defaultDialNet)
}

func dialTCPWith(ep endpoint, deadline time.Time, abort <-chan struct{}, dialNet dialFunc) (net.Conn, error) {
	if ip, err := netip.ParseAddr(ep.serverName); err == nil {
		network := "tcp6"
		if ip.Unmap().Is4() {
			network = "tcp4"
		}
		return dialNet(network, ep.addr, deadline, abort)
	}
	conn, err4 := dialNet("tcp4", ep.addr, deadline, abort)
	if err4 == nil {
		return conn, nil
	}
	if isChanClosed(abort) || !time.Now().Before(deadline) {
		return nil, err4
	}
	conn, err6 := dialNet("tcp6", ep.addr, deadline, abort)
	if err6 != nil {
		return nil, fmt.Errorf("tcp4: %w; tcp6: %w", err4, err6)
	}
	return conn, nil
}

// handshakeTLS performs the TLS handshake on conn, bounded by deadline,
// and enforces the http/1.1 ALPN protocol.
func handshakeTLS(conn net.Conn, ep endpoint, deadline time.Time) (net.Conn, error) {
	return handshakeTLSAbortable(conn, ep, deadline, nil)
}

func handshakeTLSAbortable(conn net.Conn, ep endpoint, deadline time.Time, da *dialAttempt) (net.Conn, error) {
	if err := conn.SetDeadline(deadline); err != nil {
		da.clearConn()
		closeQuietly(conn)
		if da.isAborted() {
			return nil, errClosedByCaller
		}
		return nil, fmt.Errorf("rscl: set handshake deadline on %s: %w", ep.addr, err)
	}
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: ep.serverName,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
		RootCAs:    ep.rootCAs,
	})
	if err := tlsConn.Handshake(); err != nil {
		da.clearConn()
		closeQuietly(conn)
		if da.isAborted() {
			return nil, errClosedByCaller
		}
		switch {
		case isTimeout(err):
			return nil, fmt.Errorf("%w: tls handshake with %s: %w", ErrTimeout, ep.addr, err)
		case isNoALPNAlert(err):
			return nil, fmt.Errorf("%w: alpn negotiation with %s failed: %w", ErrProtocol, ep.addr, err)
		}
		return nil, fmt.Errorf("rscl: tls handshake with %s: %w", ep.addr, err)
	}
	if err := verifyALPN(tlsConn.ConnectionState().NegotiatedProtocol); err != nil {
		da.clearConn()
		closeQuietly(conn)
		if da.isAborted() {
			return nil, errClosedByCaller
		}
		return nil, err
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		da.clearConn()
		closeQuietly(conn)
		if da.isAborted() {
			return nil, errClosedByCaller
		}
		return nil, fmt.Errorf("rscl: clear handshake deadline on %s: %w", ep.addr, err)
	}
	da.clearConn()
	if da.isAborted() {
		closeQuietly(tlsConn)
		return nil, errClosedByCaller
	}
	return tlsConn, nil
}

// errAlertNoApplicationProtocol is the TLS no_application_protocol alert
// (RFC 7301) sent when ALPN negotiation fails.
const errAlertNoApplicationProtocol tls.AlertError = 120

// isNoALPNAlert reports whether a handshake failed because the peer
// rejected every offered ALPN protocol. crypto/tls surfaces alerts received
// over TCP only as an unexported type, so its stable alert text is matched
// in addition to tls.AlertError.
func isNoALPNAlert(err error) bool {
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return alert == errAlertNoApplicationProtocol
	}
	return strings.Contains(err.Error(), errAlertNoApplicationProtocol.Error())
}

// verifyALPN accepts only an absent ALPN result or http/1.1.
func verifyALPN(proto string) error {
	if proto != "" && proto != "http/1.1" {
		return fmt.Errorf("%w: server negotiated unsupported alpn protocol %q", ErrProtocol, proto)
	}
	return nil
}

// closeTransport closes the underlying transport socket of c immediately.
// For *tls.Conn it bypasses crypto/tls's close_notify alert flush so session
// teardown never blocks for up to 5s on a zero-window or blackholed peer and
// never surfaces spurious closeNotify write errors.
func closeTransport(c net.Conn) error {
	if c == nil {
		return nil
	}
	if tc, ok := c.(*tls.Conn); ok {
		if raw := tc.NetConn(); raw != nil {
			return raw.Close()
		}
	}
	return c.Close()
}

// closeQuietly closes c on a failure path where the original error is
// already being returned and a close error carries no extra information.
func closeQuietly(c net.Conn) {
	_ = closeTransport(c) // the connection is being discarded after an earlier failure
}
