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
	case u.Path != "" && u.Path != "/":
		return endpoint{}, fmt.Errorf("%w: path is not allowed", ErrInvalidURL)
	}

	host := u.Hostname()
	if host == "" {
		return endpoint{}, fmt.Errorf("%w: missing host", ErrInvalidURL)
	}
	port := u.Port()
	if port == "" {
		if strings.HasSuffix(u.Host, ":") {
			return endpoint{}, fmt.Errorf("%w: empty port", ErrInvalidURL)
		}
		port = defaultPort
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return endpoint{}, fmt.Errorf("%w: invalid port %q", ErrInvalidURL, port)
	}
	port = strconv.Itoa(n)

	cleanHost := host
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() != "" {
		cleanHost = ip.WithZone("").String()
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

// dialFunc dials a single network and address within deadline.
type dialFunc func(network, addr string, deadline time.Time) (net.Conn, error)

// defaultDialNet dials using net.Dialer bounded by deadline.
func defaultDialNet(network, addr string, deadline time.Time) (net.Conn, error) {
	d := net.Dialer{Deadline: deadline}
	return d.Dial(network, addr)
}

// dial establishes the TCP (and, for https, TLS) connection to ep within
// defaultDialTimeout. It sends no HTTP bytes and never leaks the socket on
// failure.
func dial(ep endpoint) (net.Conn, error) {
	return dialWith(ep, time.Now().Add(defaultDialTimeout), defaultDialNet)
}

func dialWith(ep endpoint, deadline time.Time, dialNet dialFunc) (net.Conn, error) {
	conn, err := dialTCPWith(ep, deadline, dialNet)
	if err != nil {
		if isTimeout(err) {
			return nil, fmt.Errorf("%w: dial %s: %w", ErrTimeout, ep.addr, err)
		}
		return nil, fmt.Errorf("rscl: dial %s: %w", ep.addr, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		if err := tc.SetNoDelay(true); err != nil {
			closeQuietly(conn)
			return nil, fmt.Errorf("rscl: set tcp no delay on %s: %w", ep.addr, err)
		}
	}
	if !ep.tls {
		return conn, nil
	}
	return handshakeTLS(conn, ep, deadline)
}

// dialTCP dials IPv4 first: IP literals use their own family, and domain
// names try tcp4 before falling back to tcp6 within the same deadline.
func dialTCP(ep endpoint, deadline time.Time) (net.Conn, error) {
	return dialTCPWith(ep, deadline, defaultDialNet)
}

func dialTCPWith(ep endpoint, deadline time.Time, dialNet dialFunc) (net.Conn, error) {
	if ip, err := netip.ParseAddr(ep.serverName); err == nil {
		network := "tcp6"
		if ip.Unmap().Is4() {
			network = "tcp4"
		}
		return dialNet(network, ep.addr, deadline)
	}
	conn, err4 := dialNet("tcp4", ep.addr, deadline)
	if err4 == nil {
		return conn, nil
	}
	if !time.Now().Before(deadline) {
		return nil, err4
	}
	conn, err6 := dialNet("tcp6", ep.addr, deadline)
	if err6 != nil {
		return nil, fmt.Errorf("tcp4: %w; tcp6: %w", err4, err6)
	}
	return conn, nil
}

// handshakeTLS performs the TLS handshake on conn, bounded by deadline,
// and enforces the http/1.1 ALPN protocol.
func handshakeTLS(conn net.Conn, ep endpoint, deadline time.Time) (net.Conn, error) {
	if err := conn.SetDeadline(deadline); err != nil {
		closeQuietly(conn)
		return nil, fmt.Errorf("rscl: set handshake deadline on %s: %w", ep.addr, err)
	}
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: ep.serverName,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
		RootCAs:    ep.rootCAs,
	})
	if err := tlsConn.Handshake(); err != nil {
		closeQuietly(conn)
		switch {
		case isTimeout(err):
			return nil, fmt.Errorf("%w: tls handshake with %s: %w", ErrTimeout, ep.addr, err)
		case isNoALPNAlert(err):
			return nil, fmt.Errorf("%w: alpn negotiation with %s failed: %w", ErrProtocol, ep.addr, err)
		}
		return nil, fmt.Errorf("rscl: tls handshake with %s: %w", ep.addr, err)
	}
	if err := verifyALPN(tlsConn.ConnectionState().NegotiatedProtocol); err != nil {
		closeQuietly(conn)
		return nil, err
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		closeQuietly(conn)
		return nil, fmt.Errorf("rscl: clear handshake deadline on %s: %w", ep.addr, err)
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

// closeQuietly closes c on a failure path where the original error is
// already being returned and a close error carries no extra information.
func closeQuietly(c net.Conn) {
	_ = c.Close() // the connection is being discarded after an earlier failure
}
