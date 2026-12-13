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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testCert returns a self-signed certificate valid for localhost,
// 127.0.0.1, and ::1, together with a pool trusting it.
func testCert(t testing.TB) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func TestParseBaseURL(t *testing.T) {
	cases := []struct {
		raw        string
		tls        bool
		addr       string
		hostHeader string
		serverName string
	}{
		{"http://example.com", false, "example.com:80", "example.com", "example.com"},
		{"http://example.com/", false, "example.com:80", "example.com", "example.com"},
		{"HTTPS://Example.com", true, "Example.com:443", "Example.com", "Example.com"},
		{"https://api.example.com:443", true, "api.example.com:443", "api.example.com", "api.example.com"},
		{"https://api.example.com:8443/", true, "api.example.com:8443", "api.example.com:8443", "api.example.com"},
		{"http://example.com:443", false, "example.com:443", "example.com:443", "example.com"},
		{"https://example.com:80", true, "example.com:80", "example.com:80", "example.com"},
		{"http://127.0.0.1:8080", false, "127.0.0.1:8080", "127.0.0.1:8080", "127.0.0.1"},
		{"http://[::1]:8080", false, "[::1]:8080", "[::1]:8080", "::1"},
		{"http://[::1]", false, "[::1]:80", "[::1]", "::1"},
		{"https://[2001:db8::1]/", true, "[2001:db8::1]:443", "[2001:db8::1]", "2001:db8::1"},
		{"http://example.com:65535", false, "example.com:65535", "example.com:65535", "example.com"},
	}
	for _, tc := range cases {
		ep, err := parseBaseURL(tc.raw)
		if err != nil {
			t.Errorf("%s: %v", tc.raw, err)
			continue
		}
		if ep.tls != tc.tls || ep.addr != tc.addr || ep.hostHeader != tc.hostHeader || ep.serverName != tc.serverName {
			t.Errorf("%s: got %+v", tc.raw, ep)
		}
	}
}

func TestParseBaseURLInvalid(t *testing.T) {
	cases := []string{
		"",
		"example.com",
		"ftp://example.com",
		"ws://example.com",
		"http://",
		"http:///path",
		"http:example.com",
		"http://:8080",
		"http://example.com:",
		"http://example.com:0",
		"http://example.com:65536",
		"http://example.com:99999",
		"http://example.com:abc",
		"http://user@example.com",
		"http://user:pass@example.com",
		"http://example.com/v1",
		"http://example.com//",
		"http://example.com/?",
		"http://example.com?a=1",
		"http://example.com/#frag",
		"http://example.com#",
		"http://[::1",
		"http://exa mple.com",
		"http://0%250",
		"http://0:%25:1",
		"http://foo:bar:80",
		"http://::1:80",
		"http://evil%ff.com",
		"http://[127.0.0.1]:80",
		"http://example.com/%2F",
	}
	for _, raw := range cases {
		if _, err := parseBaseURL(raw); !errors.Is(err, ErrInvalidURL) {
			t.Errorf("%q: err = %v, want ErrInvalidURL", raw, err)
		}
	}
}

func TestParseBaseURLZonedIPv6(t *testing.T) {
	cases := []struct {
		raw        string
		tls        bool
		addr       string
		hostHeader string
		serverName string
	}{
		{"http://[fe80::1%25eth0]:8080", false, "[fe80::1%eth0]:8080", "[fe80::1]:8080", "fe80::1"},
		{"http://[fe80::1%25eth0]", false, "[fe80::1%eth0]:80", "[fe80::1]", "fe80::1"},
		{"https://[fe80::1%25Ethernet%202]:443", true, "[fe80::1%Ethernet 2]:443", "[fe80::1]", "fe80::1"},
	}
	for _, tc := range cases {
		ep, err := parseBaseURL(tc.raw)
		if err != nil {
			t.Fatalf("%s: %v", tc.raw, err)
		}
		if ep.tls != tc.tls || ep.addr != tc.addr || ep.hostHeader != tc.hostHeader || ep.serverName != tc.serverName {
			t.Errorf("%s: got %+v", tc.raw, ep)
		}
	}
}

func TestParseBaseURLDoesNotLeakSecrets(t *testing.T) {
	inputs := []string{
		"https://user:SUPERSECRET@example.com/%zz",
		"https://user:SUPERSECRET@example.com/\x00",
		"https://example.com/v1/SUPERSECRET",
	}
	for _, raw := range inputs {
		_, err := parseBaseURL(raw)
		if !errors.Is(err, ErrInvalidURL) {
			t.Fatalf("%q: err = %v, want ErrInvalidURL", raw, err)
		}
		if strings.Contains(err.Error(), "SUPERSECRET") {
			t.Errorf("error %q leaked secret from raw URL", err.Error())
		}
	}
}

func TestVerifyALPN(t *testing.T) {
	for _, p := range []string{"", "http/1.1"} {
		if err := verifyALPN(p); err != nil {
			t.Errorf("verifyALPN(%q) = %v", p, err)
		}
	}
	for _, p := range []string{"h2", "h3", "spdy/3"} {
		if err := verifyALPN(p); !errors.Is(err, ErrProtocol) {
			t.Errorf("verifyALPN(%q) = %v, want ErrProtocol", p, err)
		}
	}
}

// acceptOnce accepts a single connection and reports it on the channel.
func acceptOnce(ln net.Listener) <-chan net.Conn {
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(ch)
			return
		}
		ch <- c
	}()
	return ch
}

// expectPeerClosed fails unless the peer of c closes within a second.
func expectPeerClosed(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	for {
		_, err := c.Read(buf)
		if err == nil {
			continue
		}
		if isTimeout(err) {
			t.Fatal("client socket leaked: peer still open")
		}
		return // EOF or reset: the client closed its socket
	}
}

func listenTCP(t *testing.T, network, addr string) net.Listener {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("cannot listen on %s %s: %v", network, addr, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func TestDialPlainTCP(t *testing.T) {
	ln := listenTCP(t, "tcp4", "127.0.0.1:0")
	accepted := acceptOnce(ln)
	ep, err := parseBaseURL("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dial(ep)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	srv := <-accepted
	defer func() { _ = srv.Close() }()

	// No HTTP bytes are sent during dial.
	if err := srv.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := srv.Read(make([]byte, 1)); n != 0 || !isTimeout(err) {
		t.Fatalf("server read n=%d err=%v, want timeout", n, err)
	}
	if _, ok := conn.(*net.TCPConn); !ok {
		t.Fatalf("conn type = %T, want *net.TCPConn", conn)
	}
}

func TestDialIPv6Literal(t *testing.T) {
	ln := listenTCP(t, "tcp6", "[::1]:0")
	accepted := acceptOnce(ln)
	ep, err := parseBaseURL("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dial(ep)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	srv := <-accepted
	defer func() { _ = srv.Close() }()
	if ip := conn.RemoteAddr().(*net.TCPAddr).IP; ip.To4() != nil {
		t.Fatalf("remote = %v, want IPv6", ip)
	}
}

func TestDialDomainPrefersIPv4(t *testing.T) {
	ln4 := listenTCP(t, "tcp4", "127.0.0.1:0")
	port := ln4.Addr().(*net.TCPAddr).Port
	ln6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err == nil {
		t.Cleanup(func() { _ = ln6.Close() })
		go func() {
			if c, err := ln6.Accept(); err == nil {
				_ = c.Close()
			}
		}()
	}
	accepted := acceptOnce(ln4)
	ep, err := parseBaseURL("http://localhost:" + strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dial(ep)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	srv := <-accepted
	defer func() { _ = srv.Close() }()
	if ip := conn.RemoteAddr().(*net.TCPAddr).IP; ip.To4() == nil {
		t.Fatalf("remote = %v, want IPv4", ip)
	}
}

func TestDialDomainFallsBackToIPv6(t *testing.T) {
	ln6 := listenTCP(t, "tcp6", "[::1]:0")
	port := ln6.Addr().(*net.TCPAddr).Port
	if probe, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err != nil {
		t.Skipf("IPv4 port %d is busy: %v", port, err)
	} else {
		_ = probe.Close()
	}
	accepted := acceptOnce(ln6)
	ep, err := parseBaseURL("http://localhost:" + strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	conn, err := dial(ep)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	srv := <-accepted
	defer func() { _ = srv.Close() }()
	if ip := conn.RemoteAddr().(*net.TCPAddr).IP; ip.To4() != nil {
		t.Fatalf("remote = %v, want IPv6 fallback", ip)
	}
	if elapsed := time.Since(start); elapsed > defaultDialTimeout {
		t.Fatalf("fallback took %v, beyond the dial budget", elapsed)
	}
}

func TestDialRefused(t *testing.T) {
	ln := listenTCP(t, "tcp4", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	ep, err := parseBaseURL("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dial(ep)
	if err == nil {
		_ = conn.Close()
		t.Fatal("dial to a closed port succeeded")
	}
	if errors.Is(err, ErrTimeout) {
		t.Fatalf("refused dial reported as timeout: %v", err)
	}
}

func TestDialTCPTimeoutAndIPv6FallbackTimeout(t *testing.T) {
	ln := listenTCP(t, "tcp4", "127.0.0.1:0")
	_, closedPort, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()

	// Direct dialTCP with an expired deadline produces a real stdlib
	// net.Dialer timeout error.
	ep4, err := parseBaseURL("http://127.0.0.1:" + closedPort)
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := dialTCP(ep4, time.Now().Add(-time.Millisecond)); err == nil {
		_ = conn.Close()
		t.Fatal("dialTCP with expired deadline succeeded")
	} else if !isTimeout(err) {
		t.Fatalf("dialTCP expired deadline err = %v, want timeout", err)
	}

	// Domain-name fallback: tcp4 fails immediately with connection refused on
	// 127.0.0.1 while tcp6 hits the dialer deadline, and dialWith must still
	// classify the combined multi-error as ErrTimeout.
	ep, err := parseBaseURL("http://localhost:" + closedPort)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialWith(ep, time.Now().Add(80*time.Millisecond), nil, func(network, _ string, deadline time.Time, abort <-chan struct{}) (net.Conn, error) {
		if network == "tcp4" {
			return defaultDialNet("tcp4", net.JoinHostPort("127.0.0.1", closedPort), deadline, abort)
		}
		return defaultDialNet("tcp6", net.JoinHostPort("::1", closedPort), time.Now().Add(-time.Millisecond), abort)
	})
	if err == nil {
		_ = conn.Close()
		t.Fatal("fallback dial unexpectedly succeeded")
	}
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("fallback dial err = %v, want ErrTimeout", err)
	}
}

// tlsServerOnce accepts one TCP connection, runs a TLS server handshake on
// it with cfg, and then reports the raw TCP connection.
func tlsServerOnce(t *testing.T, cfg *tls.Config) (string, <-chan net.Conn) {
	t.Helper()
	ln := listenTCP(t, "tcp4", "127.0.0.1:0")
	raw := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(raw)
			return
		}
		_ = c.SetDeadline(time.Now().Add(defaultDialTimeout))
		_ = tls.Server(c, cfg).Handshake() // the outcome is asserted by the client
		_ = c.SetDeadline(time.Time{})
		raw <- c
	}()
	return ln.Addr().String(), raw
}

func TestDialTLS(t *testing.T) {
	cert, pool := testCert(t)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	}
	for _, host := range []string{"localhost", "127.0.0.1"} {
		addr, raw := tlsServerOnce(t, cfg)
		_, port, _ := net.SplitHostPort(addr)
		ep, err := parseBaseURL("https://" + net.JoinHostPort(host, port))
		if err != nil {
			t.Fatal(err)
		}
		ep.rootCAs = pool
		conn, err := dial(ep)
		if err != nil {
			t.Fatalf("%s: dial: %v", host, err)
		}
		tc, ok := conn.(*tls.Conn)
		if !ok {
			t.Fatalf("conn type = %T, want *tls.Conn", conn)
		}
		state := tc.ConnectionState()
		if state.Version < tls.VersionTLS12 || state.NegotiatedProtocol != "http/1.1" {
			t.Fatalf("%s: version/alpn = %x/%q", host, state.Version, state.NegotiatedProtocol)
		}
		_ = conn.Close()
		if c, ok := <-raw; ok {
			_ = c.Close()
		}
	}
}

func TestDialTLSServerWithoutALPN(t *testing.T) {
	cert, pool := testCert(t)
	addr, raw := tlsServerOnce(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	ep, err := parseBaseURL("https://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	ep.rootCAs = pool
	conn, err := dial(ep)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.Close()
	if c, ok := <-raw; ok {
		_ = c.Close()
	}
}

func TestDialTLSUntrustedCertificate(t *testing.T) {
	cert, _ := testCert(t)
	addr, raw := tlsServerOnce(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	ep, err := parseBaseURL("https://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := dial(ep); err == nil {
		_ = conn.Close()
		t.Fatal("handshake with an untrusted certificate succeeded")
	}
	if c, ok := <-raw; ok {
		defer func() { _ = c.Close() }()
		expectPeerClosed(t, c)
	}
}

func TestDialTLSNoCommonALPN(t *testing.T) {
	cert, pool := testCert(t)
	addr, raw := tlsServerOnce(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"spdy/3"},
	})
	ep, err := parseBaseURL("https://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	ep.rootCAs = pool
	conn, err := dial(ep)
	if err == nil {
		_ = conn.Close()
		t.Fatal("handshake without a common alpn protocol succeeded")
	}
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("err = %v, want ErrProtocol", err)
	}
	if c, ok := <-raw; ok {
		defer func() { _ = c.Close() }()
		expectPeerClosed(t, c)
	}
}

func TestDialTLSHandshakeTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the full dial timeout")
	}
	ln := listenTCP(t, "tcp4", "127.0.0.1:0")
	accepted := acceptOnce(ln) // accepts TCP but never speaks TLS
	ep, err := parseBaseURL("https://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	conn, err := dial(ep)
	if err == nil {
		_ = conn.Close()
		t.Fatal("stalled handshake succeeded")
	}
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
	if elapsed := time.Since(start); elapsed < defaultDialTimeout-500*time.Millisecond || elapsed > defaultDialTimeout+2*time.Second {
		t.Fatalf("timeout after %v, want about %v", elapsed, defaultDialTimeout)
	}
	srv := <-accepted
	defer func() { _ = srv.Close() }()
	expectPeerClosed(t, srv)
}
