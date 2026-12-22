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

package dial

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestAddr(t *testing.T) {
	tests := []struct{ in, want string }{
		{"http://example.com", "example.com:80"},
		{"https://example.com", "example.com:443"},
		{"https://example.com:8443", "example.com:8443"},
		{"http://[::1]", "[::1]:80"},
		{"https://[fe80::1%25eth0]:443", "[fe80::1%eth0]:443"},
	}
	for _, tt := range tests {
		if got := Addr(mustURL(t, tt.in)); got != tt.want {
			t.Errorf("Addr(%s) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// roundTrip sends one request over conn and returns the status line.
func roundTrip(t *testing.T, conn net.Conn, host string) string {
	t.Helper()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(line)
}

func TestDialPlain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	conn, err := Dial(t.Context(), mustURL(t, srv.URL), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := roundTrip(t, conn, "x"); got != "HTTP/1.1 200 OK" {
		t.Fatalf("status line %q", got)
	}
}

// tlsServer starts a TLS server that records the ALPN protocols and the
// server name of each ClientHello.
func tlsServer(t *testing.T) (*httptest.Server, *tls.Config, *atomic.Value) {
	t.Helper()
	var hello atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		hello.Store(*h)
		return nil, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return srv, &tls.Config{RootCAs: roots}, &hello
}

func TestDialTLS(t *testing.T) {
	srv, cfg, hello := tlsServer(t)
	// The test certificate is for example.com; dial its address.
	u := mustURL(t, "https://example.com:"+mustURL(t, srv.URL).Port())
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	cfg.NextProtos = []string{"h2"}
	conn, err := Dial(t.Context(), u, Config{TLS: cfg, Dial: dialer})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	h := hello.Load().(tls.ClientHelloInfo)
	if h.ServerName != "example.com" || len(h.SupportedProtos) != 1 || h.SupportedProtos[0] != "http/1.1" {
		t.Fatalf("ClientHello: server name %q, ALPN %q", h.ServerName, h.SupportedProtos)
	}
	if cfg.NextProtos[0] != "h2" || cfg.ServerName != "" {
		t.Fatal("the template was modified")
	}
	if got := roundTrip(t, conn, "example.com"); got != "HTTP/1.1 200 OK" {
		t.Fatalf("status line %q", got)
	}
	if v := conn.(*tls.Conn).ConnectionState().Version; v < tls.VersionTLS12 {
		t.Fatalf("TLS version %x", v)
	}
}

func TestDialTLSUntrusted(t *testing.T) {
	srv, _, _ := tlsServer(t)
	_, err := Dial(t.Context(), mustURL(t, srv.URL), Config{})
	var uerr x509.UnknownAuthorityError
	if !errors.As(err, &uerr) {
		t.Fatalf("err = %v, want x509.UnknownAuthorityError", err)
	}
}

// proxyServer is a CONNECT proxy that records the requests it tunnels.
func proxyServer(t *testing.T, seen chan<- *http.Request) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				seen <- req
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				go io.Copy(up, br)
				io.Copy(c, up)
			}()
		}
	}()
	return "http://user:pass@" + ln.Addr().String()
}

func TestDialProxy(t *testing.T) {
	seen := make(chan *http.Request, 1)
	proxy := mustURL(t, proxyServer(t, seen))
	srv, cfg, _ := tlsServer(t)
	var asked *http.Request
	pick := func(r *http.Request) (*url.URL, error) { asked = r; return proxy, nil }

	u := mustURL(t, srv.URL)
	conn, err := Dial(t.Context(), u, Config{TLS: cfg, Proxy: pick})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if asked.URL.String() != srv.URL || asked.Host != u.Host {
		t.Fatalf("Proxy got %s, Host %s", asked.URL, asked.Host)
	}
	req := <-seen
	if req.Method != http.MethodConnect || req.Host != u.Host {
		t.Fatalf("proxy got %s %s", req.Method, req.Host)
	}
	if got := roundTrip(t, conn, "x"); got != "HTTP/1.1 200 OK" {
		t.Fatalf("status line %q", got)
	}

	// A nil proxy URL means a direct connection.
	direct := func(*http.Request) (*url.URL, error) { return nil, nil }
	if conn, err := Dial(t.Context(), u, Config{TLS: cfg, Proxy: direct}); err != nil {
		t.Fatal(err)
	} else {
		conn.Close()
	}
	select {
	case r := <-seen:
		t.Fatalf("direct dial went through the proxy: %s", r.Host)
	default:
	}
}

func TestDialErrors(t *testing.T) {
	boom := errors.New("boom")
	u := mustURL(t, "http://127.0.0.1:1")
	tests := []struct {
		name string
		cfg  Config
		want error
	}{
		{"proxy func", Config{Proxy: func(*http.Request) (*url.URL, error) { return nil, boom }}, boom},
		{"proxy scheme", Config{Proxy: func(*http.Request) (*url.URL, error) { return mustURL(t, "socks5://p:1080"), nil }}, ErrScheme},
		{"dialer", Config{Dial: func(context.Context, string, string) (net.Conn, error) { return nil, boom }}, boom},
	}
	for _, tt := range tests {
		if _, err := Dial(t.Context(), u, tt.cfg); !errors.Is(err, tt.want) {
			t.Errorf("%s: err = %v, want %v", tt.name, err, tt.want)
		}
	}
}

// silent accepts connections and never answers; it returns the server
// sides, closed at cleanup.
func silent(t *testing.T) (string, <-chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conns := make(chan net.Conn, 16)
	t.Cleanup(func() {
		ln.Close()
		close(conns)
		for c := range conns {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns <- c
		}
	}()
	return ln.Addr().String(), conns
}

// Ending the context aborts every step: the dial itself, the TLS handshake,
// the CONNECT exchange. Dial returns the cause and closes the connection.
func TestDialAbort(t *testing.T) {
	addr, conns := silent(t)
	cause := errors.New("aborted by the client")
	blockedDial := func(ctx context.Context, network, a string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	tests := []struct {
		name   string
		origin string
		cfg    Config
	}{
		{"tcp dial", "http://" + addr, Config{Dial: blockedDial}},
		{"tls handshake", "https://" + addr, Config{}},
		{"proxy connect", "http://example.com", Config{Proxy: func(*http.Request) (*url.URL, error) {
			return mustURL(t, "http://"+addr), nil
		}}},
		{"https proxy handshake", "http://example.com", Config{Proxy: func(*http.Request) (*url.URL, error) {
			return mustURL(t, "https://"+addr), nil
		}}},
	}
	for _, tt := range tests {
		ctx, cancel := context.WithCancelCause(t.Context())
		time.AfterFunc(50*time.Millisecond, func() { cancel(cause) })
		start := time.Now()
		conn, err := Dial(ctx, mustURL(t, tt.origin), tt.cfg)
		if conn != nil || !errors.Is(err, cause) {
			t.Errorf("%s: conn %v, err = %v, want the cause", tt.name, conn, err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: aborted after %v", tt.name, d)
		}
		if tt.name == "tcp dial" {
			continue
		}
		// The client side is closed: the server reads EOF.
		srv := <-conns
		srv.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.Copy(io.Discard, srv); err != nil {
			t.Errorf("%s: server side: %v", tt.name, err)
		}
	}
}

func TestDialDeadline(t *testing.T) {
	addr, _ := silent(t)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := Dial(ctx, mustURL(t, "https://"+addr), Config{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
}

func TestDialEndedContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	called := false
	dialer := func(context.Context, string, string) (net.Conn, error) { called = true; return nil, nil }
	if _, err := Dial(ctx, mustURL(t, "http://x"), Config{Dial: dialer}); !errors.Is(err, context.Canceled) || called {
		t.Fatalf("err = %v, dialer called: %v", err, called)
	}
}
