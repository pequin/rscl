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

// Package rstest is a scripted HTTP/1.1 server for tests. Each accepted
// connection is handed to a handler that drives the server side byte by
// byte, including responses a correct server never sends. Every byte the
// server receives is recorded, so a test can check what reached it.
package rstest

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// Server accepts connections on the loopback interface.
type Server struct {
	URL string // http://127.0.0.1:port or https://127.0.0.1:port

	ln      net.Listener
	handler func(*Conn)
	wg      sync.WaitGroup

	mu    sync.Mutex
	conns []*Conn
}

// NewServer starts a plain server; it stops in t.Cleanup. handler runs for
// every connection, which is closed when handler returns.
func NewServer(t testing.TB, handler func(*Conn)) *Server {
	t.Helper()
	s, err := Start(handler)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// NewTLSServer starts a TLS server with the certificate of
// net/http/httptest and returns it with a client configuration that
// trusts it. It stops in t.Cleanup.
func NewTLSServer(t testing.TB, handler func(*Conn)) (*Server, *tls.Config) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// httptest owns the test certificate; borrow it.
	ts := httptest.NewUnstartedServer(http.NotFoundHandler())
	ts.StartTLS()
	cert := ts.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ts.Close()

	srvCfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}}
	s := start(tls.NewListener(ln, srvCfg), "https://", handler)
	t.Cleanup(s.Close)
	return s, &tls.Config{RootCAs: roots, ServerName: "example.com"}
}

// Start starts a plain server outside of a test. Close stops it.
func Start(handler func(*Conn)) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return start(ln, "http://", handler), nil
}

func start(ln net.Listener, scheme string, handler func(*Conn)) *Server {
	s := &Server{URL: scheme + ln.Addr().String(), ln: ln, handler: handler}
	s.wg.Add(1)
	go s.serve()
	return s
}

// Close stops accepting, closes the connections and waits for the handlers
// to return.
func (s *Server) Close() {
	s.ln.Close()
	s.mu.Lock()
	for _, c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// Conns returns the connections accepted so far.
func (s *Server) Conns() []*Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*Conn(nil), s.conns...)
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		nc, err := s.ln.Accept()
		if err != nil {
			return
		}
		c := &Conn{Conn: nc}
		c.br = bufio.NewReader(recorder{c})
		s.mu.Lock()
		c.Index = len(s.conns)
		s.conns = append(s.conns, c)
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer c.Close()
			s.handler(c)
		}()
	}
}

// Conn is the server side of one connection.
type Conn struct {
	net.Conn
	Index int // order of acceptance, from 0

	br *bufio.Reader

	mu       sync.Mutex
	received []byte
}

// recorder records what the connection reads.
type recorder struct{ c *Conn }

func (r recorder) Read(p []byte) (int, error) {
	n, err := r.c.Conn.Read(p)
	r.c.mu.Lock()
	r.c.received = append(r.c.received, p[:n]...)
	r.c.mu.Unlock()
	return n, err
}

// Received returns a copy of every byte received so far.
func (c *Conn) Received() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.received)
}

// Request is a request as the server read it.
type Request struct {
	*http.Request
	Body []byte
}

// ReadRequest reads one request with its body. It returns an error at the
// end of the stream.
func (c *Conn) ReadRequest() (*Request, error) {
	r, err := http.ReadRequest(c.br)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	return &Request{Request: r, Body: body}, nil
}

// Next reads one request and reports whether there was one.
func (c *Conn) Next() bool {
	_, err := c.ReadRequest()
	return err == nil
}

// Reply writes s.
func (c *Conn) Reply(s string) error {
	_, err := io.WriteString(c.Conn, s)
	return err
}

// ReplySlowly writes s in pieces of step bytes with delay before each.
func (c *Conn) ReplySlowly(s string, step int, delay time.Duration) error {
	for len(s) > 0 {
		time.Sleep(delay)
		n := min(step, len(s))
		if err := c.Reply(s[:n]); err != nil {
			return err
		}
		s = s[n:]
	}
	return nil
}

// Drain reads, and records, until the client closes the connection.
func (c *Conn) Drain() {
	_, _ = io.Copy(io.Discard, c.br)
}

// CloseWrite sends FIN and keeps reading possible.
func (c *Conn) CloseWrite() {
	switch nc := c.Conn.(type) {
	case *net.TCPConn:
		_ = nc.CloseWrite()
	case *tls.Conn:
		_ = nc.CloseWrite()
		if tc, ok := nc.NetConn().(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
}

// Reset closes the connection with RST instead of FIN.
func (c *Conn) Reset() {
	nc := c.Conn
	if tc, ok := nc.(*tls.Conn); ok {
		nc = tc.NetConn()
	}
	if tc, ok := nc.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = nc.Close()
}

// OK is a minimal response with the body "ok".
const OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

// Serve1 answers one request with OK.
func (c *Conn) Serve1() {
	if _, err := c.ReadRequest(); err == nil {
		_ = c.Reply(OK)
	}
}

// Serve answers every request with reply until the client closes.
func (c *Conn) Serve(reply string) {
	for {
		if _, err := c.ReadRequest(); err != nil {
			return
		}
		if c.Reply(reply) != nil {
			return
		}
	}
}
