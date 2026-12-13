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
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// rawServer is a scriptable TCP server speaking raw HTTP/1.1 bytes.
type rawServer struct {
	ln      net.Listener
	accepts atomic.Int32
	mu      sync.Mutex
	conns   []net.Conn
	wg      sync.WaitGroup
}

// newRawServer serves every accepted connection with handler and closes the
// connection when handler returns.
func newRawServer(t *testing.T, handler func(conn net.Conn, br *bufio.Reader)) *rawServer {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &rawServer{ln: ln}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepts.Add(1)
			s.mu.Lock()
			s.conns = append(s.conns, conn)
			s.mu.Unlock()
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() { _ = conn.Close() }()
				handler(conn, bufio.NewReader(conn))
			}()
		}
	}()
	t.Cleanup(s.close)
	return s
}

func (s *rawServer) url() string { return "http://" + s.ln.Addr().String() }

func (s *rawServer) close() {
	_ = s.ln.Close()
	s.mu.Lock()
	for _, c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// readReq reads one request and its body.
func readReq(br *bufio.Reader) (*http.Request, []byte, error) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, nil, err
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, nil, err
	}
	return req, body, nil
}

func writeResp(conn net.Conn, status int, extra, body string) error {
	_, err := fmt.Fprintf(conn, "HTTP/1.1 %d X\r\n%sContent-Length: %d\r\n\r\n%s", status, extra, len(body), body)
	return err
}

// echoHandler answers every request with a description of what it received.
func echoHandler(conn net.Conn, br *bufio.Reader) {
	for {
		req, body, err := readReq(br)
		if err != nil {
			return
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "%s %s\n", req.Method, req.RequestURI)
		fmt.Fprintf(&sb, "host=%s\n", req.Host)
		fmt.Fprintf(&sb, "x-api-key=%s\n", strings.Join(req.Header.Values("X-Api-Key"), ","))
		fmt.Fprintf(&sb, "x-client=%s\n", req.Header.Get("X-Client"))
		fmt.Fprintf(&sb, "content-length=%s\n", strings.Join(req.Header.Values("Content-Length"), ","))
		fmt.Fprintf(&sb, "accept-encoding=%s\n", req.Header.Get("Accept-Encoding"))
		fmt.Fprintf(&sb, "body=%s", body)
		if writeResp(conn, 200, "X-Server: rawsrv\r\n", sb.String()) != nil {
			return
		}
	}
}

func connectClient(t *testing.T, url string, headers *Header) *Client {
	t.Helper()
	c := New(url, headers)
	if err := c.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// checkGoroutines fails the test if goroutines started during it are still
// running when it ends.
func checkGoroutines(t *testing.T) {
	t.Helper()
	base := runtime.NumGoroutine()
	t.Cleanup(func() {
		deadline := time.Now().Add(3 * time.Second)
		for runtime.NumGoroutine() > base {
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<16)
				n := runtime.Stack(buf, true)
				t.Errorf("goroutine leak: %d running, want <= %d\n%s", runtime.NumGoroutine(), base, buf[:n])
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}

func TestNewErrorsSurfaceOnConnect(t *testing.T) {
	c := New("ftp://example.com", nil)
	if err := c.Connect(); !errors.Is(err, ErrInvalidURL) {
		t.Fatalf("Connect err = %v, want ErrInvalidURL", err)
	}
	if c.IsConnected() {
		t.Fatal("client with invalid URL reports connected")
	}
	if _, err := c.Get("/", nil, nil); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Get err = %v, want ErrNotConnected", err)
	}

	var h Header
	h.Set("connection", "keep-alive")
	c = New("http://127.0.0.1:1", &h)
	if err := c.Connect(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Connect err = %v, want ErrInvalidRequest", err)
	}
	var bad Header
	bad.Set("X-A", "v\r\nInjected: 1")
	c = New("http://127.0.0.1:1", &bad)
	if err := c.Connect(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Connect err = %v, want ErrInvalidRequest", err)
	}
}

func TestClientMethodsRoundTrip(t *testing.T) {
	checkGoroutines(t)
	srv := newRawServer(t, echoHandler)
	var clientHeaders Header
	clientHeaders.Set("x-api-key", "client-key")
	clientHeaders.Set("X-Client", "yes")
	c := connectClient(t, srv.url(), &clientHeaders)

	// Mutating the caller's Header after New must not affect the Client.
	clientHeaders.Set("X-Client", "mutated")
	clientHeaders.Set("X-Late", "1")

	var reqHeaders Header
	reqHeaders.Set("X-API-KEY", "request-key")
	var q Query
	q.Set("symbol", "BTC USDT")
	q.Set("limit", "5")
	q.Set("symbol", "ETH")
	q.Set("signature", "s")

	cases := []struct {
		name string
		call func() (*Response, error)
		want []string
	}{
		{"get", func() (*Response, error) { return c.Get("/v1/get", &reqHeaders, &q) }, []string{
			"GET /v1/get?symbol=ETH&limit=5&signature=s\n", "x-api-key=request-key\n",
			"x-client=yes\n", "content-length=\n", "accept-encoding=gzip\n", "body=",
		}},
		{"delete", func() (*Response, error) { return c.Delete("/v1/del", nil, nil) }, []string{
			"DELETE /v1/del\n", "x-api-key=client-key\n", "content-length=\n",
		}},
		{"post nil body", func() (*Response, error) { return c.Post("/v1/post", nil, nil, nil) }, []string{
			"POST /v1/post\n", "content-length=0\n", "body=",
		}},
		{"post", func() (*Response, error) { return c.Post("/v1/post", []byte(`{"a":1}`), &reqHeaders, nil) }, []string{
			"POST /v1/post\n", "content-length=7\n", "x-api-key=request-key\n", `body={"a":1}`,
		}},
		{"put", func() (*Response, error) { return c.Put("/v1/put", []byte("xyz"), nil, &q) }, []string{
			"PUT /v1/put?symbol=ETH&limit=5&signature=s\n", "content-length=3\n", "body=xyz",
		}},
	}
	for _, tc := range cases {
		resp, err := tc.call()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		body := string(resp.Body)
		for _, w := range tc.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: response %q lacks %q", tc.name, body, w)
			}
		}
		if !strings.Contains(body, "host="+srv.ln.Addr().String()+"\n") {
			t.Errorf("%s: wrong host in %q", tc.name, body)
		}
		if resp.StatusCode != 200 || resp.Header("x-server") != "rawsrv" {
			t.Errorf("%s: status/header = %d/%q", tc.name, resp.StatusCode, resp.Header("x-server"))
		}
		resp.Release()
		resp.Release() // idempotent
	}
	if n := srv.accepts.Load(); n != 1 {
		t.Fatalf("server accepted %d connections, want 1 keep-alive connection", n)
	}
}

func TestClientInvalidRequest(t *testing.T) {
	srv := newRawServer(t, echoHandler)
	c := connectClient(t, srv.url(), nil)
	var h Header
	h.Set("Host", "evil")
	if _, err := c.Get("/", &h, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("err = %v, want ErrInvalidRequest", err)
	}
	if _, err := c.Get("relative", nil, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("err = %v, want ErrInvalidRequest", err)
	}
	if !c.IsConnected() {
		t.Fatal("invalid request ended the session")
	}
}

func TestClientConnectLifecycle(t *testing.T) {
	checkGoroutines(t)
	srv := newRawServer(t, echoHandler)
	c := New(srv.url(), nil)
	if err := c.Close(); err != nil {
		t.Fatalf("Close before Connect = %v", err)
	}
	if _, err := c.Get("/", nil, nil); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Get before Connect err = %v, want ErrNotConnected", err)
	}
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(); !errors.Is(err, ErrAlreadyConnected) {
		t.Fatalf("second Connect err = %v, want ErrAlreadyConnected", err)
	}
	if !c.IsConnected() {
		t.Fatal("IsConnected = false after Connect")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if c.IsConnected() {
		t.Fatal("IsConnected = true after Close")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close = %v", err)
	}
	if _, err := c.Get("/", nil, nil); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("Get after Close err = %v, want ErrNotConnected", err)
	}
	// The Client is reusable after Close.
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get("/again", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Release()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestClientConcurrentConnect(t *testing.T) {
	srv := newRawServer(t, echoHandler)
	c := New(srv.url(), nil)
	t.Cleanup(func() { _ = c.Close() })
	var wg sync.WaitGroup
	var ok, already atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch err := c.Connect(); {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrAlreadyConnected):
				already.Add(1)
			default:
				t.Errorf("Connect: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || already.Load() != 7 {
		t.Fatalf("ok/already = %d/%d, want 1/7", ok.Load(), already.Load())
	}
}

func TestClientFIFONoPipelining(t *testing.T) {
	checkGoroutines(t)
	const n = 32
	release := make(chan struct{})
	var orderMu sync.Mutex
	var order []string
	var pipelined atomic.Bool
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		first := true
		for {
			req, _, err := readReq(br)
			if err != nil {
				return
			}
			if first {
				<-release // hold the first exchange until every caller is queued
				first = false
			}
			// Nothing else may arrive before this response is written.
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
			if _, err := br.Peek(1); err == nil {
				pipelined.Store(true)
			}
			_ = conn.SetReadDeadline(time.Time{})
			orderMu.Lock()
			order = append(order, req.URL.Path)
			orderMu.Unlock()
			if writeResp(conn, 200, "", req.URL.Path) != nil {
				return
			}
		}
	})
	c := connectClient(t, srv.url(), nil)
	s := c.session.Load()

	type out struct {
		path string
		body string
		err  error
	}
	results := make(chan out, n)
	call := func(path string) {
		resp, err := c.Get(path, nil, nil)
		o := out{path: path, err: err}
		if err == nil {
			o.body = string(resp.Body)
			resp.Release()
		}
		results <- o
	}
	go call("/0")
	waitFor(t, "first request in flight", func() bool { return len(s.queueCh) == 0 && len(s.inflightCh) == 1 })
	for i := 1; i < n; i++ {
		go call("/" + strconv.Itoa(i))
		want := i
		waitFor(t, "request queued", func() bool { return len(s.queueCh) == want })
	}
	close(release)
	for i := 0; i < n; i++ {
		o := <-results
		if o.err != nil || o.body != o.path {
			t.Fatalf("%s: err = %v, body = %q", o.path, o.err, o.body)
		}
	}
	orderMu.Lock()
	defer orderMu.Unlock()
	for i, p := range order {
		if p != "/"+strconv.Itoa(i) {
			t.Fatalf("server order = %v, want FIFO", order)
		}
	}
	if pipelined.Load() {
		t.Fatal("client pipelined requests")
	}
	if srv.accepts.Load() != 1 {
		t.Fatalf("accepted %d connections, want 1", srv.accepts.Load())
	}
}

func TestClientIdleDisconnectAndReconnect(t *testing.T) {
	checkGoroutines(t)
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		if _, _, err := readReq(br); err != nil {
			return
		}
		_ = writeResp(conn, 200, "", "once")
		// Returning closes the idle keep-alive connection.
	})
	c := connectClient(t, srv.url(), nil)
	resp, err := c.Get("/", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Release()
	waitFor(t, "idle disconnect detection", func() bool { return !c.IsConnected() })
	if _, err := c.Get("/", nil, nil); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("err = %v, want ErrNotConnected", err)
	}
	if err := c.Connect(); err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	resp, err = c.Get("/", nil, nil)
	if err != nil || string(resp.Body) != "once" {
		t.Fatalf("after reconnect: err = %v", err)
	}
	resp.Release()
	if srv.accepts.Load() != 2 {
		t.Fatalf("accepted %d connections, want 2", srv.accepts.Load())
	}
}

func TestClientConnectionCloseResponse(t *testing.T) {
	checkGoroutines(t)
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		if _, _, err := readReq(br); err != nil {
			return
		}
		_ = writeResp(conn, 503, "Connection: close\r\n", "bye")
		_, _ = io.Copy(io.Discard, br) // keep the socket open until the client closes it
	})
	c := connectClient(t, srv.url(), nil)
	resp, err := c.Get("/", nil, nil)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if c.IsConnected() {
		t.Fatal("IsConnected = true right after a Connection: close response")
	}
	if resp.StatusCode != 503 || string(resp.Body) != "bye" {
		t.Fatalf("status/body = %d/%q", resp.StatusCode, resp.Body)
	}
	resp.Release()
	if _, err := c.Get("/", nil, nil); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("err = %v, want ErrNotConnected", err)
	}
}

func TestClientCloseDelimitedResponse(t *testing.T) {
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		if _, _, err := readReq(br); err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\nstreamed until close")
	})
	c := connectClient(t, srv.url(), nil)
	resp, err := c.Get("/", nil, nil)
	if err != nil || string(resp.Body) != "streamed until close" {
		t.Fatalf("err = %v", err)
	}
	resp.Release()
	if c.IsConnected() {
		t.Fatal("close-delimited response left the session connected")
	}
}

func TestClientGzipResponse(t *testing.T) {
	plain := strings.Repeat(`{"p":"1.0"},`, 500)
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	_, _ = zw.Write([]byte(plain))
	_ = zw.Close()
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		for {
			if _, _, err := readReq(br); err != nil {
				return
			}
			if writeResp(conn, 200, "Content-Encoding: gzip\r\n", zb.String()) != nil {
				return
			}
		}
	})
	c := connectClient(t, srv.url(), nil)
	for i := 0; i < 3; i++ {
		resp, err := c.Get("/", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if string(resp.Body) != plain || resp.Header("Content-Encoding") != "gzip" {
			t.Fatalf("decoded body mismatch (len %d)", len(resp.Body))
		}
		resp.Release()
	}
}

func TestClientProtocolErrorEndsSession(t *testing.T) {
	checkGoroutines(t)
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		if _, _, err := readReq(br); err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\nabc")
		_, _ = io.Copy(io.Discard, br)
	})
	c := connectClient(t, srv.url(), nil)
	if _, err := c.Get("/", nil, nil); !errors.Is(err, ErrProtocol) {
		t.Fatalf("err = %v, want ErrProtocol", err)
	}
	if c.IsConnected() {
		t.Fatal("protocol error left the session connected")
	}
}

func TestClientUnsolicitedBytes(t *testing.T) {
	checkGoroutines(t)
	proceed := make(chan struct{})
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		<-proceed
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		_, _ = io.Copy(io.Discard, br)
	})
	c := New(srv.url(), nil)
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	s := c.session.Load()
	close(proceed)
	<-s.stop
	if !errors.Is(s.err, ErrProtocol) {
		t.Fatalf("teardown cause = %v, want ErrProtocol", s.err)
	}
	if c.IsConnected() {
		t.Fatal("unsolicited bytes left the session connected")
	}
	s.wg.Wait()
}

func TestClientResponseTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the full response timeout")
	}
	checkGoroutines(t)
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		_, _, _ = readReq(br)
		_, _ = io.Copy(io.Discard, br) // never respond
	})
	c := connectClient(t, srv.url(), nil)
	start := time.Now()
	_, err := c.Get("/slow", nil, nil)
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
	if elapsed := time.Since(start); elapsed < defaultResponseTimeout-time.Second || elapsed > defaultResponseTimeout+3*time.Second {
		t.Fatalf("timed out after %v, want about %v", elapsed, defaultResponseTimeout)
	}
	if c.IsConnected() {
		t.Fatal("timeout left the session connected")
	}
}

func TestClientQueueFullAndCloseUnblocks(t *testing.T) {
	checkGoroutines(t)
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		_, _ = io.Copy(io.Discard, br) // read requests but never respond
	})
	c := connectClient(t, srv.url(), nil)
	s := c.session.Load()

	errs := make(chan error, defaultQueueSize+1)
	call := func() {
		resp, err := c.Get("/", nil, nil)
		resp.Release()
		errs <- err
	}
	go call()
	waitFor(t, "first request in flight", func() bool { return len(s.inflightCh) == 1 && len(s.queueCh) == 0 })
	for i := 0; i < defaultQueueSize; i++ {
		go call()
	}
	waitFor(t, "queue to fill", func() bool { return len(s.queueCh) == defaultQueueSize })

	if _, err := c.Get("/", nil, nil); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("err = %v, want ErrQueueFull", err)
	}
	if !c.IsConnected() {
		t.Fatal("queue overflow ended the session")
	}

	if err := c.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	for i := 0; i < defaultQueueSize+1; i++ {
		select {
		case err := <-errs:
			if !errors.Is(err, ErrConnectionClosed) {
				t.Fatalf("call %d err = %v, want ErrConnectionClosed", i, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("call %d still blocked after Close", i)
		}
	}
}

func TestClientServerResetWhileInFlight(t *testing.T) {
	checkGoroutines(t)
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		_, _, _ = readReq(br)
		// Returning closes the connection without a response.
	})
	c := connectClient(t, srv.url(), nil)
	if _, err := c.Get("/", nil, nil); !errors.Is(err, ErrConnectionClosed) {
		t.Fatalf("err = %v, want ErrConnectionClosed", err)
	}
	if c.IsConnected() {
		t.Fatal("server close left the session connected")
	}
}

func TestClientNilReceiver(t *testing.T) {
	var calls []string
	orig := fatalFn
	fatalFn = func(v ...any) { calls = append(calls, fmt.Sprint(v...)) }
	defer func() { fatalFn = orig }()

	var c *Client
	_ = c.Connect()
	_ = c.Close()
	_ = c.IsConnected()
	_, _ = c.Get("/", nil, nil)
	_, _ = c.Delete("/", nil, nil)
	_, _ = c.Post("/", nil, nil, nil)
	_, _ = c.Put("/", nil, nil, nil)
	if len(calls) != 7 {
		t.Fatalf("fatalFn called %d times, want 7: %q", len(calls), calls)
	}
	for _, msg := range calls {
		if !strings.HasPrefix(msg, "rscl: ") || !strings.Contains(msg, "nil *Client") {
			t.Errorf("unexpected fatal message %q", msg)
		}
	}
}

// deadlineConn records active write deadlines across Write, SetDeadline, and
// SetWriteDeadline calls on an underlying net.Conn.
type deadlineConn struct {
	net.Conn
	mu             sync.Mutex
	currentWrite   time.Time
	setCalls       []time.Time
	writeDeadlines []time.Time
}

func (d *deadlineConn) SetDeadline(t time.Time) error {
	d.mu.Lock()
	d.currentWrite = t
	d.setCalls = append(d.setCalls, t)
	d.mu.Unlock()
	return d.Conn.SetDeadline(t)
}

func (d *deadlineConn) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	d.currentWrite = t
	d.setCalls = append(d.setCalls, t)
	d.mu.Unlock()
	return d.Conn.SetWriteDeadline(t)
}

func (d *deadlineConn) Write(p []byte) (int, error) {
	d.mu.Lock()
	d.writeDeadlines = append(d.writeDeadlines, d.currentWrite)
	d.mu.Unlock()
	return d.Conn.Write(p)
}

func (d *deadlineConn) activeWriteDeadline() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.currentWrite
}

func (d *deadlineConn) snapshotWrites() []time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]time.Time, len(d.writeDeadlines))
	copy(out, d.writeDeadlines)
	return out
}

func (d *deadlineConn) resetRecords() {
	d.mu.Lock()
	d.setCalls = nil
	d.writeDeadlines = nil
	d.mu.Unlock()
}

func TestWriteRequestClearsWriteDeadlineAfterFlush(t *testing.T) {
	checkGoroutines(t)
	var dcAtomic atomic.Pointer[deadlineConn]
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		for {
			req, body, err := readReq(br)
			if err != nil {
				return
			}
			// Before sending the response (simulating a slow upstream response),
			// verify the client already disarmed its write deadline after Flush.
			dc := dcAtomic.Load()
			waitFor(t, "write deadline cleared during in-flight wait", func() bool {
				return dc != nil && dc.activeWriteDeadline().IsZero()
			})
			if writeResp(conn, 200, "", req.Method+":"+string(body)) != nil {
				return
			}
		}
	})

	rawConn, err := net.DialTimeout("tcp4", srv.ln.Addr().String(), defaultDialTimeout)
	if err != nil {
		t.Fatal(err)
	}
	dc := &deadlineConn{Conn: rawConn}
	dcAtomic.Store(dc)

	c := New(srv.url(), nil)
	s := newSession(c, dc)
	c.session.Store(s)
	s.start()
	t.Cleanup(func() { _ = c.Close() })

	start := time.Now()
	resp, err := c.Get("/check", nil, nil)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(resp.Body) != "GET:" {
		t.Fatalf("Get body = %q", resp.Body)
	}
	resp.Release()

	if !dc.activeWriteDeadline().IsZero() {
		t.Fatalf("write deadline while idle after Get = %v, want zero", dc.activeWriteDeadline())
	}

	resp, err = c.Post("/check", []byte("hello"), nil, nil)
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	if string(resp.Body) != "POST:hello" {
		t.Fatalf("Post body = %q", resp.Body)
	}
	resp.Release()

	if !dc.activeWriteDeadline().IsZero() {
		t.Fatalf("write deadline while idle after Post = %v, want zero", dc.activeWriteDeadline())
	}
	writes := dc.snapshotWrites()
	if len(writes) < 2 {
		t.Fatalf("recorded %d writes, want >= 2", len(writes))
	}
	for i, dl := range writes {
		if dl.IsZero() || !dl.After(start) {
			t.Fatalf("write[%d] ran under deadline %v, want > %v", i, dl, start)
		}
	}
}

func TestTLS13WriteDeadlineClearedWhileIdle(t *testing.T) {
	checkGoroutines(t)
	cert, pool := testCert(t)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		tc := conn.(*tls.Conn)
		if err := tc.Handshake(); err != nil {
			return
		}
		echoHandler(tc, bufio.NewReader(tc))
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		srvWG.Wait()
	})

	c := New("https://"+ln.Addr().String(), nil)
	c.ep.rootCAs = pool

	rawConn, err := net.DialTimeout("tcp4", c.ep.addr, defaultDialTimeout)
	if err != nil {
		t.Fatal(err)
	}
	dc := &deadlineConn{Conn: rawConn}
	tlsConn, err := handshakeTLS(dc, c.ep, time.Now().Add(defaultDialTimeout))
	if err != nil {
		t.Fatalf("handshakeTLS: %v", err)
	}
	state := tlsConn.(*tls.Conn).ConnectionState()
	if state.Version != tls.VersionTLS13 {
		_ = tlsConn.Close()
		t.Fatalf("negotiated TLS version = %#x, want TLS 1.3 (%#x)", state.Version, tls.VersionTLS13)
	}
	if !dc.activeWriteDeadline().IsZero() {
		_ = tlsConn.Close()
		t.Fatalf("write deadline after handshake = %v, want zero", dc.activeWriteDeadline())
	}
	dc.resetRecords()

	s := newSession(c, tlsConn)
	c.session.Store(s)
	s.start()
	t.Cleanup(func() { _ = c.Close() })

	start := time.Now()
	resp, err := c.Get("/tls13", nil, nil)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	resp.Release()

	if !dc.activeWriteDeadline().IsZero() {
		t.Fatalf("underlying TLS 1.3 socket write deadline while idle = %v, want zero", dc.activeWriteDeadline())
	}
	for i, dl := range dc.snapshotWrites() {
		if dl.IsZero() || !dl.After(start) {
			t.Fatalf("Get write[%d] deadline = %v, want > %v", i, dl, start)
		}
	}

	resp, err = c.Post("/tls13", []byte("followup"), nil, nil)
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	if !strings.Contains(string(resp.Body), "body=followup") {
		t.Fatalf("unexpected Post body %q", resp.Body)
	}
	resp.Release()

	if !dc.activeWriteDeadline().IsZero() {
		t.Fatalf("underlying TLS 1.3 socket write deadline after Post = %v, want zero", dc.activeWriteDeadline())
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// failWriteConn fails every Write with a configured error while delegating
// reads, deadlines, and Close to an underlying net.Conn.
type failWriteConn struct {
	net.Conn
	writeErr error
}

func (f *failWriteConn) Write([]byte) (int, error) {
	return 0, f.writeErr
}

func TestClientWriteErrorAndWriteTimeout(t *testing.T) {
	cases := []struct {
		name     string
		bodySize int
		writeErr error
		wantErr  error
	}{
		{"flush timeout", 16, timeoutError{}, ErrTimeout},
		{"large write timeout", defaultWriteBufferSize + 4096, timeoutError{}, ErrTimeout},
		{"flush broken pipe", 16, io.ErrClosedPipe, ErrConnectionClosed},
		{"large write broken pipe", defaultWriteBufferSize + 4096, io.ErrClosedPipe, ErrConnectionClosed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checkGoroutines(t)
			clientSide, serverSide := net.Pipe()
			t.Cleanup(func() {
				_ = clientSide.Close()
				_ = serverSide.Close()
			})

			c := New("http://127.0.0.1:80", nil)
			s := newSession(c, &failWriteConn{Conn: clientSide, writeErr: tc.writeErr})
			c.session.Store(s)
			s.start()
			t.Cleanup(func() { _ = c.Close() })

			body := bytes.Repeat([]byte("a"), tc.bodySize)
			resp, err := c.Post("/order", body, nil, nil)
			resp.Release()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Post err = %v, want %v", err, tc.wantErr)
			}
			if errors.Is(tc.wantErr, ErrConnectionClosed) && errors.Is(err, ErrTimeout) {
				t.Fatalf("broken-pipe error misclassified as ErrTimeout: %v", err)
			}
			if c.IsConnected() {
				t.Fatal("IsConnected = true after write failure")
			}
			if err := c.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
		})
	}
}

func TestSessionEnqueueStoppedWhileQueueFull(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer func() {
		_ = clientSide.Close()
		_ = serverSide.Close()
	}()
	c := New("http://127.0.0.1:80", nil)
	s := newSession(c, clientSide)
	for i := 0; i < defaultQueueSize; i++ {
		s.queueCh <- newJob("GET", nil)
	}
	close(s.stop)

	if err := s.enqueue(newJob("GET", nil)); !errors.Is(err, ErrConnectionClosed) {
		t.Fatalf("enqueue on full stopped session = %v, want ErrConnectionClosed", err)
	}
}

func TestClientConcurrentLifecycleStress(t *testing.T) {
	checkGoroutines(t)
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		for {
			if _, _, err := readReq(br); err != nil {
				return
			}
			if writeResp(conn, 200, "", "ok") != nil {
				return
			}
		}
	})

	c := New(srv.url(), nil)
	t.Cleanup(func() { _ = c.Close() })

	const lifecycleIters = 120
	const requestWorkers = 6
	const requestsPerWorker = 250

	var wg sync.WaitGroup
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < lifecycleIters; i++ {
				err := c.Connect()
				if err != nil && !errors.Is(err, ErrAlreadyConnected) && !errors.Is(err, ErrConnectionClosed) {
					t.Errorf("Connect: unexpected error %v", err)
					return
				}
				runtime.Gosched()
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < lifecycleIters; i++ {
				if err := c.Close(); err != nil {
					t.Errorf("Close: unexpected error %v", err)
					return
				}
				runtime.Gosched()
			}
		}()
	}

	payload := []byte(`{"qty":"1"}`)
	for w := 0; w < requestWorkers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < requestsPerWorker; i++ {
				_ = c.IsConnected()
				var (
					resp *Response
					err  error
				)
				if (worker+i)%2 == 0 {
					resp, err = c.Get("/ping", nil, nil)
				} else {
					resp, err = c.Post("/ping", payload, nil, nil)
				}
				if err == nil {
					if resp == nil || resp.StatusCode != 200 || string(resp.Body) != "ok" {
						t.Errorf("unexpected response: %+v", resp)
						resp.Release()
						return
					}
					resp.Release()
					continue
				}
				resp.Release() // nil-safe Release under contention
				if !errors.Is(err, ErrNotConnected) &&
					!errors.Is(err, ErrConnectionClosed) &&
					!errors.Is(err, ErrQueueFull) {
					t.Errorf("request: unexpected error %v", err)
					return
				}
			}
		}(w)
	}

	wg.Wait()
	if err := c.Close(); err != nil {
		t.Fatalf("final Close: %v", err)
	}
	if c.IsConnected() {
		t.Fatal("IsConnected = true after final Close")
	}

	// Verify the Client remains reusable after concurrent contention.
	if err := c.Connect(); err != nil {
		t.Fatalf("post-stress Connect: %v", err)
	}
	resp, err := c.Get("/healthy", nil, nil)
	if err != nil {
		t.Fatalf("post-stress Get: %v", err)
	}
	if string(resp.Body) != "ok" {
		t.Fatalf("post-stress body = %q, want ok", resp.Body)
	}
	resp.Release()
	if err := c.Close(); err != nil {
		t.Fatalf("post-stress Close: %v", err)
	}
}

// zeroWindowConn wraps a net.Conn and, once blackhole is enabled, stalls
// every Write until Close is called or the write deadline expires.
type zeroWindowConn struct {
	net.Conn
	blackhole   atomic.Bool
	inWrite     atomic.Bool
	closeOnce   sync.Once
	closedCh    chan struct{}
	mu          sync.Mutex
	writeExpire time.Time
	deadlineSig chan struct{}
}

func newZeroWindowConn(raw net.Conn) *zeroWindowConn {
	return &zeroWindowConn{
		Conn:        raw,
		closedCh:    make(chan struct{}),
		deadlineSig: make(chan struct{}, 1),
	}
}

func (z *zeroWindowConn) setWriteExpire(t time.Time) {
	z.mu.Lock()
	z.writeExpire = t
	z.mu.Unlock()
	select {
	case z.deadlineSig <- struct{}{}:
	default:
	}
}

func (z *zeroWindowConn) SetDeadline(t time.Time) error {
	z.setWriteExpire(t)
	return z.Conn.SetDeadline(t)
}

func (z *zeroWindowConn) SetWriteDeadline(t time.Time) error {
	z.setWriteExpire(t)
	return z.Conn.SetWriteDeadline(t)
}

func (z *zeroWindowConn) Write(p []byte) (int, error) {
	if !z.blackhole.Load() {
		return z.Conn.Write(p)
	}
	z.inWrite.Store(true)
	defer z.inWrite.Store(false)
	for {
		select {
		case <-z.closedCh:
			return 0, net.ErrClosed
		default:
		}
		z.mu.Lock()
		dl := z.writeExpire
		z.mu.Unlock()
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(d)
			select {
			case <-z.closedCh:
				timer.Stop()
				return 0, net.ErrClosed
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			case <-z.deadlineSig:
				timer.Stop()
			}
			continue
		}
		select {
		case <-z.closedCh:
			return 0, net.ErrClosed
		case <-z.deadlineSig:
		}
	}
}

func (z *zeroWindowConn) Close() error {
	z.closeOnce.Do(func() { close(z.closedCh) })
	return z.Conn.Close()
}

func startTLS13EchoServer(t *testing.T) (addr string, pool *x509.CertPool) {
	t.Helper()
	cert, certPool := testCert(t)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = closeTransport(c) }()
				tc := c.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				echoHandler(tc, bufio.NewReader(tc))
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String(), certPool
}

func TestTLS13CloseOnZeroWindowBlackholeFastAndClean(t *testing.T) {
	addr, pool := startTLS13EchoServer(t)

	newBlackholeTLSClient := func(t *testing.T) (*Client, *zeroWindowConn, net.Conn) {
		t.Helper()
		c := New("https://"+addr, nil)
		c.ep.rootCAs = pool
		rawConn, err := net.DialTimeout("tcp4", c.ep.addr, defaultDialTimeout)
		if err != nil {
			t.Fatal(err)
		}
		zw := newZeroWindowConn(rawConn)
		tlsConn, err := handshakeTLS(zw, c.ep, time.Now().Add(defaultDialTimeout))
		if err != nil {
			t.Fatalf("handshakeTLS: %v", err)
		}
		if v := tlsConn.(*tls.Conn).ConnectionState().Version; v != tls.VersionTLS13 {
			_ = closeTransport(tlsConn)
			t.Fatalf("TLS version = %#x, want TLS 1.3", v)
		}
		s := newSession(c, tlsConn)
		c.lastSession = s
		c.session.Store(s)
		s.start()
		t.Cleanup(func() { _ = c.Close() })
		return c, zw, tlsConn
	}

	t.Run("idle_after_disarmed_write_deadline", func(t *testing.T) {
		checkGoroutines(t)
		c, zw, _ := newBlackholeTLSClient(t)
		resp, err := c.Get("/warm", nil, nil)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		resp.Release()

		zw.blackhole.Store(true)
		start := time.Now()
		err = c.Close()
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Close returned spurious error: %v", err)
		}
		if elapsed >= 100*time.Millisecond {
			t.Fatalf("Close stalled for %v on zero-window TLS peer, want < 100ms", elapsed)
		}
		if c.IsConnected() {
			t.Fatal("IsConnected = true after Close")
		}
	})

	t.Run("active_blocked_tls_write", func(t *testing.T) {
		checkGoroutines(t)
		c, zw, _ := newBlackholeTLSClient(t)
		zw.blackhole.Store(true)

		postErr := make(chan error, 1)
		go func() {
			resp, err := c.Post("/stalled", bytes.Repeat([]byte("a"), 64*1024), nil, nil)
			resp.Release()
			postErr <- err
		}()
		waitFor(t, "writeLoop blocked in zero-window Write", zw.inWrite.Load)

		start := time.Now()
		err := c.Close()
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
		if elapsed >= 100*time.Millisecond {
			t.Fatalf("Close stalled for %v during active Write, want < 100ms", elapsed)
		}
		select {
		case perr := <-postErr:
			if !errors.Is(perr, ErrConnectionClosed) {
				t.Fatalf("Post err = %v, want ErrConnectionClosed", perr)
			}
		case <-time.After(time.Second):
			t.Fatal("Post remained blocked after Close")
		}
	})

	t.Run("read_timeout_teardown_skips_close_notify_stall", func(t *testing.T) {
		checkGoroutines(t)
		c, zw, tlsConn := newBlackholeTLSClient(t)
		s := c.session.Load()
		zw.blackhole.Store(true)

		start := time.Now()
		if err := tlsConn.SetReadDeadline(start.Add(25 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		select {
		case <-s.stop:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("readLoop timeout teardown stalled in closeNotify")
		}
		s.wg.Wait()
		elapsed := time.Since(start)
		if elapsed >= 250*time.Millisecond {
			t.Fatalf("timeout teardown took %v, want < 250ms", elapsed)
		}
		if !errors.Is(s.err, ErrTimeout) {
			t.Fatalf("teardown cause = %v, want ErrTimeout", s.err)
		}
		if err := c.Close(); err != nil {
			t.Fatalf("Close after timeout teardown = %v", err)
		}
	})
}

func TestCloseAbortsInFlightConnectFast(t *testing.T) {
	t.Run("stalled_tls_handshake", func(t *testing.T) {
		checkGoroutines(t)
		cert, pool := testCert(t)
		ln := listenTCP(t, "tcp4", "127.0.0.1:0")
		var serveTLS atomic.Bool
		stalledAccepted := make(chan struct{}, 1)
		releaseStalled := make(chan struct{})
		var srvWG sync.WaitGroup
		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			for {
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				srvWG.Add(1)
				go func(conn net.Conn) {
					defer srvWG.Done()
					defer func() { _ = closeTransport(conn) }()
					if !serveTLS.Load() {
						select {
						case stalledAccepted <- struct{}{}:
						default:
						}
						<-releaseStalled
						return
					}
					tc := tls.Server(conn, &tls.Config{
						Certificates: []tls.Certificate{cert},
						NextProtos:   []string{"http/1.1"},
						MinVersion:   tls.VersionTLS13,
					})
					if err := tc.Handshake(); err != nil {
						return
					}
					echoHandler(tc, bufio.NewReader(tc))
				}(raw)
			}
		}()
		t.Cleanup(func() {
			close(releaseStalled)
			_ = ln.Close()
			srvWG.Wait()
		})

		c := New("https://"+ln.Addr().String(), nil)
		c.ep.rootCAs = pool
		t.Cleanup(func() { _ = c.Close() })

		connectErr := make(chan error, 1)
		go func() {
			connectErr <- c.Connect()
		}()
		<-stalledAccepted
		time.Sleep(10 * time.Millisecond)

		start := time.Now()
		closeErr := c.Close()
		elapsed := time.Since(start)
		if closeErr != nil {
			t.Fatalf("Close: %v", closeErr)
		}
		if elapsed >= 100*time.Millisecond {
			t.Fatalf("Close blocked for %v during stalled TLS handshake, want < 100ms", elapsed)
		}
		select {
		case err := <-connectErr:
			if !errors.Is(err, ErrConnectionClosed) {
				t.Fatalf("aborted Connect err = %v, want ErrConnectionClosed", err)
			}
		case <-time.After(100 * time.Millisecond):
			t.Fatal("Connect did not return promptly after Close")
		}
		if c.IsConnected() {
			t.Fatal("IsConnected = true after aborted Connect")
		}

		// Immediate subsequent Connect to a healthy TLS server must succeed.
		serveTLS.Store(true)
		if err := c.Connect(); err != nil {
			t.Fatalf("subsequent Connect: %v", err)
		}
		resp, err := c.Get("/healthy", nil, nil)
		if err != nil {
			t.Fatalf("Get after reconnect: %v", err)
		}
		if !strings.Contains(string(resp.Body), "GET /healthy\n") {
			t.Fatalf("unexpected body %q", resp.Body)
		}
		resp.Release()
		if err := c.Close(); err != nil {
			t.Fatalf("final Close: %v", err)
		}
	})

	t.Run("stalled_tcp_dial", func(t *testing.T) {
		checkGoroutines(t)
		srv := newRawServer(t, echoHandler)
		_, port, err := net.SplitHostPort(srv.ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}

		// Exercise defaultDialNet's net.Dialer Cancel path directly.
		preCanceled := make(chan struct{})
		close(preCanceled)
		if conn, derr := defaultDialNet("tcp4", srv.ln.Addr().String(), time.Now().Add(time.Second), preCanceled); derr == nil {
			_ = conn.Close()
			t.Fatal("defaultDialNet with closed abort channel unexpectedly succeeded")
		}

		var stallDial atomic.Bool
		stallDial.Store(true)
		var dialCalls atomic.Int32
		dialStarted := make(chan struct{}, 1)

		// Use localhost (domain name) to also verify tcp6 fallback is skipped on abort.
		c := New("http://localhost:"+port, nil)
		c.ep.dialNet = func(network, addr string, deadline time.Time, abort <-chan struct{}) (net.Conn, error) {
			if !stallDial.Load() {
				return defaultDialNet(network, addr, deadline, abort)
			}
			dialCalls.Add(1)
			select {
			case dialStarted <- struct{}{}:
			default:
			}
			timer := time.NewTimer(time.Until(deadline))
			defer timer.Stop()
			select {
			case <-abort:
				return nil, errors.New("operation was canceled")
			case <-timer.C:
				return nil, os.ErrDeadlineExceeded
			}
		}
		t.Cleanup(func() { _ = c.Close() })

		connectErr := make(chan error, 1)
		go func() {
			connectErr <- c.Connect()
		}()
		<-dialStarted

		start := time.Now()
		closeErr := c.Close()
		elapsed := time.Since(start)
		if closeErr != nil {
			t.Fatalf("Close: %v", closeErr)
		}
		if elapsed >= 100*time.Millisecond {
			t.Fatalf("Close blocked for %v during stalled TCP dial, want < 100ms", elapsed)
		}
		select {
		case err := <-connectErr:
			if !errors.Is(err, ErrConnectionClosed) {
				t.Fatalf("aborted Connect err = %v, want ErrConnectionClosed", err)
			}
		case <-time.After(100 * time.Millisecond):
			t.Fatal("Connect did not return promptly after Close")
		}
		if got := dialCalls.Load(); got != 1 {
			t.Fatalf("dialNet called %d times, want 1 (tcp6 fallback must be skipped on abort)", got)
		}
		if c.IsConnected() {
			t.Fatal("IsConnected = true after aborted TCP Connect")
		}

		stallDial.Store(false)
		if err := c.Connect(); err != nil {
			t.Fatalf("subsequent Connect: %v", err)
		}
		resp, err := c.Get("/after-abort", nil, nil)
		if err != nil {
			t.Fatalf("Get after reconnect: %v", err)
		}
		resp.Release()
		if err := c.Close(); err != nil {
			t.Fatalf("final Close: %v", err)
		}
	})
}
