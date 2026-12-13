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
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// referenceServer is an independent net/http server used to verify
// interoperability over HTTP and HTTPS.
type referenceServer struct {
	*httptest.Server
	accepts atomic.Int32
}

func newReferenceServer(t *testing.T, useTLS bool, handler http.Handler) *referenceServer {
	t.Helper()
	rs := &referenceServer{Server: httptest.NewUnstartedServer(handler)}
	rs.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			rs.accepts.Add(1)
		}
	}
	if useTLS {
		rs.EnableHTTP2 = false
		rs.StartTLS()
	} else {
		rs.Start()
	}
	t.Cleanup(rs.Close)
	return rs
}

// client returns a connected Client trusting the server certificate.
func (rs *referenceServer) client(t *testing.T, headers *Header) *Client {
	t.Helper()
	c := New(rs.URL, headers)
	if rs.TLS != nil {
		pool := x509.NewCertPool()
		pool.AddCert(rs.Certificate())
		c.ep.rootCAs = pool
	}
	if err := c.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// echo describes the received request in the response body.
func echo(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Echo-Id", r.Header.Get("X-Id"))
	//nolint:gosec // plain-text echo to the test client; no browser is involved
	_, _ = fmt.Fprintf(w, "%s %s|%s|%s", r.Method, r.URL.RequestURI(), r.Header.Get("X-Id"), body)
}

func forEachScheme(t *testing.T, fn func(t *testing.T, useTLS bool)) {
	for _, useTLS := range []bool{false, true} {
		name := "http"
		if useTLS {
			name = "https"
		}
		t.Run(name, func(t *testing.T) { fn(t, useTLS) })
	}
}

// call issues method on c with an identifying header and returns the body.
func call(c *Client, method, id string) (string, error) {
	var h Header
	h.Set("x-id", id)
	path := "/" + strings.ToLower(method) + "/" + id
	var (
		resp *Response
		err  error
	)
	switch method {
	case "GET":
		resp, err = c.Get(path, &h, nil)
	case "DELETE":
		resp, err = c.Delete(path, &h, nil)
	case "POST":
		resp, err = c.Post(path, []byte("p"+id), &h, nil)
	case "PUT":
		resp, err = c.Put(path, []byte("u"+id), &h, nil)
	}
	if err != nil {
		return "", err
	}
	defer resp.Release()
	if resp.StatusCode != http.StatusOK || resp.Header("x-echo-id") != id {
		return "", fmt.Errorf("unexpected response %d for %s", resp.StatusCode, id)
	}
	return string(resp.Body), nil
}

func wantEcho(method, id string) string {
	path := "/" + strings.ToLower(method) + "/" + id
	switch method {
	case "POST":
		return method + " " + path + "|" + id + "|p" + id
	case "PUT":
		return method + " " + path + "|" + id + "|u" + id
	}
	return method + " " + path + "|" + id + "|"
}

var methods = [...]string{"GET", "DELETE", "POST", "PUT"}

func TestIntegrationConcurrentBurst(t *testing.T) {
	forEachScheme(t, func(t *testing.T, useTLS bool) {
		checkGoroutines(t)
		rs := newReferenceServer(t, useTLS, http.HandlerFunc(echo))
		c := rs.client(t, nil)

		const workers, perWorker = 32, 25
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := 0; i < perWorker; i++ {
					method := methods[(w+i)%len(methods)]
					id := strconv.Itoa(w) + "-" + strconv.Itoa(i)
					got, err := call(c, method, id)
					if err != nil {
						t.Errorf("%s %s: %v", method, id, err)
						return
					}
					if want := wantEcho(method, id); got != want {
						t.Errorf("got %q, want %q", got, want)
						return
					}
				}
			}(w)
		}
		wg.Wait()
		if n := rs.accepts.Load(); n != 1 {
			t.Fatalf("server accepted %d connections, want 1", n)
		}
	})
}

func TestIntegrationFIFOMixedMethods(t *testing.T) {
	forEachScheme(t, func(t *testing.T, useTLS bool) {
		checkGoroutines(t)
		release := make(chan struct{})
		var mu sync.Mutex
		var order []string
		var first atomic.Bool
		rs := newReferenceServer(t, useTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if first.CompareAndSwap(false, true) {
				<-release
			}
			mu.Lock()
			order = append(order, r.Header.Get("X-Id"))
			mu.Unlock()
			echo(w, r)
		}))
		c := rs.client(t, nil)
		s := c.session.Load()

		const n = 24
		errs := make(chan error, n)
		start := func(i int) {
			method := methods[i%len(methods)]
			id := strconv.Itoa(i)
			go func() {
				got, err := call(c, method, id)
				if err == nil && got != wantEcho(method, id) {
					err = fmt.Errorf("got %q", got)
				}
				errs <- err
			}()
		}
		start(0)
		waitFor(t, "first request in flight", func() bool { return len(s.inflightCh) == 1 && len(s.queueCh) == 0 })
		for i := 1; i < n; i++ {
			start(i)
			want := i
			waitFor(t, "request queued", func() bool { return len(s.queueCh) == want })
		}
		close(release)
		for i := 0; i < n; i++ {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		for i, id := range order {
			if id != strconv.Itoa(i) {
				t.Fatalf("server order %v is not FIFO", order)
			}
		}
		if rs.accepts.Load() != 1 {
			t.Fatalf("server accepted %d connections, want 1", rs.accepts.Load())
		}
	})
}

func TestIntegrationHeadersAndQuery(t *testing.T) {
	forEachScheme(t, func(t *testing.T, useTLS bool) {
		rs := newReferenceServer(t, useTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-RateLimit-Remaining", "99")
			//nolint:gosec // plain-text echo to the test client; no browser is involved
			_, _ = fmt.Fprintf(w, "query=%s\nkey=%s\nagent=%q\nclient=%s\nhost=%s",
				r.URL.RawQuery, strings.Join(r.Header.Values("X-Api-Key"), ","),
				r.Header.Values("User-Agent"), r.Header.Get("X-Client"), r.Host)
		}))
		var ch Header
		ch.Set("  x-api-key ", " client ")
		ch.Set("X-CLIENT", "one")
		ch.Set("x-client", "two") // silently replaces
		c := rs.client(t, &ch)

		var rh Header
		rh.Set("X-API-KEY", "request")
		var q Query
		q.Set("symbol", "BTC/USDT")
		q.Set("recvWindow", "5000")
		q.Set("timestamp", "1")
		q.Set("symbol", "ETH USDT") // replaced in place
		q.Set("signature", "f00d")

		resp, err := c.Get("/api/v3/order", &rh, &q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Release()
		u := strings.TrimPrefix(rs.URL, "https://")
		u = strings.TrimPrefix(u, "http://")
		want := "query=symbol=ETH+USDT&recvWindow=5000&timestamp=1&signature=f00d\n" +
			"key=request\nagent=[]\nclient=two\nhost=" + u
		if string(resp.Body) != want {
			t.Fatalf("got\n%s\nwant\n%s", resp.Body, want)
		}
		for _, name := range []string{"x-ratelimit-remaining", "X-RATELIMIT-REMAINING", "X-Ratelimit-Remaining"} {
			if got := resp.Header(name); got != "99" {
				t.Errorf("Header(%q) = %q", name, got)
			}
		}
	})
}

// snapshot builds a large JSON document resembling an order book snapshot.
func snapshot(t testing.TB, levels int) []byte {
	t.Helper()
	type book struct {
		LastUpdateID int64       `json:"lastUpdateId"`
		Bids         [][2]string `json:"bids"`
		Asks         [][2]string `json:"asks"`
	}
	b := book{LastUpdateID: 1}
	for i := 0; i < levels; i++ {
		b.Bids = append(b.Bids, [2]string{strconv.Itoa(40000 - i), "1.25000000"})
		b.Asks = append(b.Asks, [2]string{strconv.Itoa(40001 + i), "0.75000000"})
	}
	out, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestIntegrationLargeGzipSnapshot(t *testing.T) {
	plain := snapshot(t, 50000) // several MiB of JSON
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	if _, err := zw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	compressed := zb.Bytes()
	forEachScheme(t, func(t *testing.T, useTLS bool) {
		checkGoroutines(t)
		rs := newReferenceServer(t, useTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Accept-Encoding") != "gzip" {
				http.Error(w, "gzip not advertised", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/plain" {
				_, _ = w.Write(plain)
				return
			}
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(compressed)
		}))
		c := rs.client(t, nil)
		for _, path := range []string{"/gzip", "/plain", "/gzip"} {
			resp, err := c.Get(path, nil, nil)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			if !bytes.Equal(resp.Body, plain) {
				t.Fatalf("%s: body mismatch (len %d, want %d)", path, len(resp.Body), len(plain))
			}
			resp.Release()
			resp.Release() // duplicate release is a no-op
		}
		if !c.IsConnected() || rs.accepts.Load() != 1 {
			t.Fatalf("connected/accepts = %v/%d", c.IsConnected(), rs.accepts.Load())
		}
	})
}

func TestIntegrationChunkedWithTrailers(t *testing.T) {
	forEachScheme(t, func(t *testing.T, useTLS bool) {
		rs := newReferenceServer(t, useTLS, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Trailer", "X-Checksum")
			fl, _ := w.(http.Flusher)
			for i := 0; i < 5; i++ {
				_, _ = fmt.Fprintf(w, "chunk-%d;", i)
				if fl != nil {
					fl.Flush()
				}
			}
			w.Header().Set("X-Checksum", "deadbeef")
		}))
		c := rs.client(t, nil)
		for i := 0; i < 3; i++ {
			resp, err := c.Get("/stream", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if string(resp.Body) != "chunk-0;chunk-1;chunk-2;chunk-3;chunk-4;" {
				t.Fatalf("body = %q", resp.Body)
			}
			if !strings.EqualFold(resp.Header("Transfer-Encoding"), "chunked") {
				t.Fatalf("Transfer-Encoding = %q", resp.Header("Transfer-Encoding"))
			}
			resp.Release()
		}
		if rs.accepts.Load() != 1 {
			t.Fatalf("accepts = %d, want 1", rs.accepts.Load())
		}
	})
}

func TestIntegrationNon2xxKeepsConnectionHot(t *testing.T) {
	forEachScheme(t, func(t *testing.T, useTLS bool) {
		rs := newReferenceServer(t, useTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			code, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(code)
			_, _ = fmt.Fprintf(w, `{"code":%d}`, code)
		}))
		c := rs.client(t, nil)
		for _, code := range []int{400, 404, 429, 500, 200} {
			resp, err := c.Get("/"+strconv.Itoa(code), nil, nil)
			if err != nil {
				t.Fatalf("%d: err = %v", code, err)
			}
			if resp.StatusCode != code || string(resp.Body) != fmt.Sprintf(`{"code":%d}`, code) || resp.Header("retry-after") != "1" {
				t.Fatalf("%d: got %d %q", code, resp.StatusCode, resp.Body)
			}
			resp.Release()
		}
		if !c.IsConnected() || rs.accepts.Load() != 1 {
			t.Fatalf("connected/accepts = %v/%d", c.IsConnected(), rs.accepts.Load())
		}
	})
}

func TestIntegrationServerConnectionCloseAndReconnect(t *testing.T) {
	forEachScheme(t, func(t *testing.T, useTLS bool) {
		checkGoroutines(t)
		rs := newReferenceServer(t, useTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/close" {
				w.Header().Set("Connection", "close")
			}
			_, _ = io.WriteString(w, r.URL.Path) //nolint:gosec // plain-text echo to the test client
		}))
		c := rs.client(t, nil)
		resp, err := c.Get("/close", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if c.IsConnected() {
			t.Fatal("IsConnected = true right after Connection: close")
		}
		if string(resp.Body) != "/close" {
			t.Fatalf("body = %q", resp.Body)
		}
		resp.Release()
		if err := c.Connect(); err != nil {
			t.Fatalf("reconnect: %v", err)
		}
		resp, err = c.Get("/next", nil, nil)
		if err != nil || string(resp.Body) != "/next" {
			t.Fatalf("after reconnect err = %v", err)
		}
		resp.Release()
		if rs.accepts.Load() != 2 {
			t.Fatalf("accepts = %d, want 2", rs.accepts.Load())
		}
	})
}

func TestIntegrationIdleServerDropAndReconnect(t *testing.T) {
	forEachScheme(t, func(t *testing.T, useTLS bool) {
		checkGoroutines(t)
		rs := newReferenceServer(t, useTLS, http.HandlerFunc(echo))
		c := rs.client(t, nil)
		if _, err := call(c, "GET", "a"); err != nil {
			t.Fatal(err)
		}
		rs.CloseClientConnections()
		waitFor(t, "idle drop detection", func() bool { return !c.IsConnected() })
		if _, err := c.Get("/", nil, nil); !errors.Is(err, ErrNotConnected) {
			t.Fatalf("err = %v, want ErrNotConnected", err)
		}
		if err := c.Connect(); err != nil {
			t.Fatalf("reconnect: %v", err)
		}
		if got, err := call(c, "PUT", "b"); err != nil || got != wantEcho("PUT", "b") {
			t.Fatalf("after reconnect: %q, %v", got, err)
		}
	})
}

func TestIntegrationMidFlightReset(t *testing.T) {
	checkGoroutines(t)
	var n atomic.Int32
	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		for {
			if _, _, err := readReq(br); err != nil {
				return
			}
			if n.Add(1) == 1 {
				// Abort the first exchange with a TCP reset.
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
				return
			}
			if writeResp(conn, 200, "", "ok") != nil {
				return
			}
		}
	})
	c := connectClient(t, srv.url(), nil)
	_, err := c.Post("/order", []byte("{}"), nil, nil)
	if !errors.Is(err, ErrConnectionClosed) {
		t.Fatalf("err = %v, want ErrConnectionClosed", err)
	}
	if c.IsConnected() {
		t.Fatal("reset left the session connected")
	}
	if err := c.Connect(); err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	resp, err := c.Get("/", nil, nil)
	if err != nil || string(resp.Body) != "ok" {
		t.Fatalf("after reconnect err = %v", err)
	}
	resp.Release()
}

// keepAliveServer answers every request with the same small JSON body.
func keepAliveServer(t testing.TB, extra, body string) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n%sContent-Length: %d\r\n\r\n%s", extra, len(body), body)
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
			go func() {
				defer wg.Done()
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				for {
					if _, _, err := readReq(br); err != nil {
						return
					}
					if _, err := io.WriteString(conn, raw); err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return "http://" + ln.Addr().String()
}

func TestIntegrationResponseBufferReuse(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops items at random under the race detector")
	}
	body := strings.Repeat("x", 4096)
	c := New(keepAliveServer(t, "", body), nil)
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	reused := 0
	var prev *byte
	for i := 0; i < 50; i++ {
		resp, err := c.Get("/", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if string(resp.Body) != body {
			t.Fatal("body mismatch")
		}
		if &resp.Body[0] == prev {
			reused++
		}
		prev = &resp.Body[0]
		resp.Release()
		resp.Release()
	}
	if reused == 0 {
		t.Fatal("response body buffers were never reused after Release")
	}
}

func TestIntegrationLargeBodyNotRetainedByPool(t *testing.T) {
	big := strings.Repeat("y", defaultMaxPooledBodyCap+1)
	c := New(keepAliveServer(t, "", big), nil)
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	resp, err := c.Get("/", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Body) != len(big) {
		t.Fatalf("len = %d", len(resp.Body))
	}
	resp.Release()
	if resp.Body != nil {
		t.Fatal("oversized body retained after Release")
	}
}

func TestChaosAndBufferEvictionSoak(t *testing.T) {
	checkGoroutines(t)
	smallPlain := []byte(`{"symbol":"BTCUSDT","bid":"95000.10","ask":"95000.20","ts":1700000000000}`)
	mediumPlain := snapshot(t, 350)
	mediumGzip := gzipBytes(t, mediumPlain)
	spikePlain := bytes.Repeat([]byte(`{"px":"100.00","sz":"1.00"},`), (defaultMaxPooledBodyCap+131072)/28+1)
	spikeGzip := gzipBytes(t, spikePlain)

	writeRaw := func(conn net.Conn, extra string, body []byte) error {
		if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n%sContent-Length: %d\r\n\r\n", extra, len(body)); err != nil {
			return err
		}
		_, err := conn.Write(body)
		return err
	}

	srv := newRawServer(t, func(conn net.Conn, br *bufio.Reader) {
		for {
			req, _, err := readReq(br)
			if err != nil {
				return
			}
			_ = req.Body.Close()
			switch req.URL.Path {
			case "/gz":
				if writeRaw(conn, "Content-Encoding: gzip\r\n", mediumGzip) != nil {
					return
				}
			case "/spike-plain":
				if writeRaw(conn, "", spikePlain) != nil {
					return
				}
			case "/spike-gz":
				if writeRaw(conn, "Content-Encoding: gzip\r\n", spikeGzip) != nil {
					return
				}
			case "/close":
				if writeRaw(conn, "Connection: close\r\n", smallPlain) != nil {
					return
				}
				return
			default:
				if writeRaw(conn, "", smallPlain) != nil {
					return
				}
			}
		}
	})

	c := New(srv.url(), nil)
	if err := c.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	totalRequests := 2400
	if testing.Short() {
		totalRequests = 600
	}

	runStep := func(i int) {
		path := "/small"
		wantLen := len(smallPlain)
		switch {
		case i > 0 && i%120 == 0:
			path = "/close"
		case i%97 == 0:
			path = "/spike-plain"
			wantLen = len(spikePlain)
		case i%89 == 0:
			path = "/spike-gz"
			wantLen = len(spikePlain)
		case i%3 == 0:
			path = "/gz"
			wantLen = len(mediumPlain)
		}
		resp, err := c.Get(path, nil, nil)
		if err != nil {
			t.Fatalf("step %d (%s): %v", i, path, err)
		}
		if len(resp.Body) != wantLen {
			resp.Release()
			t.Fatalf("step %d (%s): len(Body) = %d, want %d", i, path, len(resp.Body), wantLen)
		}
		// Periodically omit Release() to verify GC reclaims unreferenced
		// pooled buffers cleanly without memory leaks.
		if i%37 != 0 {
			resp.Release()
		}
		if path == "/close" {
			if c.IsConnected() {
				t.Fatalf("step %d: still connected after Connection: close", i)
			}
			if err := c.Connect(); err != nil {
				t.Fatalf("step %d reconnect: %v", i, err)
			}
		}
	}

	const warmup = 150
	for i := 0; i < warmup; i++ {
		runStep(i)
	}
	runtime.GC()
	runtime.GC()
	var warmMem runtime.MemStats
	runtime.ReadMemStats(&warmMem)

	for i := warmup; i < totalRequests; i++ {
		runStep(i)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	runtime.GC()
	runtime.GC()
	var endMem runtime.MemStats
	runtime.ReadMemStats(&endMem)
	if endMem.HeapAlloc > warmMem.HeapAlloc+8<<20 {
		t.Fatalf("post-soak HeapAlloc grew excessively: warm=%d end=%d", warmMem.HeapAlloc, endMem.HeapAlloc)
	}
}

func BenchmarkClientGet(b *testing.B) {
	c := New(keepAliveServer(b, "", `{"symbol":"BTCUSDT","price":"42000.00"}`), nil)
	if err := c.Connect(); err != nil {
		b.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var q Query
	q.Set("symbol", "BTCUSDT")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := c.Get("/api/v3/ticker/price", nil, &q)
		if err != nil {
			b.Fatal(err)
		}
		resp.Release()
	}
}

func BenchmarkClientGetGzip(b *testing.B) {
	plain := snapshot(b, 500)
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	_, _ = zw.Write(plain)
	_ = zw.Close()
	c := New(keepAliveServer(b, "Content-Encoding: gzip\r\n", zb.String()), nil)
	if err := c.Connect(); err != nil {
		b.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := c.Get("/api/v3/depth", nil, nil)
		if err != nil {
			b.Fatal(err)
		}
		resp.Release()
	}
}

func TestRepositoryPurity(t *testing.T) {
	root := os.DirFS(".")
	entries, err := fs.ReadDir(root, ".")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Stat(root, "go.sum"); err == nil {
		t.Error("go.sum must not exist in a zero-dependency module")
	}

	requiredFiles := map[string]bool{
		".gitignore": false,
		"LICENSE":    false,
		"README.md":  false,
		"go.mod":     false,
	}
	files := make(map[string][]byte, len(entries))
	fset := token.NewFileSet()
	prodGoFiles := 0

	for _, e := range entries {
		name := e.Name()
		if name == ".git" {
			continue
		}
		if e.IsDir() {
			t.Errorf("unexpected directory %q", name)
			continue
		}
		_, isRequired := requiredFiles[name]
		isGo := isValidGoFilename(name)
		if !isRequired && !isGo {
			t.Errorf("unexpected file %q", name)
			continue
		}
		if isRequired {
			requiredFiles[name] = true
		}

		data, err := fs.ReadFile(root, name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = data
		verifyFileFormat(t, name, data)

		if isGo {
			verifyLicenseHeader(t, name, data)
		}
		if isGo && !strings.HasSuffix(name, "_test.go") {
			prodGoFiles++
			verifyProductionAST(t, fset, name, data)
		}
	}

	for name, seen := range requiredFiles {
		if !seen {
			t.Errorf("required file %q is missing", name)
		}
	}
	if prodGoFiles == 0 {
		t.Error("no production .go files found")
	}

	if data, ok := files[".gitignore"]; ok {
		verifyGitignore(t, string(data))
	}
	if data, ok := files["go.mod"]; ok {
		verifyGoMod(t, string(data))
	}
	if data, ok := files["LICENSE"]; ok {
		verifyLicense(t, string(data))
	}
}

func isValidGoFilename(name string) bool {
	if filepath.Ext(name) != ".go" || len(name) <= len(".go") {
		return false
	}
	base := name[:len(name)-len(".go")]
	for i := 0; i < len(base); i++ {
		c := base[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func verifyFileFormat(t *testing.T, name string, data []byte) {
	t.Helper()
	if !utf8.Valid(data) {
		t.Errorf("%s is not valid UTF-8", name)
	}
	if bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) {
		t.Errorf("%s contains a UTF-8 BOM", name)
	}
	if bytes.IndexByte(data, '\r') >= 0 {
		t.Errorf("%s contains CR (\\r) bytes; expected LF line endings", name)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		t.Errorf("%s must end with a trailing newline", name)
	} else if len(data) >= 2 && data[len(data)-2] == '\n' {
		t.Errorf("%s ends with multiple trailing newlines", name)
	}
}

func verifyGitignore(t *testing.T, content string) {
	t.Helper()
	lines := strings.Split(content, "\n")
	patterns := make(map[string]bool, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		patterns[trimmed] = true
	}

	required := []string{
		"*.exe", "*.test", "*.out", "coverage.txt", "bin/", "dist/", "vendor/",
		"go.work", "go.work.sum",
		".DS_Store", "Thumbs.db", "desktop.ini", ".vscode/", ".idea/", "*.swp", "*.swo",
		".env", ".env.*", "*.pem", "*.key",
		"AGENTS.md", "ARCHITECTURE.md", "CLAUDE.md", "GEMINI.md", ".agents/", ".cursor*", ".windsurf/",
	}
	for _, pat := range required {
		if !patterns[pat] {
			t.Errorf(".gitignore is missing required pattern %q", pat)
		}
	}
}

func verifyGoMod(t *testing.T, content string) {
	t.Helper()
	if strings.Contains(content, "../") || strings.Contains(content, `..\`) {
		t.Error("go.mod must not contain parent relative paths")
	}

	var sawModule, sawGo bool
	for _, raw := range strings.Split(content, "\n") {
		line := raw
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "module":
			if sawModule || len(fields) != 2 || fields[1] != "github.com/pequin/rscl" {
				t.Errorf("unexpected module directive %q", raw)
			}
			sawModule = true
		case "go":
			if sawGo || len(fields) != 2 {
				t.Errorf("unexpected go directive %q", raw)
			}
			sawGo = true
		default:
			t.Errorf("go.mod must not contain %q directive", fields[0])
		}
	}
	if !sawModule {
		t.Error("go.mod is missing module github.com/pequin/rscl")
	}
	if !sawGo {
		t.Error("go.mod is missing go version directive")
	}
}

func verifyLicense(t *testing.T, content string) {
	t.Helper()
	required := []string{
		"Apache License",
		"Version 2.0, January 2004",
		"http://www.apache.org/licenses/",
		"Copyright 2026 Vasiliy Vdovin",
	}
	for _, sub := range required {
		if !strings.Contains(content, sub) {
			t.Errorf("LICENSE is missing %q", sub)
		}
	}
}

func verifyLicenseHeader(t *testing.T, name string, data []byte) {
	t.Helper()
	const wantHeader = "// Copyright 2026 Vasiliy Vdovin\n" +
		"//\n" +
		"// Licensed under the Apache License, Version 2.0 (the \"License\");\n" +
		"// you may not use this file except in compliance with the License.\n" +
		"// You may obtain a copy of the License at\n" +
		"//\n" +
		"//     http://www.apache.org/licenses/LICENSE-2.0\n" +
		"//\n" +
		"// Unless required by applicable law or agreed to in writing, software\n" +
		"// distributed under the License is distributed on an \"AS IS\" BASIS,\n" +
		"// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.\n" +
		"// See the License for the specific language governing permissions and\n" +
		"// limitations under the License.\n\n"
	if !bytes.HasPrefix(data, []byte(wantHeader)) {
		t.Errorf("%s is missing the standard 13-line Apache 2.0 header", name)
	}
}

func verifyProductionAST(t *testing.T, fset *token.FileSet, name string, data []byte) {
	t.Helper()
	f, err := parser.ParseFile(fset, name, data, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	if f.Name.Name != "rscl" {
		t.Errorf("%s declares package %q, want rscl", name, f.Name.Name)
	}
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatalf("%s: unquote import %s: %v", name, imp.Path.Value, err)
		}
		if path == "net/http" || strings.HasPrefix(path, "net/http/") {
			t.Errorf("%s imports forbidden package %s", name, path)
		}
		if strings.HasPrefix(path, ".") {
			t.Errorf("%s uses relative import %s", name, path)
		}
		if strings.Contains(strings.SplitN(path, "/", 2)[0], ".") {
			t.Errorf("%s imports external package %s", name, path)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		fun := call.Fun
		for {
			paren, ok := fun.(*ast.ParenExpr)
			if !ok {
				break
			}
			fun = paren.X
		}
		if ident, ok := fun.(*ast.Ident); ok && ident.Name == "panic" {
			t.Errorf("%s:%d calls panic", name, fset.Position(call.Pos()).Line)
		}
		return true
	})
}

// Ensure the reference servers really speak HTTP/1.1 with keep-alive so the
// interoperability tests exercise connection reuse.
func TestIntegrationReferenceServerProtocol(t *testing.T) {
	forEachScheme(t, func(t *testing.T, useTLS bool) {
		rs := newReferenceServer(t, useTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, r.Proto) //nolint:gosec // plain-text echo to the test client
		}))
		c := rs.client(t, nil)
		for i := 0; i < 3; i++ {
			resp, err := c.Get("/", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if string(resp.Body) != "HTTP/1.1" {
				t.Fatalf("proto = %q", resp.Body)
			}
			resp.Release()
			time.Sleep(time.Millisecond)
		}
		if rs.accepts.Load() != 1 {
			t.Fatalf("accepts = %d, want 1", rs.accepts.Load())
		}
	})
}
