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
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pequin/rscl/internal/rstest"
)

// expectFatal runs fn and reports whether it hit a programmer error.
func expectFatal(t *testing.T, fn func()) (msg string) {
	t.Helper()
	old := fatal
	defer func() { fatal = old }()
	type fatalErr struct{ msg string }
	fatal = func(format string, args ...any) { panic(fatalErr{fmt.Sprintf(format, args...)}) }
	defer func() {
		if r := recover(); r != nil {
			f, ok := r.(fatalErr)
			if !ok {
				panic(r)
			}
			msg = f.msg
		}
	}()
	fn()
	t.Fatal("no programmer error")
	return ""
}

// connect creates a client for url and connects it; the session is aborted
// at cleanup.
func connect(t *testing.T, url string, opts ...Option) *Client {
	t.Helper()
	c := New(url, opts...)
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Abort(); c.Wait() })
	return c
}

func is(t *testing.T, err error, targets ...error) {
	t.Helper()
	for _, target := range targets {
		if !errors.Is(err, target) {
			t.Fatalf("err = %v, want %v", err, target)
		}
	}
}

func TestGet(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		w.Header().Set("X-Mbx-Used-Weight-1m", "7")
		w.Header().Add("X-Multi", "a")
		w.Header().Add("X-Multi", "b")
		w.WriteHeader(http.StatusTeapot)
		io.WriteString(w, "body")
	}))
	defer srv.Close()
	c := connect(t, srv.URL, Header("X-Api", "k"))
	resp, err := c.Get("/api/v3/depth", new(Query).Set("symbol", "BTCUSDT").Set("q", "a b&c"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Release()
	if resp.Status != http.StatusTeapot || string(resp.Body) != "body" {
		t.Fatalf("response %d %q", resp.Status, resp.Body)
	}
	if v, ok := resp.Header("x-mbx-used-weight-1M"); !ok || v != "7" {
		t.Fatalf("weight header %q %v", v, ok)
	}
	if v, _ := resp.Header("X-Multi"); v != "a" {
		t.Fatalf("repeated header gives %q, want the first", v)
	}
	if _, ok := resp.Header("Missing"); ok {
		t.Fatal("missing header found")
	}
	if got.URL.RawQuery != "symbol=BTCUSDT&q=a+b%26c" || got.Header.Get("X-Api") != "k" || got.UserAgent() != "rscl" {
		t.Fatalf("server got query %q, header %v", got.URL.RawQuery, got.Header)
	}
}

func TestMethodsAndHeaders(t *testing.T) {
	type seen struct {
		method, body, agent, trace string
	}
	ch := make(chan seen, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- seen{r.Method, string(b), r.UserAgent(), r.Header.Get("X-Trace")}
	}))
	defer srv.Close()
	c := connect(t, srv.URL, Header("User-Agent", "exmd").Set("X-Trace", "client"))
	calls := []func() (*Response, error){
		func() (*Response, error) { return c.Post("/o", nil, []byte(`{"a":1}`)) },
		func() (*Response, error) { return c.Put("/o", nil, nil) },
		func() (*Response, error) { return c.Delete("/o", nil) },
		func() (*Response, error) {
			return c.Do(&Request{Method: "GET", Path: "/o", Header: Header("x-trace", "request")})
		},
	}
	want := []seen{{"POST", `{"a":1}`, "exmd", "client"}, {"PUT", "", "exmd", "client"}, {"DELETE", "", "exmd", "client"}, {"GET", "", "exmd", "request"}}
	for i, call := range calls {
		resp, err := call()
		if err != nil {
			t.Fatal(err)
		}
		resp.Release()
		if got := <-ch; got != want[i] {
			t.Fatalf("server saw %+v, want %+v", got, want[i])
		}
	}
}

func TestGzip(t *testing.T) {
	body := strings.Repeat(`{"symbol":"BTCUSDT"},`, 10000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "gzip" {
			t.Errorf("Accept-Encoding %q", r.Header.Get("Accept-Encoding"))
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		io.WriteString(zw, body)
		zw.Close()
	}))
	defer srv.Close()
	c := connect(t, srv.URL)
	for range 3 {
		resp, err := c.Get("/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if string(resp.Body) != body {
			t.Fatalf("decoded %d bytes, want %d", len(resp.Body), len(body))
		}
		resp.Release()
	}
}

func TestResponseLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gzip" {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			zw.Write(make([]byte, 2000))
			zw.Close()
			return
		}
		w.Write(make([]byte, 1001))
	}))
	defer srv.Close()
	for _, path := range []string{"/plain", "/gzip"} {
		c := connect(t, srv.URL, ResponseLimit(1000))
		_, err := c.Get(path, nil)
		is(t, err, ErrResponseTooLarge)
		is(t, c.Wait(), ErrResponseTooLarge)
	}
}

func TestConcurrentRequestsInOrder(t *testing.T) {
	var mu sync.Mutex
	var order []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		order = append(order, r.URL.Query().Get("n"))
		mu.Unlock()
		io.WriteString(w, r.URL.Query().Get("n"))
	}))
	defer srv.Close()
	c := connect(t, srv.URL)
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			n := fmt.Sprint(i)
			resp, err := c.Get("/", new(Query).Set("n", n))
			if err != nil {
				t.Error(err)
				return
			}
			if string(resp.Body) != n {
				t.Errorf("request %s got %q", n, resp.Body)
			}
			resp.Release()
		})
	}
	wg.Wait()
	if len(order) != 100 || c.Pending() != 0 {
		t.Fatalf("%d requests served, %d pending", len(order), c.Pending())
	}
}

func TestInvalidRequest(t *testing.T) {
	c := New("http://127.0.0.1:1")
	bad := []*Request{
		{Method: "HEAD", Path: "/"},
		{Method: "GET", Path: "noslash"},
		{Method: "GET", Path: "/a?b"},
		{Method: "GET", Path: "/a b"},
		{Method: "GET", Path: "/", Body: []byte("x")},
		{Method: "GET", Path: "/", Query: new(Query).Set("", "x")},
		{Method: "GET", Path: "/", Timeout: -time.Second},
	}
	for _, r := range bad {
		_, err := c.Do(r)
		is(t, err, ErrInvalidRequest)
		if strings.Contains(err.Error(), "http1") {
			t.Errorf("internal package in the message: %v", err)
		}
	}
	// A valid request without a session.
	_, err := c.Get("/", nil)
	is(t, err, ErrNotConnected)
}

func TestProgrammerErrors(t *testing.T) {
	for _, url := range []string{
		"", "ws://h", "http://", "http://h/path", "http://h?q", "http://h#f", "http://u:p@h",
		"http://h:0", "http://h:70000", "http://h:", "http://h :1", "https://h\n",
	} {
		expectFatal(t, func() { New(url) })
	}
	for _, url := range []string{"http://h", "https://h/", "https://h:8443", "http://[::1]:80"} {
		New(url)
	}
	expectFatal(t, func() { New("http://h", nil) })
	expectFatal(t, func() { New("http://h", (*Headers)(nil)) })
	// An invalid header fails at once, wherever the Headers will go.
	for _, f := range []func(){
		func() { Header("Content-Length", "1") },
		func() { Header("Host", "evil") },
		func() { Header("A", "1").Set("B", " padded") },
		func() { Header("Bad Name", "x") },
		func() { Header("X-A", "a\r\nInjected: 1") },
		func() { new(Headers).Set("", "x") },
	} {
		if msg := expectFatal(t, f); strings.Contains(msg, "http1") {
			t.Errorf("internal package in the message: %s", msg)
		}
	}
	expectFatal(t, func() { HandshakeTimeout(0) })
	expectFatal(t, func() { RequestTimeout(-1) })
	expectFatal(t, func() { ResponseLimit(0) })
	expectFatal(t, func() { RequestQueue(0) })
	expectFatal(t, func() { (*Query)(nil).Set("a", "b") })
	expectFatal(t, func() { (*Headers)(nil).Set("a", "b") })

	c := New("http://h")
	expectFatal(t, func() { c.Do(nil) })
	copied := &Client{self: c} // what a copy looks like
	expectFatal(t, func() { copied.IsConnected() })
	expectFatal(t, func() { (*Client)(nil).Wait() })
	expectFatal(t, func() { new(Client).Connect() })

	r := getResponse()
	r.Release()
	expectFatal(t, func() { r.Release() })
}

func TestHeadersSet(t *testing.T) {
	h := Header("x-a", "1").Set("X-B", "2").Set("X-A", "3")
	if len(h.fields) != 2 || h.fields[0] != (http1Field("X-A", "3")) || h.fields[1] != (http1Field("X-B", "2")) {
		t.Fatalf("fields %v", h.fields)
	}
	var zero Headers
	zero.Set("X-C", "4")
	if len(zero.fields) != 1 {
		t.Fatal("zero Headers does not work")
	}
	q := new(Query).Set("b", "1").Set("a", "2").Set("b", "3")
	if len(q.fields) != 2 || q.fields[0] != (http1Field("b", "3")) {
		t.Fatalf("query %v", q.fields)
	}
}

const ok = rstest.OK

func TestServerClosesIdle(t *testing.T) {
	url := server(t, func(c *rstest.Conn) {
		c.ReadRequest()
		c.Reply(ok)
	})
	c := connect(t, url)
	resp, err := c.Get("/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Release()
	if err := c.Wait(); err != ErrServerClosed {
		t.Fatalf("Wait = %v, want ErrServerClosed", err)
	}
	if c.IsConnected() {
		t.Fatal("still connected")
	}
	_, err = c.Get("/", nil)
	is(t, err, ErrNotConnected)
}

func TestConnectionClose(t *testing.T) {
	release := make(chan struct{})
	url := server(t, func(c *rstest.Conn) {
		c.ReadRequest()
		<-release
		c.Reply("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
		c.Drain()
	})
	c := connect(t, url)
	first := make(chan error, 1)
	go func() {
		resp, err := c.Get("/", nil)
		if err == nil && string(resp.Body) != "ok" {
			err = fmt.Errorf("body %q", resp.Body)
		}
		first <- err
	}()
	waitPending(t, c, 1)
	second := make(chan error, 1)
	go func() { _, err := c.Get("/", nil); second <- err }()
	waitPending(t, c, 2)
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	is(t, <-second, ErrNotSent, ErrServerClosed)
	if err := c.Wait(); err != ErrServerClosed {
		t.Fatalf("Wait = %v", err)
	}
}

func waitPending(t *testing.T, c *Client, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); c.Pending() != n; {
		if time.Now().After(deadline) {
			t.Fatalf("pending %d, want %d", c.Pending(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestTimeoutInQueue(t *testing.T) {
	release := make(chan struct{})
	url := server(t, func(c *rstest.Conn) {
		for c.Next() {
			<-release
			c.Reply(ok)
		}
	})
	c := connect(t, url)
	first := make(chan error, 1)
	go func() { _, err := c.Get("/", nil); first <- err }()
	waitPending(t, c, 1)
	start := time.Now()
	_, err := c.Do(&Request{Method: "GET", Path: "/", Timeout: 50 * time.Millisecond})
	is(t, err, ErrTimeout, ErrNotSent)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("timed out after %v", d)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	// The session goes on.
	if resp, err := c.Get("/", nil); err != nil {
		t.Fatal(err)
	} else {
		resp.Release()
	}
	if c.Pending() != 0 || !c.IsConnected() {
		t.Fatalf("pending %d, connected %v", c.Pending(), c.IsConnected())
	}
}

func TestTimeoutInFlight(t *testing.T) {
	url := server(t, func(c *rstest.Conn) {
		c.ReadRequest()
		c.Drain() // never answers
	})
	c := connect(t, url)
	queued := make(chan error, 1)
	go func() {
		waitPending(t, c, 1)
		_, err := c.Get("/", nil)
		queued <- err
	}()
	_, err := c.Do(&Request{Method: "GET", Path: "/", Timeout: 100 * time.Millisecond})
	is(t, err, ErrTimeout, ErrConnectionLost)
	if errors.Is(err, ErrNotSent) {
		t.Fatal("a sent request reported as not sent")
	}
	is(t, c.Wait(), ErrTimeout)
	is(t, <-queued, ErrNotSent, ErrTimeout)
}

func TestAbort(t *testing.T) {
	url := server(t, func(c *rstest.Conn) {
		c.ReadRequest()
		c.Drain()
	})
	c := connect(t, url)
	inflight := make(chan error, 1)
	go func() { _, err := c.Get("/", nil); inflight <- err }()
	waitPending(t, c, 1)
	queued := make(chan error, 1)
	go func() { _, err := c.Get("/", nil); queued <- err }()
	waitPending(t, c, 2)
	time.Sleep(20 * time.Millisecond) // let the first request leave
	if err := c.Abort(); err != nil {
		t.Fatal(err)
	}
	is(t, <-inflight, ErrConnectionLost, ErrClosed)
	is(t, <-queued, ErrNotSent, ErrClosed)
	if err := c.Wait(); err != ErrClosed {
		t.Fatalf("Wait = %v", err)
	}
	is(t, c.Abort(), ErrNotConnected)
	is(t, c.Disconnect(), ErrNotConnected)
}

func TestDisconnectDrains(t *testing.T) {
	release := make(chan struct{})
	url := server(t, func(c *rstest.Conn) {
		for c.Next() {
			<-release
			c.Reply(ok)
		}
	})
	c := connect(t, url)
	results := make(chan error, 3)
	for i := range 3 {
		go func() { _, err := c.Get("/", nil); results <- err }()
		waitPending(t, c, i+1)
	}
	disconnected := make(chan error, 1)
	go func() { disconnected <- c.Disconnect() }()
	for c.IsConnected() {
		time.Sleep(time.Millisecond)
	}
	_, err := c.Get("/", nil)
	is(t, err, ErrNotConnected)
	// D13: Connect during closing waits for the end, then connects.
	reconnected := make(chan error, 1)
	go func() { reconnected <- c.Connect() }()
	time.Sleep(20 * time.Millisecond)
	select {
	case err := <-reconnected:
		t.Fatalf("Connect returned %v during closing", err)
	default:
	}
	close(release)
	for range 3 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if err := <-disconnected; err != nil {
		t.Fatalf("Disconnect = %v", err)
	}
	if err := <-reconnected; err != nil {
		t.Fatalf("Connect after closing = %v", err)
	}
}

func TestReconnect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	c := New(srv.URL)
	is(t, c.Wait(), ErrNotConnected)
	for range 3 {
		if err := c.Connect(); err != nil {
			t.Fatal(err)
		}
		is(t, c.Connect(), ErrAlreadyConnected)
		if !c.IsConnected() || c.Info().LocalAddr == nil || c.Info().TLS != nil {
			t.Fatalf("info %+v", c.Info())
		}
		resp, err := c.Get("/", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Release()
		if err := c.Disconnect(); err != nil {
			t.Fatal(err)
		}
		if err := c.Wait(); err != ErrClosed {
			t.Fatalf("Wait = %v", err)
		}
		if c.Info() != (Info{}) {
			t.Fatal("info after the session")
		}
	}
}

func TestTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.Host)
	}))
	defer srv.Close()
	c := connect(t, srv.URL, TLSConfig(srv.Client().Transport.(*http.Transport).TLSClientConfig))
	resp, err := c.Get("/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Body) != strings.TrimPrefix(srv.URL, "https://") {
		t.Fatalf("Host %q", resp.Body)
	}
	if st := c.Info().TLS; st == nil || st.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("TLS state %+v", st)
	}
	if err := c.Disconnect(); err != nil {
		t.Fatal(err)
	}
}

func TestConnectErrors(t *testing.T) {
	c := New("http://127.0.0.1:1")
	if err := c.Connect(); err == nil {
		t.Fatal("connected to a closed port")
	}
	is(t, c.Wait(), ErrNotConnected)

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	c = New("https://"+ln.Addr().String(), HandshakeTimeout(50*time.Millisecond))
	is(t, c.Connect(), ErrTimeout)

	c = New("https://" + ln.Addr().String())
	res := make(chan error, 1)
	go func() { res <- c.Connect() }()
	time.Sleep(50 * time.Millisecond)
	is(t, c.Wait(), ErrNotConnected)
	_, err := c.Get("/", nil)
	is(t, err, ErrNotConnected)
	is(t, c.Connect(), ErrAlreadyConnected)
	if err := c.Abort(); err != nil {
		t.Fatal(err)
	}
	is(t, <-res, ErrAborted)
}

func TestProtocolError(t *testing.T) {
	url := server(t, func(c *rstest.Conn) {
		c.ReadRequest()
		c.Reply("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n")
		c.Drain()
	})
	c := connect(t, url)
	_, err := c.Get("/", nil)
	is(t, err, ErrProtocol)
	if strings.Count(err.Error(), "protocol") != 1 {
		t.Errorf("message %q", err)
	}
	is(t, c.Wait(), ErrProtocol)
}

func TestUnsolicitedBytes(t *testing.T) {
	url := server(t, func(c *rstest.Conn) {
		c.Reply(ok)
		c.Drain()
	})
	c := connect(t, url)
	is(t, c.Wait(), ErrProtocol)
}

func TestQueueFull(t *testing.T) {
	url := server(t, func(c *rstest.Conn) {
		c.ReadRequest()
		c.Drain()
	})
	c := connect(t, url, RequestQueue(2))
	for i := range 2 {
		go c.Get("/", nil)
		waitPending(t, c, i+1)
	}
	_, err := c.Get("/", nil)
	is(t, err, ErrQueueFull)
}

func TestBodyCopied(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	defer srv.Close()
	c := connect(t, srv.URL)
	body := []byte("original")
	resp, err := c.Post("/", nil, body)
	if err != nil {
		t.Fatal(err)
	}
	resp.Release()
	copy(body, "mutated!")
	if s := <-got; s != "original" {
		t.Fatalf("server got %q", s)
	}
}

func TestOptions(t *testing.T) {
	t.Run("RequestTimeout", func(t *testing.T) {
		c := connect(t, server(t, func(c *rstest.Conn) { c.ReadRequest(); c.Drain() }), RequestTimeout(50*time.Millisecond))
		_, err := c.Get("/", nil)
		is(t, err, ErrTimeout, ErrConnectionLost)
	})
	t.Run("headers of several options merge, the later wins", func(t *testing.T) {
		got := make(chan *rstest.Request, 1)
		c := connect(t, server(t, func(c *rstest.Conn) {
			r, _ := c.ReadRequest()
			got <- r
			c.Reply(ok)
			c.Drain()
		}), Header("X-A", "1").Set("X-B", "2"), Header("x-a", "3"))
		get(t, c)
		r := <-got
		if r.Header.Values("X-A")[0] != "3" || len(r.Header.Values("X-A")) != 1 || r.Header.Get("X-B") != "2" {
			t.Fatalf("headers %v", r.Header)
		}
	})
	t.Run("Proxy", func(t *testing.T) {
		target := server(t, func(c *rstest.Conn) { c.Serve(ok) })
		var connects atomic.Int32
		proxy := rstest.NewServer(t, func(c *rstest.Conn) {
			r, err := c.ReadRequest()
			if err != nil || r.Method != http.MethodConnect {
				return
			}
			connects.Add(1)
			up, err := net.Dial("tcp", r.Host)
			if err != nil {
				return
			}
			defer up.Close()
			c.Reply("HTTP/1.1 200 Connection established\r\n\r\n")
			go func() { io.Copy(up, c); up.Close() }()
			io.Copy(c, up)
		})
		proxyURL, _ := url.Parse(proxy.URL)
		c := connect(t, target, Proxy(http.ProxyURL(proxyURL)))
		get(t, c)
		if connects.Load() != 1 {
			t.Fatalf("%d CONNECT requests", connects.Load())
		}
	})
}
