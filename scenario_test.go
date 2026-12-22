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
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pequin/rscl/internal/rstest"
)

// reply answers one request with raw, then either closes the connection or
// reads until the client closes it.
func reply(raw string, closeAfter bool) func(*rstest.Conn) {
	return func(c *rstest.Conn) {
		if _, err := c.ReadRequest(); err != nil {
			return
		}
		c.Reply(raw)
		if !closeAfter {
			c.Drain()
		}
	}
}

func gzipped(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

// The catalog of response bodies (rscl_testing.md §5): what the request
// gets and how the session goes on.
func TestScenarioBodies(t *testing.T) {
	z := gzipped("compressed body")
	tests := []struct {
		name       string
		raw        string
		closeAfter bool
		status     int
		body       string
		wait       error // nil: the session stays open
	}{
		{"content-length", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false, 200, "hello", nil},
		{"chunked with extensions and trailers", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\nX-Trailer: t\r\n\r\n", false, 200, "abcde", nil},
		{"until close", "HTTP/1.1 200 OK\r\n\r\nuntil close", true, 200, "until close", ErrServerClosed},
		{"empty", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false, 200, "", nil},
		{"204", "HTTP/1.1 204 No Content\r\n\r\n", false, 204, "", nil},
		{"304 with a length", "HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n", false, 304, "", nil},
		{"100 and 103 first", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n" + ok, false, 200, "ok", nil},
		{"HTTP/1.0", "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", false, 200, "ok", ErrServerClosed},
		{"HTTP/1.0 until close", "HTTP/1.0 200 OK\r\n\r\nold", true, 200, "old", ErrServerClosed},
		{"keep-alive explicit", "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok", false, 200, "ok", nil},
		{"gzip", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: " + itoa(len(z)) + "\r\n\r\n" + z, false, 200, "compressed body", nil},
		{"gzip chunked", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk(z) + "0\r\n\r\n", false, 200, "compressed body", nil},
		{"identity encoding", "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 2\r\n\r\nok", false, 200, "ok", nil},
		{"error status", "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3\r\nContent-Length: 0\r\n\r\n", false, 429, "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := connect(t, server(t, reply(tt.raw, tt.closeAfter)))
			resp, err := c.Get("/", nil)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != tt.status || string(resp.Body) != tt.body {
				t.Fatalf("got %d %q, want %d %q", resp.Status, resp.Body, tt.status, tt.body)
			}
			resp.Release()
			if tt.wait == nil {
				if !c.IsConnected() {
					t.Fatalf("session ended: %v", c.Wait())
				}
				return
			}
			if err := c.Wait(); err != tt.wait {
				t.Fatalf("Wait = %v, want %v", err, tt.wait)
			}
		})
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func chunk(s string) string {
	const hex = "0123456789abcdef"
	n, h := len(s), ""
	for ; n > 0; n /= 16 {
		h = string(hex[n%16]) + h
	}
	return h + "\r\n" + s + "\r\n"
}

// Responses that violate HTTP/1.1 end the session with ErrProtocol; the
// request gets it too.
func TestScenarioProtocolViolations(t *testing.T) {
	tests := []struct{ name, raw string }{
		{"101", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n"},
		{"length and chunked", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"},
		{"two lengths", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok!"},
		{"gzip, chunked", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"},
		{"unknown content-encoding", "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 2\r\n\r\nok"},
		{"corrupt gzip", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\njunk"},
		{"bad status", "HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n"},
		{"HTTP/2 status line", "HTTP/2 200\r\nContent-Length: 0\r\n\r\n"},
		{"obs-fold", "HTTP/1.1 200 OK\r\nX-A: a\r\n b\r\nContent-Length: 0\r\n\r\n"},
		{"bare LF", "HTTP/1.1 200 OK\nContent-Length: 0\n\n"},
		{"bad chunk size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"},
		{"not HTTP", "SSH-2.0-OpenSSH_9.6\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := connect(t, server(t, reply(tt.raw, false)))
			_, err := c.Get("/", nil)
			is(t, err, ErrProtocol)
			is(t, c.Wait(), ErrProtocol)
		})
	}
}

// Bytes beyond the response are a violation the request does not see.
func TestScenarioExtraBytes(t *testing.T) {
	for name, raw := range map[string]string{
		"204 with a body":            "HTTP/1.1 204 No Content\r\n\r\njunk",
		"two responses to a request": ok + ok,
		"bytes past content-length":  "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok!",
	} {
		t.Run(name, func(t *testing.T) {
			c := connect(t, server(t, reply(raw, false)))
			resp, err := c.Get("/", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp.Release()
			is(t, c.Wait(), ErrProtocol)
		})
	}
}

func TestScenarioTooLarge(t *testing.T) {
	huge := "HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("a", 70<<10) + "\r\nContent-Length: 0\r\n\r\n"
	bomb := gzipped(strings.Repeat("0", 1<<20))
	tests := []struct{ name, raw string }{
		{"header over 64 KiB", huge},
		{"length over the limit", "HTTP/1.1 200 OK\r\nContent-Length: 4097\r\n\r\n"},
		{"chunked over the limit", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk(strings.Repeat("x", 4097)) + "0\r\n\r\n"},
		{"gzip bomb", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: " + itoa(len(bomb)) + "\r\n\r\n" + bomb},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := connect(t, server(t, reply(tt.raw, false)), ResponseLimit(4096))
			_, err := c.Get("/", nil)
			is(t, err, ErrResponseTooLarge)
			is(t, c.Wait(), ErrResponseTooLarge)
		})
	}
}

// The connection breaks during a request: the request was sent, so the
// outcome is ErrConnectionLost, never ErrNotSent.
func TestScenarioBrokenDuringRequest(t *testing.T) {
	tests := []struct {
		name   string
		script func(*rstest.Conn)
	}{
		{"FIN before the response", func(c *rstest.Conn) { c.CloseWrite() }},
		{"RST before the response", func(c *rstest.Conn) { c.Reset() }},
		{"FIN in the header", func(c *rstest.Conn) { c.Reply("HTTP/1.1 200 OK\r\nContent-Le"); c.CloseWrite() }},
		{"RST in the body", func(c *rstest.Conn) {
			c.Reply("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
			time.Sleep(20 * time.Millisecond)
			c.Reset()
		}},
		{"FIN in a chunk", func(c *rstest.Conn) {
			c.Reply("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab")
			c.CloseWrite()
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := connect(t, server(t, func(c *rstest.Conn) {
				if _, err := c.ReadRequest(); err == nil {
					tt.script(c)
					c.Drain()
				}
			}))
			_, err := c.Get("/", nil)
			is(t, err, ErrConnectionLost)
			if errors.Is(err, ErrNotSent) {
				t.Fatalf("a sent request reported as not sent: %v", err)
			}
			is(t, c.Wait(), ErrConnectionLost)
		})
	}
}

// The server closes the connection between requests: a normal end.
func TestScenarioClosedWhileIdle(t *testing.T) {
	t.Run("RST", func(t *testing.T) {
		c := connect(t, server(t, func(c *rstest.Conn) {
			c.Serve1()
			time.Sleep(20 * time.Millisecond)
			c.Reset()
		}))
		get(t, c)
		err := c.Wait()
		is(t, err, ErrServerClosed, syscall.ECONNRESET)
	})
	t.Run("TLS", func(t *testing.T) {
		leakcheck(t)
		srv, cfg := rstest.NewTLSServer(t, func(c *rstest.Conn) { c.Serve1() })
		c := connect(t, srv.URL, TLSConfig(cfg))
		get(t, c)
		if err := c.Wait(); err != ErrServerClosed {
			t.Fatalf("Wait = %v", err)
		}
	})
}

// get sends a GET that must succeed.
func get(t *testing.T, c *Client) {
	t.Helper()
	resp, err := c.Get("/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Release()
}

func TestScenarioDeadlines(t *testing.T) {
	timed := func(d time.Duration) *Request { return &Request{Method: "GET", Path: "/", Timeout: d} }
	t.Run("slow header within the deadline", func(t *testing.T) {
		c := connect(t, server(t, func(c *rstest.Conn) {
			c.ReadRequest()
			c.ReplySlowly(ok, 4, 5*time.Millisecond)
			c.Drain()
		}))
		resp, err := c.Do(timed(5 * time.Second))
		if err != nil {
			t.Fatal(err)
		}
		resp.Release()
	})
	for name, script := range map[string]func(*rstest.Conn){
		"slow header": func(c *rstest.Conn) { c.ReplySlowly(ok, 1, 40*time.Millisecond) },
		"slow body": func(c *rstest.Conn) {
			c.Reply("HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n")
			c.ReplySlowly(strings.Repeat("x", 20), 1, 40*time.Millisecond)
		},
	} {
		t.Run(name+" past the deadline", func(t *testing.T) {
			c := connect(t, server(t, func(c *rstest.Conn) {
				c.ReadRequest()
				script(c)
				c.Drain()
			}))
			start := time.Now()
			_, err := c.Do(timed(150 * time.Millisecond))
			is(t, err, ErrTimeout, ErrConnectionLost)
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("outcome after %v", d)
			}
			is(t, c.Wait(), ErrTimeout)
		})
	}
	t.Run("response at the deadline", func(t *testing.T) {
		const d = 50 * time.Millisecond
		for range 20 {
			c := connect(t, server(t, func(c *rstest.Conn) {
				c.ReadRequest()
				time.Sleep(d)
				c.Reply(ok)
				c.Drain()
			}))
			resp, err := c.Do(timed(d))
			switch {
			case err == nil:
				resp.Release()
				if !c.IsConnected() {
					t.Fatalf("success, but the session ended: %v", c.Wait())
				}
			case errors.Is(err, ErrTimeout) && errors.Is(err, ErrConnectionLost):
				is(t, c.Wait(), ErrTimeout)
			default:
				t.Fatalf("err = %v", err)
			}
			c.Abort()
		}
	})
}

// failingConn fails Write after allow bytes.
type failingConn struct {
	net.Conn
	allow int
}

var errInjected = errors.New("injected write error")

func (f *failingConn) Write(p []byte) (int, error) {
	if len(p) <= f.allow {
		f.allow -= len(p)
		return f.Conn.Write(p)
	}
	n, _ := f.Conn.Write(p[:f.allow])
	f.allow = 0
	return n, errInjected
}

func failAfter(allow int) Option {
	return NetDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &failingConn{Conn: conn, allow: allow}, nil
	})
}

// A write that fails before any byte left: ErrNotSent is true; the server
// received nothing. After some bytes left: ErrConnectionLost.
func TestScenarioWriteErrors(t *testing.T) {
	for _, tt := range []struct {
		allow   int
		notSent bool
	}{{0, true}, {10, false}} {
		leakcheck(t)
		srv := rstest.NewServer(t, func(c *rstest.Conn) { c.Drain() })
		c := connect(t, srv.URL, failAfter(tt.allow))
		_, err := c.Get("/", nil)
		is(t, err, errInjected)
		if tt.notSent {
			is(t, err, ErrNotSent)
		} else {
			is(t, err, ErrConnectionLost)
			if errors.Is(err, ErrNotSent) {
				t.Fatalf("partly sent, reported as not sent: %v", err)
			}
		}
		is(t, c.Wait(), ErrConnectionLost, errInjected)
		c.Abort()
		for deadline := time.Now().Add(5 * time.Second); len(srv.Conns()) == 0 || len(srv.Conns()[0].Received()) != tt.allow; {
			if time.Now().After(deadline) {
				t.Fatalf("server received %q, want %d bytes", srv.Conns()[0].Received(), tt.allow)
			}
			time.Sleep(time.Millisecond)
		}
	}
}

// Abort in each phase of §2.4.
func TestScenarioAbortPhases(t *testing.T) {
	stall := func(c *rstest.Conn) { // never reads, never answers
		var b [1]byte
		c.SetReadDeadline(time.Now().Add(time.Hour))
		for {
			if _, err := c.Conn.Read(b[:0]); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	tests := []struct {
		name    string
		handler func(*rstest.Conn)
		req     *Request
	}{
		{"writing", stall, &Request{Method: "POST", Path: "/", Body: make([]byte, 32<<20)}},
		{"awaiting the response", func(c *rstest.Conn) { c.ReadRequest(); c.Drain() }, &Request{Method: "GET", Path: "/"}},
		{"reading the body", func(c *rstest.Conn) {
			c.ReadRequest()
			c.Reply("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
			c.Drain()
		}, &Request{Method: "GET", Path: "/"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := connect(t, server(t, tt.handler))
			res := make(chan error, 1)
			go func() { _, err := c.Do(tt.req); res <- err }()
			waitPending(t, c, 1)
			time.Sleep(100 * time.Millisecond) // the request leaves
			if err := c.Abort(); err != nil {
				t.Fatal(err)
			}
			err := <-res
			is(t, err, ErrConnectionLost, ErrClosed)
			if errors.Is(err, ErrNotSent) {
				t.Fatalf("err = %v", err)
			}
			if err := c.Wait(); err != ErrClosed {
				t.Fatalf("Wait = %v", err)
			}
		})
	}
}

// The cells of the state table (§4.3) not covered elsewhere.
func TestScenarioStates(t *testing.T) {
	t.Run("Disconnect during Connect", func(t *testing.T) {
		leakcheck(t)
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		defer ln.Close()
		c := New("https://" + ln.Addr().String())
		res := make(chan error, 1)
		go func() { res <- c.Connect() }()
		time.Sleep(50 * time.Millisecond)
		if err := c.Disconnect(); err != nil {
			t.Fatal(err)
		}
		is(t, <-res, ErrAborted)
		is(t, c.Wait(), ErrNotConnected)
	})
	t.Run("never connected", func(t *testing.T) {
		c := New("http://127.0.0.1:1")
		is(t, c.Disconnect(), ErrNotConnected)
		is(t, c.Abort(), ErrNotConnected)
		is(t, c.Wait(), ErrNotConnected)
		if c.IsConnected() || c.Pending() != 0 || c.Info() != (Info{}) {
			t.Fatal("state of a client never connected")
		}
	})
	t.Run("concurrent Disconnect and Abort while draining", func(t *testing.T) {
		release := make(chan struct{})
		c := connect(t, server(t, func(c *rstest.Conn) {
			for c.Next() {
				<-release
				c.Reply(ok)
			}
		}))
		inflight := make(chan error, 1)
		go func() { _, err := c.Get("/", nil); inflight <- err }()
		waitPending(t, c, 1)
		queued := make(chan error, 1)
		go func() { _, err := c.Get("/", nil); queued <- err }()
		waitPending(t, c, 2)
		results := make(chan error, 3)
		for range 3 {
			go func() { results <- c.Disconnect() }()
		}
		for c.IsConnected() {
			time.Sleep(time.Millisecond)
		}
		if err := c.Abort(); err != nil {
			t.Fatalf("Abort while draining = %v", err)
		}
		close(release)
		for range 3 {
			if err := <-results; err != nil {
				t.Fatalf("Disconnect = %v", err)
			}
		}
		is(t, <-inflight, ErrConnectionLost, ErrClosed)
		is(t, <-queued, ErrNotSent, ErrClosed)
		if err := c.Wait(); err != ErrClosed {
			t.Fatalf("Wait = %v", err)
		}
	})
	t.Run("Disconnect reports the server's end", func(t *testing.T) {
		c := connect(t, server(t, func(c *rstest.Conn) {
			c.ReadRequest()
			time.Sleep(50 * time.Millisecond)
			c.CloseWrite()
			c.Drain()
		}))
		res := make(chan error, 1)
		go func() { _, err := c.Get("/", nil); res <- err }()
		waitPending(t, c, 1)
		is(t, c.Disconnect(), ErrConnectionLost)
		is(t, <-res, ErrConnectionLost)
	})
	t.Run("Abort twice", func(t *testing.T) {
		c := connect(t, server(t, func(c *rstest.Conn) { c.Drain() }))
		var errs atomic.Int32
		done := make(chan struct{})
		for range 10 {
			go func() {
				if c.Abort() != nil {
					errs.Add(1)
				}
				done <- struct{}{}
			}()
		}
		for range 10 {
			<-done
		}
		c.Wait()
		// Abort on the ended session: before Wait it may still be nil.
		is(t, c.Abort(), ErrNotConnected)
	})
}
