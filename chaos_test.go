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
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pequin/rscl/internal/chaos"
	"github.com/pequin/rscl/internal/rstest"
)

// idServer answers GET /r/<id> with <id>; /big/<n> with n bytes, gzip
// when the path ends in .gz, chunked when it ends in .ch.
func idServer(c *rstest.Conn) {
	for {
		r, err := c.ReadRequest()
		if err != nil {
			return
		}
		p := r.URL.Path
		var resp string
		switch {
		case strings.HasPrefix(p, "/big/"):
			spec := strings.TrimPrefix(p, "/big/")
			n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimSuffix(spec, ".gz"), ".ch"))
			body := strings.Repeat("0123456789abcdef", n/16+1)[:n]
			switch {
			case strings.HasSuffix(spec, ".gz"):
				z := gzipped(body)
				resp = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: " + strconv.Itoa(len(z)) + "\r\n\r\n" + z
			case strings.HasSuffix(spec, ".ch"):
				resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk(body[:n/2]) + chunk(body[n/2:]) + "0\r\n\r\n"
			default:
				resp = "HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(n) + "\r\n\r\n" + body
			}
		default:
			id := strings.TrimPrefix(p, "/r/")
			resp = "HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(id)) + "\r\n\r\n" + id
		}
		if c.Reply(resp) != nil {
			return
		}
	}
}

// viaChaos starts an idServer behind a chaos proxy and returns the client
// options that route through it.
func viaChaos(t *testing.T, tlsServer bool) (*rstest.Server, *chaos.Proxy, string, []Option) {
	t.Helper()
	leakcheck(t)
	var srv *rstest.Server
	var opts []Option
	url := "http://example.com"
	if tlsServer {
		s, tc := rstest.NewTLSServer(t, idServer)
		srv = s
		opts = append(opts, TLSConfig(tc))
		url = "https://example.com"
	} else {
		srv = rstest.NewServer(t, idServer)
	}
	target := strings.TrimPrefix(strings.TrimPrefix(srv.URL, "http://"), "https://")
	p, err := chaos.New(target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	opts = append(opts, NetDialer(func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, p.Addr)
	}))
	return srv, p, url, opts
}

// Fragmentation, delay and jitter change nothing but timing.
func TestChaosFragmented(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", secure), func(t *testing.T) {
			_, p, url, opts := viaChaos(t, secure)
			p.SetConfig(chaos.Config{Chunk: 7, Random: true, Jitter: 200 * time.Microsecond})
			c := connect(t, url, opts...)
			for i, path := range []string{"/r/1", "/big/5000", "/big/5000.gz", "/big/5000.ch", "/r/2"} {
				resp, err := c.Do(&Request{Method: "GET", Path: path, Timeout: 10 * time.Second})
				if err != nil {
					t.Fatalf("request %d: %v", i, err)
				}
				if strings.HasPrefix(path, "/big/") && len(resp.Body) != 5000 || path == "/r/1" && string(resp.Body) != "1" {
					t.Fatalf("%s: %d bytes", path, len(resp.Body))
				}
				resp.Release()
			}
		})
	}
}

func TestChaosBandwidth(t *testing.T) {
	_, p, url, opts := viaChaos(t, false)
	p.SetConfig(chaos.Config{Bandwidth: 256 << 10})
	c := connect(t, url, opts...)
	// 64 KiB at 256 KiB/s: about a quarter of a second.
	resp, err := c.Do(&Request{Method: "GET", Path: "/big/65536", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	resp.Release()
	// The same response with a deadline it cannot meet.
	_, err = c.Do(&Request{Method: "GET", Path: "/big/65536", Timeout: 50 * time.Millisecond})
	is(t, err, ErrTimeout, ErrConnectionLost)
	is(t, c.Wait(), ErrTimeout)
}

// A half-open connection: the deadline closes it; a new Connect works.
func TestChaosHalfOpen(t *testing.T) {
	for _, dir := range []chaos.Dir{chaos.Down, chaos.Up} {
		t.Run(fmt.Sprint("dir=", dir), func(t *testing.T) {
			_, p, url, opts := viaChaos(t, false)
			c := connect(t, url, opts...)
			get(t, c)
			p.Freeze(dir)
			start := time.Now()
			_, err := c.Do(&Request{Method: "GET", Path: "/r/x", Timeout: 200 * time.Millisecond})
			is(t, err, ErrTimeout, ErrConnectionLost)
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("outcome after %v", d)
			}
			is(t, c.Wait(), ErrTimeout)
			p.Unfreeze(dir)
			if err := c.Connect(); err != nil {
				t.Fatal(err)
			}
			get(t, c)
		})
	}
}

func TestChaosBlackHole(t *testing.T) {
	_, p, url, opts := viaChaos(t, true)
	p.BlackHole(true)
	c := New(url, append(opts, HandshakeTimeout(200*time.Millisecond))...)
	is(t, c.Connect(), ErrTimeout)

	_, p, url, opts = viaChaos(t, false)
	p.BlackHole(true)
	c = connect(t, url, opts...) // TCP is accepted, nothing answers
	_, err := c.Do(&Request{Method: "GET", Path: "/r/x", Timeout: 100 * time.Millisecond})
	is(t, err, ErrTimeout, ErrConnectionLost)
	is(t, c.Wait(), ErrTimeout)
}

// Connections cut by FIN or RST after a random number of bytes in a random
// direction, under concurrent requests: every request gets one outcome in
// time, ErrNotSent is true by the server's record, and Connect recovers.
func TestChaosCuts(t *testing.T) {
	rounds := 200
	if testing.Short() {
		rounds = 40
	}
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", secure), func(t *testing.T) {
			srv, p, url, opts := viaChaos(t, secure)
			c := New(url, opts...)
			rng := rand.New(rand.NewPCG(uint64(rounds), 7))
			var id int
			var notSent, lost, ok int
			for round := range rounds {
				waitConns(t, p, 0)
				if err := c.Connect(); err != nil {
					t.Fatalf("round %d: Connect: %v", round, err)
				}
				// The proxy registers a connection once it reaches the
				// target; a cut set earlier would miss it.
				waitConns(t, p, 1)
				dir := chaos.Dir(rng.IntN(2))
				kind := chaos.Kind(rng.IntN(2))
				p.CutAfter(dir, int64(rng.IntN(400)), kind)

				type result struct {
					id  string
					err error
				}
				results := make(chan result, 8)
				var wg sync.WaitGroup
				for range 8 {
					id++
					rid := strconv.Itoa(id)
					wg.Go(func() {
						resp, err := c.Do(&Request{Method: "GET", Path: "/r/" + rid, Timeout: 2 * time.Second})
						if err == nil {
							if string(resp.Body) != rid {
								t.Errorf("request %s got %q", rid, resp.Body)
							}
							resp.Release()
						}
						results <- result{rid, err}
					})
				}
				wg.Wait()
				close(results)
				c.Abort()
				c.Wait()

				// Let the server read what reached it before judging.
				time.Sleep(5 * time.Millisecond)
				var received []byte
				for _, conn := range srv.Conns() {
					received = append(received, conn.Received()...)
				}
				for r := range results {
					switch {
					case r.err == nil:
						ok++
					case errors.Is(r.err, ErrNotSent):
						notSent++
						if bytes.Contains(received, []byte("GET /r/"+r.id+" ")) {
							t.Errorf("round %d: %s reported not sent, but the server received it: %v", round, r.id, r.err)
						}
					case errors.Is(r.err, ErrConnectionLost):
						lost++
						if errors.Is(r.err, ErrTimeout) {
							t.Errorf("round %d: %s: a cut connection should not time out: %v", round, r.id, r.err)
						}
					case errors.Is(r.err, ErrNotConnected):
					default:
						t.Errorf("round %d: %s: %v", round, r.id, r.err)
					}
				}
			}
			t.Logf("%d rounds: ok %d, not sent %d, lost %d", rounds, ok, notSent, lost)
		})
	}
}

// waitConns waits until the proxy has n open connections.
func waitConns(t *testing.T, p *chaos.Proxy, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); p.Conns() != n; {
		if time.Now().After(deadline) {
			t.Fatalf("proxy has %d connections, want %d", p.Conns(), n)
		}
		time.Sleep(time.Millisecond)
	}
}
