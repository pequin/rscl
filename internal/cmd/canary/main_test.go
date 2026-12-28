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

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pequin/rscl"
	"github.com/pequin/rscl/internal/rstest"
)

// leakcheck fails the test if goroutines outlive it. Call it first.
func leakcheck(t *testing.T) {
	t.Helper()
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for runtime.NumGoroutine() > before {
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				t.Errorf("leak: %d goroutines (was %d)\n%s", runtime.NumGoroutine(), before, buf[:runtime.Stack(buf, true)])
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}

// lockedBuffer is a bytes.Buffer safe for the event log's writers.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func newTestCanary(t *testing.T) (*canary, *lockedBuffer, *lockedBuffer) {
	events, samples := new(lockedBuffer), new(lockedBuffer)
	cn := &canary{
		out:     t.TempDir(),
		ua:      "rscl-canary-test",
		log:     &eventLog{w: events},
		samples: json.NewEncoder(samples),
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("events:\n%s", events.String())
		}
	})
	return cn, events, samples
}

func TestCompare(t *testing.T) {
	live := &endpoint{name: "live"}
	static := &endpoint{name: "static", static: true, drop: []string{"serverTime"}}
	tests := []struct {
		name      string
		e         *endpoint
		sa, sb    int
		a, b      string
		mismatch  bool
		transient bool
	}{
		{"same structure, other values", live, 200, 200, `{"p":"1.0","q":[["1","2"]]}`, `{"p":"2.0","q":[["3","4"],["5","6"]]}`, false, false},
		{"missing key", live, 200, 200, `{"p":"1","q":1}`, `{"p":"1"}`, true, false},
		{"extra key", live, 200, 200, `{"p":"1"}`, `{"p":"1","q":1}`, true, false},
		{"other kind", live, 200, 200, `{"p":"1"}`, `{"p":1}`, true, false},
		{"null stands for any kind", live, 200, 200, `{"p":null}`, `{"p":"1"}`, false, false},
		{"empty array hides its elements", live, 200, 200, `{"t":[]}`, `{"t":[{"id":1}]}`, false, false},
		{"mixed arrays merge kinds", live, 200, 200, `[[1,"a"],[2,"b"]]`, `[[3,"c"]]`, false, false},
		{"other symbol", live, 200, 200, `{"symbol":"BTCUSDT"}`, `{"symbol":"ETHUSDT"}`, true, false},
		{"kraken pair keys", live, 200, 200, `{"error":[],"result":{"XXBTZUSD":[]}}`, `{"error":[],"result":{"XETHZUSD":[]}}`, true, false},
		{"status differs", live, 200, 400, `{}`, `{}`, true, false},
		{"rate limit", live, 429, 200, `{}`, `{}`, false, true},
		{"server error", live, 200, 503, `{}`, `x`, false, true},
		{"kraken rate limit", live, 200, 200, `{"error":["EGeneral:Too many requests"]}`, `{"error":[],"result":{}}`, false, true},
		{"not JSON on one side", live, 200, 200, `{}`, `<html>`, true, false},
		{"trailing data", live, 200, 200, `{}{}`, `{}`, true, false},
		{"static equal without serverTime", static, 200, 200, `{"serverTime":1,"a":[1,2]}`, `{"serverTime":2,"a":[1,2]}`, false, false},
		{"static value differs", static, 200, 200, `{"a":[1,2]}`, `{"a":[1,3]}`, true, false},
		{"static number spelling differs", static, 200, 200, `{"a":1.0}`, `{"a":1}`, true, false},
		{"static length differs", static, 200, 200, `{"a":[1]}`, `{"a":[1,1]}`, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := compare(tt.e, tt.sa, []byte(tt.a), tt.sb, []byte(tt.b))
			if (v.mismatch != "") != tt.mismatch || (v.transient != "") != tt.transient {
				t.Fatalf("compare = %+v, want mismatch %v, transient %v", v, tt.mismatch, tt.transient)
			}
			if !tt.mismatch && !tt.transient {
				// Equal pairs compare equal both ways.
				if w := compare(tt.e, tt.sb, []byte(tt.b), tt.sa, []byte(tt.a)); w.mismatch != "" {
					t.Fatalf("reversed compare = %+v", w)
				}
			}
		})
	}
}

// TestBudget checks that the Binance hosts stay below budget of their
// weight limit with the default ladder (testing §10).
func TestBudget(t *testing.T) {
	ladder, err := parseLadder(defaultLadder)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if h.weightLimit == 0 {
			continue
		}
		w := h.weightPerMinute(ladder[0])
		if limit := float64(h.weightLimit * budget / 100); w >= limit {
			t.Errorf("%s: %.0f weight per minute, budget %.0f", h.name, w, limit)
		}
		t.Logf("%s: %.0f weight per minute of %d", h.name, w, h.weightLimit)
	}
	if _, err := hostsByName([]string{"binance", "nope"}); err == nil {
		t.Error("hostsByName accepts an unknown host")
	}
	if _, err := parseLadder("1s,0s"); err == nil {
		t.Error("parseLadder accepts a zero pause")
	}
}

// TestClassify drives rscl into the rows of the outcome tables against
// rstest and checks that each error lands in its class.
func TestClassify(t *testing.T) {
	tests := []struct {
		name     string
		handler  func(*rstest.Conn)
		timeout  time.Duration
		request  string // the class of the request error; "" for a response
		wait     string // the class of Wait
		waitIdle bool   // wait for the end of the session before the request
	}{
		{name: "idle FIN", handler: func(c *rstest.Conn) { c.CloseWrite(); c.Drain() }, waitIdle: true, request: "not_connected", wait: "server_closed/fin"},
		{name: "idle RST", handler: func(c *rstest.Conn) { time.Sleep(50 * time.Millisecond); c.Reset() }, waitIdle: true, request: "not_connected", wait: "server_closed/rst"},
		{name: "Connection: close", handler: func(c *rstest.Conn) {
			c.Next()
			_ = c.Reply("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
			c.CloseWrite()
			c.Drain()
		}, wait: "server_closed/fin"},
		{name: "RST after the request", handler: func(c *rstest.Conn) { c.Next(); c.Reset() }, request: "lost/rst", wait: "connection_lost/rst"},
		{name: "FIN after the request", handler: func(c *rstest.Conn) { c.Next(); c.CloseWrite(); c.Drain() }, request: "lost/eof", wait: "connection_lost/eof"},
		{name: "no answer", handler: func(c *rstest.Conn) { c.Next(); c.Drain() }, timeout: 100 * time.Millisecond, request: "timeout_sent", wait: "timeout"},
		{name: "protocol", handler: func(c *rstest.Conn) { c.Next(); _ = c.Reply("SPDY/3 200 OK\r\n\r\n"); c.Drain() }, request: "protocol", wait: "protocol"},
		{name: "too large", handler: func(c *rstest.Conn) {
			c.Next()
			_ = c.Reply("HTTP/1.1 200 OK\r\nContent-Length: 100000000\r\n\r\n")
			c.Drain()
		}, request: "too_large", wait: "too_large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakcheck(t)
			srv := rstest.NewServer(t, tt.handler)
			c := rscl.New(srv.URL, rscl.ResponseLimit(1<<20))
			if err := c.Connect(); err != nil {
				t.Fatal(err)
			}
			if tt.waitIdle {
				c.Wait()
			}
			resp, err := c.Do(&rscl.Request{Method: "GET", Path: "/", Timeout: tt.timeout})
			if got := requestClass(err); err != nil && got != tt.request || err == nil && tt.request != "" {
				t.Errorf("request: class %q (%v), want %q", got, err, tt.request)
			}
			resp.Release()
			if got := waitClass(c.Wait()); got != tt.wait {
				t.Errorf("Wait: class %q (%v), want %q", got, c.Wait(), tt.wait)
			}
			_ = c.Disconnect()
		})
	}

	// The rest of the rows, as rscl wraps them (architecture §2.3).
	w := func(a, b error) error { return fmt.Errorf("%w: %w", a, b) }
	reset := &os.SyscallError{Syscall: "write", Err: syscall.ECONNRESET}
	for _, tc := range []struct {
		err  error
		want string
		fn   func(error) string
	}{
		{rscl.ErrInvalidRequest, "invalid_request", requestClass},
		{rscl.ErrQueueFull, "queue_full", requestClass},
		{w(rscl.ErrTimeout, rscl.ErrNotSent), "not_sent/timeout", requestClass},
		{w(rscl.ErrNotSent, rscl.ErrClosed), "not_sent/closed", requestClass},
		{w(rscl.ErrNotSent, rscl.ErrServerClosed), "not_sent/server_closed/fin", requestClass},
		{w(rscl.ErrNotSent, w(rscl.ErrConnectionLost, io.EOF)), "not_sent/connection_lost/eof", requestClass},
		{w(rscl.ErrNotSent, reset), "not_sent/io", requestClass},
		{w(rscl.ErrConnectionLost, rscl.ErrClosed), "lost/closed", requestClass},
		{errors.New("something else"), "", requestClass},
		{w(rscl.ErrNotSent, errors.New("something else")), "", requestClass},
		{rscl.ErrClosed, "closed", waitClass},
		{rscl.ErrNotConnected, "not_connected", waitClass},
		{errors.New("something else"), "", waitClass},
		{rscl.ErrTimeout, "timeout", connectClass},
		{&net.DNSError{Err: "no such host", Name: "x"}, "dns", connectClass},
		{errors.New("something else"), "other", connectClass},
	} {
		if got := tc.fn(tc.err); got != tc.want {
			t.Errorf("class of %v = %q, want %q", tc.err, got, tc.want)
		}
	}
	for class, want := range map[string]bool{
		"not_sent/closed": true, "lost/rst": true, "timeout_sent": true,
		"protocol": false, "too_large": false, "invalid_request": false,
	} {
		if retryable(class) != want {
			t.Errorf("retryable(%q) = %v", class, !want)
		}
	}
}

// fakeExchange serves /time (changing), /info (static) and /flaky (static
// in name only: it changes on every call) over net/http, which closes idle
// connections after idle.
func fakeExchange(t *testing.T, idle time.Duration) *httptest.Server {
	var n atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/time":
			fmt.Fprintf(w, `{"serverTime":%d,"symbol":%q}`, time.Now().UnixNano(), r.URL.Query().Get("symbol"))
		case "/info":
			fmt.Fprintf(w, `{"serverTime":%d,"symbols":[{"symbol":"BTCUSDT","filters":[1,2,3]}]}`, time.Now().UnixNano())
		case "/flaky":
			fmt.Fprintf(w, `{"n":%d}`, n.Add(1))
		case "/busy":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			http.NotFound(w, r)
		}
	}))
	srv.Config.IdleTimeout = idle
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// TestFleet runs a runner and a probe against a local exchange that closes
// idle connections after 300 ms: the pairs compare equal, and the probe
// sees the close.
func TestFleet(t *testing.T) {
	leakcheck(t)
	const idle = 300 * time.Millisecond
	srv := fakeExchange(t, idle)
	cn, _, samples := newTestCanary(t)
	h := host{
		name: "local", url: srv.URL, gap: 5 * time.Millisecond, probe: "/time",
		endpoints: []endpoint{
			{name: "time", path: "/time", query: q("symbol", "BTCUSDT"), every: 20 * time.Millisecond},
			{name: "info", path: "/info", every: 30 * time.Millisecond, static: true, drop: []string{"serverTime"}},
		},
	}
	f := start(cn, []host{h}, []time.Duration{50 * time.Millisecond, 2 * time.Second})
	deadline := time.Now().Add(10 * time.Second)
	for f.probers[0].snapshot().Kinds[kindClosed] < 2 || f.runners[0].snapshot().Compared < 20 {
		if time.Now().After(deadline) {
			t.Fatalf("no close seen: probe %+v, compare %+v", f.probers[0].snapshot(), f.runners[0].snapshot())
		}
		time.Sleep(20 * time.Millisecond)
	}
	f.stop()

	sum := f.summary(true)
	hs := sum.Hosts["local"]
	if sum.Problems != 0 || sum.Verdict != "green" {
		t.Fatalf("problems: %+v", hs.FirstProblems)
	}
	if hs.Compare.Mismatches != 0 || hs.Compare.ByEndpoint["time"] == 0 || hs.Compare.ByEndpoint["info"] == 0 {
		t.Errorf("compare: %+v", hs.Compare)
	}
	if hs.Client.Errors[""] != 0 || hs.Client.Ends["closed"] != 1 {
		t.Errorf("runner client: %+v", hs.Client)
	}
	ps := hs.Probe
	if ps.Kinds[kindSurvived] == 0 || ps.CloseHow["server_closed/fin"] != ps.Kinds[kindClosed] {
		t.Errorf("probe: %+v", ps)
	}
	if lo, hi := ps.CloseIdle[0], ps.CloseIdle[2]; lo < idle.Seconds()*0.9 || hi > idle.Seconds()+1 {
		t.Errorf("close after %v…%v s idle, server closes after %v", lo, hi, idle)
	}
	var closed int
	for _, line := range strings.Split(strings.TrimSpace(samples.String()), "\n") {
		var s idleSample
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			t.Fatalf("sample %q: %v", line, err)
		}
		if s.Kind == kindClosed {
			closed++
			if s.Host != "local" || s.Pause != 2 || s.Requests == 0 {
				t.Errorf("sample %+v", s)
			}
		}
	}
	if closed != ps.Kinds[kindClosed] {
		t.Errorf("%d closed samples, stats say %d", closed, ps.Kinds[kindClosed])
	}
}

// TestMismatch checks that a mismatch is a problem with both bodies kept,
// and a rate limit is not.
func TestMismatch(t *testing.T) {
	leakcheck(t)
	srv := fakeExchange(t, time.Minute)
	cn, events, _ := newTestCanary(t)
	h := host{name: "local", url: srv.URL}
	stop := make(chan struct{})
	r := newRunner(cn, h, stop)
	if !r.l.ensure() {
		t.Fatal("no connection")
	}
	r.pair(&endpoint{name: "flaky", path: "/flaky", static: true})
	r.pair(&endpoint{name: "busy", path: "/busy"})
	close(stop)
	r.l.close()
	r.ref.CloseIdleConnections()

	st := r.snapshot()
	if n, _ := r.l.pr.snapshot(); n != 1 || st.Mismatches != 1 || st.MismatchBy["flaky"] != 1 {
		t.Errorf("problems %d, stats %+v", n, st)
	}
	if st.Transient["rscl rate limit 429"] != 1 {
		t.Errorf("transient: %+v", st.Transient)
	}
	saved, _ := filepath.Glob(filepath.Join(cn.out, "mismatch", "local-flaky-*"))
	if len(saved) != 2 {
		t.Errorf("saved %v", saved)
	}
	if !strings.Contains(events.String(), "PROBLEM local: flaky: mismatch: $.n") {
		t.Errorf("events:\n%s", events.String())
	}
}

// TestWatchdog checks the report of a call past its deadline.
func TestWatchdog(t *testing.T) {
	var g guard
	if _, ok := g.overdue(time.Now()); ok {
		t.Fatal("idle guard is overdue")
	}
	g.start("GET /x", time.Millisecond)
	later := time.Now().Add(time.Second)
	if what, ok := g.overdue(later); !ok || what != "GET /x" {
		t.Fatalf("overdue = %q, %v", what, ok)
	}
	if _, ok := g.overdue(later); ok {
		t.Fatal("reported twice")
	}
	g.done()
	if _, ok := g.overdue(later); ok {
		t.Fatal("done guard is overdue")
	}
}

func TestRing(t *testing.T) {
	var r ring
	if p50, p99 := r.percentiles(); p50 != 0 || p99 != 0 {
		t.Fatal("empty ring")
	}
	for i := 1; i <= ringSize+100; i++ {
		r.add(time.Duration(i%100+1) * time.Millisecond)
	}
	if p50, p99 := r.percentiles(); p50 != 50 || p99 != 99 {
		t.Fatalf("p50 %v, p99 %v", p50, p99)
	}
}
