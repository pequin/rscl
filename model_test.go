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
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pequin/rscl/internal/rstest"
)

// modelScenarios is the number of scenarios of TestModel; RSCL_MODEL
// overrides it for long runs (rscl_testing.md R6: ≥ 10 000).
func modelScenarios() int {
	if n, err := strconv.Atoi(os.Getenv("RSCL_MODEL")); err == nil && n > 0 {
		return n
	}
	if testing.Short() {
		return 50
	}
	return 300
}

// modelStats counts outcomes over all scenarios.
type modelStats struct {
	ok, notSent, lost, timeout, other, breaks atomic.Int64
	connectRetries                            atomic.Int64
}

// TestModel runs random scenarios against a server that answers, delays,
// closes and resets at random, and checks the guarantees of §3:
//   - a response goes to its own request;
//   - ErrNotSent: the server received no byte of the request;
//   - a success was seen by the server, a request sent in order;
//   - every outcome arrives within the request's deadline plus slack.
func TestModel(t *testing.T) {
	leakcheck(t)
	n := modelScenarios()
	var stats modelStats
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i := range n {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			modelScenario(t, uint64(i), &stats)
		})
	}
	wg.Wait()
	t.Logf("%d scenarios: ok %d, not sent %d, lost %d, timeout %d, not connected %d; sessions ended %d; Connect retries %d",
		n, stats.ok.Load(), stats.notSent.Load(), stats.lost.Load(), stats.timeout.Load(), stats.other.Load(), stats.breaks.Load(), stats.connectRetries.Load())
}

// The server's action for a request.
const (
	actReply = iota
	actDelay
	actFIN
	actRST
	actConnClose
	actPartial
	actStall
	actCount
)

func modelScenario(t *testing.T, seed uint64, stats *modelStats) {
	rng := rand.New(rand.NewPCG(seed, 0x5eed))
	actions := make([]int, 64)
	for i := range actions {
		if rng.IntN(100) < 65 {
			actions[i] = actReply
		} else {
			actions[i] = 1 + rng.IntN(actCount-1)
		}
	}

	var served atomic.Int64
	srv, err := rstest.Start(func(c *rstest.Conn) {
		for {
			k := int(served.Add(1))
			r, err := c.ReadRequest()
			if err != nil {
				return
			}
			id := strings.TrimPrefix(r.URL.Path, "/r/")
			body := "HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(len(id)) + "\r\n\r\n" + id
			switch actions[k%len(actions)] {
			case actReply:
				c.Reply(body)
			case actDelay:
				time.Sleep(time.Duration(rand.IntN(30)) * time.Millisecond)
				c.Reply(body)
			case actFIN:
				c.CloseWrite()
				c.Drain()
				return
			case actRST:
				c.Reset()
				return
			case actConnClose:
				c.Reply(strings.Replace(body, "\r\n\r\n", "\r\nConnection: close\r\n\r\n", 1))
				c.CloseWrite()
				c.Drain()
				return
			case actPartial:
				c.Reply(body[:len(body)-1])
				c.CloseWrite()
				c.Drain()
				return
			case actStall:
				time.Sleep(150 * time.Millisecond)
				c.Reply(body)
			}
		}
	})
	if err != nil {
		t.Error(err)
		return
	}
	defer srv.Close()

	c := New(srv.URL, RequestQueue(64))
	// A long run can exhaust the local ports (Windows keeps about 16 000,
	// each in TIME_WAIT for up to two minutes after the client closes):
	// that is the environment, not the client, so the first Connect
	// retries for longer than TIME_WAIT lasts.
	for deadline := time.Now().Add(3 * time.Minute); ; {
		err := c.Connect()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Error(err)
			return
		}
		stats.connectRetries.Add(1)
		time.Sleep(10 * time.Millisecond)
	}

	const workers, perWorker = 4, 6
	type outcome struct {
		id      string
		worker  int
		err     error
		body    string
		elapsed time.Duration
		timeout time.Duration
	}
	results := make(chan outcome, workers*perWorker)
	var wg sync.WaitGroup
	for w := range workers {
		timeouts := []time.Duration{20 * time.Millisecond, 100 * time.Millisecond, 2 * time.Second}
		wrng := rand.New(rand.NewPCG(seed, uint64(w)))
		wg.Go(func() {
			for i := range perWorker {
				id := fmt.Sprintf("%d-%d", w, i)
				d := timeouts[wrng.IntN(len(timeouts))]
				start := time.Now()
				resp, err := c.Do(&Request{Method: "GET", Path: "/r/" + id, Timeout: d})
				// Not queued: retrying is safe; wait for the next session.
				for retry := 0; errors.Is(err, ErrNotConnected) && retry < 200; retry++ {
					time.Sleep(time.Millisecond)
					start = time.Now()
					resp, err = c.Do(&Request{Method: "GET", Path: "/r/" + id, Timeout: d})
				}
				o := outcome{id: id, worker: w, err: err, elapsed: time.Since(start), timeout: d}
				if err == nil {
					o.body = string(resp.Body)
					resp.Release()
				}
				results <- o
			}
		})
	}
	// The controller reconnects after every end of a session, as exmd will.
	stop := make(chan struct{})
	controlled := make(chan struct{})
	go func() {
		defer close(controlled)
		for {
			reason := c.Wait()
			if reason == nil {
				t.Errorf("seed %d: Wait = nil", seed)
			}
			select {
			case <-stop:
				return
			default:
			}
			stats.breaks.Add(1)
			if c.Connect() != nil {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	// The client side closes now and then too.
	for range rng.IntN(3) {
		time.Sleep(time.Duration(rng.IntN(30)) * time.Millisecond)
		if rng.IntN(2) == 0 {
			c.Abort()
		} else {
			c.Disconnect()
		}
	}
	wg.Wait()
	close(results)
	close(stop)
	for done := false; !done; {
		c.Abort()
		select {
		case <-controlled:
			done = true
		case <-time.After(10 * time.Millisecond):
		}
	}
	if c.Pending() != 0 {
		t.Errorf("seed %d: %d pending after Wait", seed, c.Pending())
	}
	srv.Close()

	var received []byte
	for _, conn := range srv.Conns() {
		received = append(received, conn.Received()...)
	}
	lastSeen := map[int]int{}
	for o := range results {
		marker := []byte("GET /r/" + o.id + " ")
		seen := bytes.Index(received, marker)
		if o.elapsed > o.timeout+2*time.Second {
			t.Errorf("seed %d: %s: outcome after %v, deadline %v", seed, o.id, o.elapsed, o.timeout)
		}
		switch {
		case o.err == nil:
			stats.ok.Add(1)
			if o.body != o.id {
				t.Errorf("seed %d: request %s got the response of %s", seed, o.id, o.body)
			}
			if seen < 0 {
				t.Errorf("seed %d: %s succeeded, but the server never saw it", seed, o.id)
			}
		case errors.Is(o.err, ErrNotSent):
			stats.notSent.Add(1)
			if errors.Is(o.err, ErrConnectionLost) && !errors.Is(o.err, ErrNotSent) {
				t.Errorf("seed %d: %s: both outcomes", seed, o.id)
			}
			if seen >= 0 {
				t.Errorf("seed %d: %s reported not sent, but the server received it: %v", seed, o.id, o.err)
			}
		case errors.Is(o.err, ErrConnectionLost):
			stats.lost.Add(1)
			if errors.Is(o.err, ErrTimeout) {
				stats.timeout.Add(1)
			}
		case errors.Is(o.err, ErrNotConnected):
			stats.other.Add(1) // between sessions
		default:
			stats.other.Add(1)
			t.Errorf("seed %d: %s: unexpected error %v", seed, o.id, o.err)
		}
		// Within one worker the server sees requests in order.
		if seen >= 0 {
			if prev, ok := lastSeen[o.worker]; ok && seen < prev {
				t.Errorf("seed %d: %s reached the server before an earlier request of its worker", seed, o.id)
			}
			lastSeen[o.worker] = seen
		}
	}
}
