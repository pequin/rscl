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
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
)

// bubble runs f in a synctest bubble with its own pool of calls: a pooled
// call holds a channel and a timer, which must not cross bubbles.
func bubble(t *testing.T, f func(*testing.T)) {
	callPool = new(sync.Pool)
	defer func() { callPool = new(sync.Pool) }()
	synctest.Test(t, f)
}

// pipeServer returns a NetDialer that connects to an in-memory server over
// net.Pipe. The server waits for release before each response. Inside a
// synctest bubble every goroutine then blocks durably, so synctest.Wait
// knows when all of them wait.
func pipeServer(release <-chan struct{}) Option {
	return NetDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			br := bufio.NewReader(server)
			for {
				r, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				io.Copy(io.Discard, r.Body)
				<-release
				if _, err := io.WriteString(server, ok); err != nil {
					return
				}
			}
		}()
		return client, nil
	})
}

// Concurrent Disconnects wait for the same end; an Abort while draining
// ends it with ErrClosed; all of them return nil (§4.3, §4.5).
func TestSyncConcurrentDisconnectAndAbort(t *testing.T) {
	bubble(t, func(t *testing.T) {
		release := make(chan struct{})
		c := New("http://example.com", pipeServer(release))
		if err := c.Connect(); err != nil {
			t.Fatal(err)
		}
		inflight := make(chan error, 1)
		go func() { _, err := c.Get("/", nil); inflight <- err }()
		synctest.Wait() // the first request is with the server
		queued := make(chan error, 1)
		go func() { _, err := c.Get("/", nil); queued <- err }()
		synctest.Wait()
		if c.Pending() != 2 {
			t.Fatalf("pending %d", c.Pending())
		}

		results := make(chan error, 3)
		for range 3 {
			go func() { results <- c.Disconnect() }()
		}
		synctest.Wait() // every Disconnect waits for the end
		if c.IsConnected() {
			t.Fatal("connected while draining")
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
		// Now the session is over: Disconnect finds nothing to close.
		is(t, c.Disconnect(), ErrNotConnected)
	})
}

// Disconnect drains in order: every request queued before it gets its
// response, then the connection closes and Wait reports ErrClosed.
func TestSyncDisconnectDrains(t *testing.T) {
	bubble(t, func(t *testing.T) {
		release := make(chan struct{})
		c := New("http://example.com", pipeServer(release))
		if err := c.Connect(); err != nil {
			t.Fatal(err)
		}
		results := make(chan error, 5)
		for range 5 {
			go func() {
				resp, err := c.Get("/", nil)
				if err == nil {
					resp.Release()
				}
				results <- err
			}()
		}
		synctest.Wait()
		done := make(chan error, 1)
		go func() { done <- c.Disconnect() }()
		synctest.Wait()
		_, err := c.Get("/", nil)
		is(t, err, ErrNotConnected)
		close(release)
		for range 5 {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
		if err := <-done; err != nil {
			t.Fatalf("Disconnect = %v", err)
		}
		if err := c.Wait(); err != ErrClosed {
			t.Fatalf("Wait = %v", err)
		}
	})
}
