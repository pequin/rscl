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
	"sync"
	"sync/atomic"
	"time"
)

// maxPooledWire is the largest encoded request a buffer is kept for.
const maxPooledWire = 64 << 10

var wirePool sync.Pool

func getWire() *[]byte {
	if b, _ := wirePool.Get().(*[]byte); b != nil {
		return b
	}
	b := make([]byte, 0, 1024)
	return &b
}

func putWire(b *[]byte) {
	if cap(*b) <= maxPooledWire {
		*b = (*b)[:0]
		wirePool.Put(b)
	}
}

// call is one queued request and its outcome.
//
// A call has two references: Do's, and the one of whoever takes the call
// out of the queue — the writer, or the one that removes it unsent (an
// expired deadline, the end of the session). The encoded request belongs
// to the second. The last reference released returns the call to the
// pool, so a call is never reused while a goroutine can still touch it.
type call struct {
	wire     *[]byte
	deadline time.Time
	timer    *time.Timer // Do's deadline while queued; kept across reuse
	refs     atomic.Int32

	finished atomic.Bool   // the outcome is set; the first CAS wins
	ready    chan struct{} // receives once the outcome is set
	resp     *Response
	err      error
}

// callPool is a pointer so that tests can give each synctest bubble its
// own: a call holds a channel and a timer, which must not leave the
// bubble that created them.
var callPool = new(sync.Pool)

func getCall() *call {
	if c, _ := callPool.Get().(*call); c != nil {
		return c
	}
	return &call{ready: make(chan struct{}, 1)}
}

// releaseCall drops a reference to c; the last one returns c to the pool.
func releaseCall(c *call) {
	if c.refs.Add(-1) != 0 {
		return
	}
	c.wire, c.resp, c.err = nil, nil, nil
	c.finished.Store(false)
	callPool.Put(c)
}

// queue is the FIFO of requests waiting for the writer, under a mutex
// (D10: a request must be removable when its deadline expires).
type queue struct {
	mu       sync.Mutex
	d        deque[*call]
	draining bool // Disconnect: no new requests; close when empty
	closed   bool // the session has ended
}

// push queues c unless the session refuses requests or holds limit of
// them already; pending counts the requests without an outcome.
func (q *queue) push(c *call, limit int, pending *atomic.Int64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case q.closed || q.draining:
		return ErrNotConnected
	case pending.Load() >= int64(limit):
		return ErrQueueFull
	}
	pending.Add(1)
	q.d.push(c)
	return nil
}

// next pops the first call whose deadline has not passed. Calls it skips
// are appended to expired, for the caller to finish outside the lock. It
// returns nil when the queue is empty; drained reports that the session
// should then close (Disconnect).
func (q *queue) next(now time.Time, expired []*call) (c *call, _ []*call, drained bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.d.len() > 0 && !q.closed {
		c = q.d.pop()
		if now.Before(c.deadline) {
			return c, expired, false
		}
		expired = append(expired, c)
	}
	return nil, expired, q.draining && !q.closed
}

// remove takes c out of the queue and reports whether it was there.
func (q *queue) remove(c *call) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i := q.d.head; i < len(q.d.items); i++ {
		if q.d.items[i] == c {
			copy(q.d.items[i:], q.d.items[i+1:])
			q.d.items[len(q.d.items)-1] = nil
			q.d.items = q.d.items[:len(q.d.items)-1]
			return true
		}
	}
	return false
}

// drain marks the queue for Disconnect.
func (q *queue) drain() {
	q.mu.Lock()
	q.draining = true
	q.mu.Unlock()
}

// close refuses further requests and returns the queued ones.
func (q *queue) close() []*call {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	var calls []*call
	for q.d.len() > 0 {
		calls = append(calls, q.d.pop())
	}
	return calls
}

// deque is a FIFO with amortized O(1) push and pop that releases popped
// elements for the garbage collector.
type deque[T any] struct {
	items []T
	head  int
}

func (d *deque[T]) len() int { return len(d.items) - d.head }

func (d *deque[T]) push(v T) { d.items = append(d.items, v) }

func (d *deque[T]) pop() T {
	v := d.items[d.head]
	var zero T
	d.items[d.head] = zero
	d.head++
	switch {
	case d.head == len(d.items):
		d.items, d.head = d.items[:0], 0
	case d.head >= 32 && d.head*2 >= len(d.items):
		n := copy(d.items, d.items[d.head:])
		clear(d.items[n:])
		d.items, d.head = d.items[:n], 0
	}
	return v
}
