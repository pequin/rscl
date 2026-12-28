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
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	requestTimeout   = 10 * time.Second // the clients' RequestTimeout
	handshakeTimeout = 10 * time.Second // the clients' HandshakeTimeout
	grace            = 5 * time.Second  // a request later than its timeout plus this is hung
	minBackoff       = time.Second
	maxBackoff       = time.Minute
	maxFirstProblems = 20
	maxSavedPairs    = 50
)

// canary is the state the runners and probes share: the output files.
type canary struct {
	out string // the reports directory
	ua  string // User-Agent of both sides
	log *eventLog

	samplesMu sync.Mutex
	samples   *json.Encoder // idle probe samples, one JSON object per line

	saved atomic.Int32 // response pairs saved after a mismatch
}

// eventLog writes timestamped lines.
type eventLog struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *eventLog) event(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.w, "%s  %s\n", time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), fmt.Sprintf(format, args...))
}

func (cn *canary) sample(s any) {
	cn.samplesMu.Lock()
	defer cn.samplesMu.Unlock()
	_ = cn.samples.Encode(s)
}

// savePair keeps both bodies of a mismatched pair for analysis.
func (cn *canary) savePair(hostName, ep string, a, b []byte) {
	n := cn.saved.Add(1)
	if n > maxSavedPairs {
		return
	}
	dir := filepath.Join(cn.out, "mismatch")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	base := fmt.Sprintf("%s-%s-%s-%02d", hostName, ep, time.Now().UTC().Format("20060102T150405"), n)
	_ = os.WriteFile(filepath.Join(dir, base+"-rscl.json"), a, 0o644)
	_ = os.WriteFile(filepath.Join(dir, base+"-nethttp.json"), b, 0o644)
}

// problems counts failures (R8) and keeps the first ones.
type problems struct {
	mu    sync.Mutex
	n     int
	first []string
}

func (p *problems) add(log *eventLog, who, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	log.event("PROBLEM %s: %s", who, msg)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.n++
	if len(p.first) < maxFirstProblems {
		p.first = append(p.first, time.Now().UTC().Format(time.RFC3339)+" "+msg)
	}
}

func (p *problems) snapshot() (int, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n, slices.Clone(p.first)
}

// guard notices a call that outlives its deadline: a hung request (R8).
type guard struct {
	until    atomic.Int64
	what     atomic.Value // string
	reported atomic.Bool
}

func (g *guard) start(what string, limit time.Duration) {
	g.what.Store(what)
	g.reported.Store(false)
	g.until.Store(time.Now().Add(limit).UnixNano())
}

func (g *guard) done() { g.until.Store(0) }

// overdue reports a call past its deadline, once per call.
func (g *guard) overdue(now time.Time) (string, bool) {
	u := g.until.Load()
	if u == 0 || now.UnixNano() <= u || !g.reported.CompareAndSwap(false, true) {
		return "", false
	}
	w, _ := g.what.Load().(string)
	return w, true
}

// ring keeps the last latencies, in milliseconds.
type ring struct {
	v    []float64
	next int
	full bool
}

const ringSize = 4096

func (r *ring) add(d time.Duration) {
	if r.v == nil {
		r.v = make([]float64, ringSize)
	}
	r.v[r.next] = float64(d.Microseconds()) / 1000
	r.next++
	if r.next == len(r.v) {
		r.next, r.full = 0, true
	}
}

// percentiles returns the p50 and p99 of the kept latencies.
func (r *ring) percentiles() (p50, p99 float64) {
	n := r.next
	if r.full {
		n = len(r.v)
	}
	if n == 0 {
		return 0, 0
	}
	s := slices.Clone(r.v[:n])
	slices.Sort(s)
	return quantile(s, 0.50), quantile(s, 0.99)
}

// quantile returns the q-quantile of sorted s (nearest rank).
func quantile(s []float64, q float64) float64 {
	if len(s) == 0 {
		return 0
	}
	i := int(q*float64(len(s)) + 0.5)
	if i > 0 {
		i--
	}
	return s[min(i, len(s)-1)]
}

// sleeper waits unless stopped.
type sleeper struct{ stop chan struct{} }

func (s sleeper) stopping() bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

// sleep waits for d and reports false if stopped first.
func (s sleeper) sleep(d time.Duration) bool {
	if d <= 0 {
		return !s.stopping()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.stop:
		return false
	case <-t.C:
		return true
	}
}

func seconds(d time.Duration) float64 { return d.Round(time.Millisecond).Seconds() }
