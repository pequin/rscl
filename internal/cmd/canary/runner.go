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
	"context"
	"crypto/tls"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pequin/rscl"
)

// runStats are the counters of the comparison with net/http.
type runStats struct {
	Pairs       int64            `json:"pairs"`
	Compared    int64            `json:"compared"`
	Mismatches  int64            `json:"mismatches"`
	Transient   map[string]int64 `json:"transient"`
	Retries     int64            `json:"retries"`
	RetryOK     int64            `json:"retry_ok"`
	RefErrors   map[string]int64 `json:"nethttp_errors"`
	Throttled   int64            `json:"throttled"`
	MaxWeight   int64            `json:"max_used_weight"`
	ByEndpoint  map[string]int64 `json:"by_endpoint"`
	MismatchBy  map[string]int64 `json:"mismatch_by_endpoint,omitempty"`
	LatencyRscl [2]float64       `json:"latency_rscl_p50_p99_ms"`
	LatencyRef  [2]float64       `json:"latency_nethttp_p50_p99_ms"`
}

// runner repeats the endpoints of one host through rscl and net/http and
// compares the responses (testing §10).
type runner struct {
	cn   *canary
	h    host
	l    *link
	ref  *http.Client
	flip bool // which side goes first; alternates

	throttleLogged time.Time

	mu      sync.Mutex
	st      runStats
	latRscl ring
	latRef  ring
	weight  int64 // the last used weight seen
}

func newRunner(cn *canary, h host, stop chan struct{}) *runner {
	return &runner{
		cn: cn,
		h:  h,
		l:  newLink(h.name, h.url, cn.ua, cn.log, stop),
		ref: &http.Client{
			Transport: &http.Transport{
				// HTTP/1.1 over one connection, like rscl.
				TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
				MaxConnsPerHost:     1,
				MaxIdleConnsPerHost: 1,
				TLSHandshakeTimeout: handshakeTimeout,
			},
		},
		st: runStats{
			Transient: map[string]int64{}, RefErrors: map[string]int64{},
			ByEndpoint: map[string]int64{}, MismatchBy: map[string]int64{},
		},
	}
}

// run repeats the endpoints, each at its interval, until stopped.
func (r *runner) run(done chan<- struct{}) {
	defer close(done)
	defer r.ref.CloseIdleConnections()
	defer r.l.close()
	eps := r.h.endpoints
	due := make([]time.Time, len(eps))
	now := time.Now()
	for i := range due {
		due[i] = now.Add(time.Duration(i) * r.h.gap)
	}
	next := now
	for {
		i := 0
		for j := range due {
			if due[j].Before(due[i]) {
				i = j
			}
		}
		at := due[i]
		if at.Before(next) {
			at = next
		}
		if !r.l.sl.sleep(time.Until(at)) {
			return
		}
		due[i] = due[i].Add(eps[i].every)
		if now := time.Now(); due[i].Before(now) {
			due[i] = now.Add(eps[i].every)
		}
		if !r.l.ensure() {
			return
		}
		if r.throttled() {
			continue
		}
		r.pair(&eps[i])
		next = time.Now().Add(r.h.gap)
	}
}

// throttled skips a pair while the used Binance weight is above budget.
func (r *runner) throttled() bool {
	if r.h.weightLimit == 0 {
		return false
	}
	r.mu.Lock()
	w := r.weight
	over := w*100 >= int64(r.h.weightLimit*budget)
	if over {
		r.st.Throttled++
	}
	r.mu.Unlock()
	if over && time.Since(r.throttleLogged) > time.Minute {
		r.throttleLogged = time.Now()
		r.cn.log.event("%s: used weight %d is at %d%% of %d: pausing pairs", r.h.name, w, budget, r.h.weightLimit)
	}
	if over {
		// The weight is a one-minute window: let it drain.
		r.mu.Lock()
		r.weight = 0
		r.mu.Unlock()
		r.l.sl.sleep(10 * time.Second)
	}
	return over
}

// pair runs endpoint e through both clients and compares the responses.
func (r *runner) pair(e *endpoint) {
	var (
		resp   *rscl.Response
		status int
		body   []byte
		ok     bool
	)
	if r.flip {
		resp = r.viaRscl(e)
		status, body, ok = r.viaRef(e)
	} else {
		status, body, ok = r.viaRef(e)
		resp = r.viaRscl(e)
	}
	r.flip = !r.flip
	defer resp.Release()

	r.mu.Lock()
	r.st.Pairs++
	r.st.ByEndpoint[e.name]++
	r.mu.Unlock()
	if resp == nil || !ok {
		return
	}
	v := compare(e, resp.Status, resp.Body, status, body)
	r.mu.Lock()
	switch {
	case v.transient != "":
		r.st.Transient[v.transient]++
	default:
		r.st.Compared++
		if v.mismatch != "" {
			r.st.Mismatches++
			r.st.MismatchBy[e.name]++
		}
	}
	r.mu.Unlock()
	if v.transient != "" {
		r.cn.log.event("%s: %s: %s", r.h.name, e.name, v.transient)
	}
	if v.mismatch != "" {
		r.l.pr.add(r.cn.log, r.h.name, "%s: mismatch: %s", e.name, v.mismatch)
		r.cn.savePair(r.h.name, e.name, resp.Body, body)
	}
}

// viaRscl sends e through rscl. A GET that was not sent or whose outcome
// is unknown is repeated once on a new session, as exmd will do.
func (r *runner) viaRscl(e *endpoint) *rscl.Response {
	req := &rscl.Request{Method: "GET", Path: e.path, Timeout: e.timeout}
	if len(e.query) > 0 {
		req.Query = new(rscl.Query)
		for _, kv := range e.query {
			req.Query.Set(kv[0], kv[1])
		}
	}
	t0 := time.Now()
	resp, class, _ := r.l.do(req)
	r.l.settle(class)
	if resp == nil && retryable(class) && r.l.ensure() {
		r.mu.Lock()
		r.st.Retries++
		r.mu.Unlock()
		t0 = time.Now()
		if resp, _, _ = r.l.do(req); resp != nil {
			r.mu.Lock()
			r.st.RetryOK++
			r.mu.Unlock()
		}
	}
	if resp == nil {
		return nil
	}
	took := time.Since(t0)
	r.mu.Lock()
	r.latRscl.add(took)
	if r.h.weightHeader != "" {
		if v, ok := resp.Header(r.h.weightHeader); ok {
			if w, err := strconv.ParseInt(v, 10, 64); err == nil {
				r.weight = w
				r.st.MaxWeight = max(r.st.MaxWeight, w)
			}
		}
	}
	r.mu.Unlock()
	return resp
}

// viaRef sends e through net/http, the reference.
func (r *runner) viaRef(e *endpoint) (int, []byte, bool) {
	timeout := e.timeout
	if timeout == 0 {
		timeout = requestTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	u := r.h.url + e.path
	if len(e.query) > 0 {
		var b strings.Builder
		for i, kv := range e.query {
			if i > 0 {
				b.WriteByte('&')
			}
			b.WriteString(url.QueryEscape(kv[0]) + "=" + url.QueryEscape(kv[1]))
		}
		u += "?" + b.String()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		r.refError(e, "request", err)
		return 0, nil, false
	}
	req.Header.Set("User-Agent", r.cn.ua)
	t0 := time.Now()
	resp, err := r.ref.Do(req)
	if err != nil {
		r.refError(e, "do", err)
		return 0, nil, false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		r.refError(e, "read", err)
		return 0, nil, false
	}
	took := time.Since(t0)
	r.mu.Lock()
	r.latRef.add(took)
	r.mu.Unlock()
	return resp.StatusCode, body, true
}

// refError counts a failure of net/http: not a failure of rscl.
func (r *runner) refError(e *endpoint, op string, err error) {
	r.mu.Lock()
	r.st.RefErrors[op]++
	r.mu.Unlock()
	r.cn.log.event("%s: %s: net/http %s: %v", r.h.name, e.name, op, err)
}

func (r *runner) snapshot() runStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.st
	s.Transient = maps.Clone(r.st.Transient)
	s.RefErrors = maps.Clone(r.st.RefErrors)
	s.ByEndpoint = maps.Clone(r.st.ByEndpoint)
	s.MismatchBy = maps.Clone(r.st.MismatchBy)
	s.LatencyRscl[0], s.LatencyRscl[1] = r.latRscl.percentiles()
	s.LatencyRef[0], s.LatencyRef[1] = r.latRef.percentiles()
	return s
}
