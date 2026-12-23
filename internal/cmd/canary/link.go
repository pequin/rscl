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
	"crypto/tls"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pequin/rscl"
)

// linkStats are the counters of one rscl client.
type linkStats struct {
	Requests           int64            `json:"requests"`
	OK                 int64            `json:"ok"`
	Errors             map[string]int64 `json:"errors"`
	Sessions           int              `json:"sessions"`
	Ends               map[string]int   `json:"ends"`
	ConnectErrors      map[string]int   `json:"connect_errors"`
	MaxConnect         float64          `json:"max_connect_s"`
	ConnectionClose    int              `json:"connection_close"`
	MaxSessionAge      float64          `json:"max_session_age_s"`
	MaxSessionRequests int64            `json:"max_session_requests"`
	Gzip               int64            `json:"gzip"`
	TLS                string           `json:"tls,omitempty"`
}

// link is one rscl client kept connected: the reconnect loop of the README,
// with every outcome counted and classified.
type link struct {
	name string // in the event log: "binance", "binance/probe"
	c    *rscl.Client
	log  *eventLog
	sl   sleeper
	g    guard
	pr   problems

	// The current session. ended is closed by the session's watcher once
	// Wait returns; endErr and endAt are set before.
	ended     chan struct{}
	endErr    error
	endAt     time.Time
	sessStart time.Time
	sessReqs  atomic.Int64
	lastClose atomic.Bool // the last response had Connection: close

	mu sync.Mutex
	st linkStats
}

func newLink(name, url, ua string, log *eventLog, stop chan struct{}) *link {
	return &link{
		name: name,
		c: rscl.New(url,
			rscl.Header("User-Agent", ua),
			rscl.HandshakeTimeout(handshakeTimeout),
			rscl.RequestTimeout(requestTimeout),
		),
		log: log,
		sl:  sleeper{stop},
		st:  linkStats{Errors: map[string]int64{}, Ends: map[string]int{}, ConnectErrors: map[string]int{}},
	}
}

// connect opens a session, retrying with backoff; false if stopped.
func (l *link) connect() bool {
	if l.ended != nil {
		<-l.ended // the watcher of the last session has its Wait
	}
	t0 := time.Now()
	backoff := minBackoff
	for {
		if l.sl.stopping() {
			return false
		}
		l.g.start("Connect", handshakeTimeout+grace)
		err := l.c.Connect()
		l.g.done()
		if err == nil {
			break
		}
		class := connectClass(err)
		l.mu.Lock()
		l.st.ConnectErrors[class]++
		l.mu.Unlock()
		l.log.event("%s: connect: %s (%v); retry in %v", l.name, class, err, backoff)
		if !l.sl.sleep(backoff) {
			return false
		}
		backoff = min(2*backoff, maxBackoff)
	}
	took := time.Since(t0)
	info := l.c.Info()
	l.mu.Lock()
	l.st.Sessions++
	n := l.st.Sessions
	l.st.MaxConnect = max(l.st.MaxConnect, seconds(took))
	if info.TLS != nil {
		l.st.TLS = tls.VersionName(info.TLS.Version) + " " + info.TLS.NegotiatedProtocol
	}
	l.mu.Unlock()
	l.log.event("%s: session %d connected in %v, %v → %v", l.name, n, took.Round(time.Millisecond), info.LocalAddr, info.RemoteAddr)

	start := time.Now()
	l.sessStart = start
	l.sessReqs.Store(0)
	l.lastClose.Store(false)
	ended := make(chan struct{})
	l.ended = ended
	go func() {
		err := l.c.Wait()
		at := time.Now()
		age, reqs := at.Sub(start), l.sessReqs.Load()
		class := waitClass(err)
		l.mu.Lock()
		l.st.Ends[class]++
		l.st.MaxSessionAge = max(l.st.MaxSessionAge, seconds(age))
		l.st.MaxSessionRequests = max(l.st.MaxSessionRequests, reqs)
		l.mu.Unlock()
		if class == "" {
			l.pr.add(l.log, l.name, "session %d: unclassified end: %v", n, err)
		}
		l.log.event("%s: session %d ended after %v and %d requests: %s (%v)", l.name, n, age.Round(time.Millisecond), reqs, class, err)
		l.endErr, l.endAt = err, at
		close(ended)
	}()
	return true
}

// ensure keeps the session open; false if stopped.
func (l *link) ensure() bool {
	return l.c.IsConnected() || l.connect()
}

// settle waits for the end of the session that the error class of a
// request reports, so that ensure sees it. A request that timed out in the
// queue may leave the session open.
func (l *link) settle(class string) {
	if !retryable(class) || class == "not_sent/timeout" || l.ended == nil {
		return
	}
	t := time.NewTimer(grace)
	defer t.Stop()
	select {
	case <-l.ended:
	case <-t.C:
	}
}

// close ends the session at the stop.
func (l *link) close() {
	_ = l.c.Disconnect()
	if l.ended != nil {
		<-l.ended
	}
}

// do sends one GET and counts its outcome. An error comes with its class.
func (l *link) do(req *rscl.Request) (*rscl.Response, string, error) {
	limit := req.Timeout
	if limit == 0 {
		limit = requestTimeout
	}
	l.g.start(l.name+" GET "+req.Path, limit+grace)
	t0 := time.Now()
	resp, err := l.c.Do(req)
	took := time.Since(t0)
	l.g.done()
	l.sessReqs.Add(1)

	l.mu.Lock()
	defer l.mu.Unlock()
	l.st.Requests++
	if err != nil {
		class := requestClass(err)
		l.st.Errors[class]++
		if class == "" {
			l.pr.add(l.log, l.name, "GET %s: unclassified error after %v: %v", req.Path, took, err)
		} else {
			l.log.event("%s: GET %s: %s after %v (%v)", l.name, req.Path, class, took.Round(time.Millisecond), err)
		}
		return nil, class, err
	}
	l.st.OK++
	if v, ok := resp.Header("Content-Encoding"); ok && strings.EqualFold(v, "gzip") {
		l.st.Gzip++
	}
	if v, ok := resp.Header("Connection"); ok && strings.EqualFold(v, "close") {
		l.st.ConnectionClose++
		l.lastClose.Store(true)
		l.log.event("%s: GET %s: Connection: close after %d requests", l.name, req.Path, l.sessReqs.Load())
	}
	return resp, "", nil
}

func (l *link) snapshot() linkStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.st
	s.Errors = maps.Clone(l.st.Errors)
	s.Ends = maps.Clone(l.st.Ends)
	s.ConnectErrors = maps.Clone(l.st.ConnectErrors)
	return s
}
