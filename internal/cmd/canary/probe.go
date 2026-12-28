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
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pequin/rscl"
)

// The idle probe measures how long an exchange keeps an idle connection
// and how it closes it (testing §10, for D17). On its own connection it
// sends a cheap request, then stays idle for a pause from the ladder and
// either sees the server close the connection during the pause or sends
// the next request. Each pause that survives moves up the ladder; a close
// starts a new connection at the bottom of the ladder.

// defaultLadder are the pauses of the probe (1 s … 30 min).
const defaultLadder = "1s,2s,5s,10s,15s,20s,30s,45s,1m,90s,2m,3m,5m,7m,10m,15m,20m,30m"

// Sample kinds of the probe.
const (
	kindClosed   = "closed"    // the server closed the idle connection during the pause
	kindSurvived = "survived"  // the request after the pause got its response
	kindSendRace = "send_race" // the request after the pause was not sent: the close came first (§4.4)
	kindLost     = "lost"      // the request after the pause was sent, and the connection broke
	kindTimeout  = "timeout"   // the request after the pause got no answer in time: a silent drop
	kindError    = "error"     // any other outcome of the request after the pause
)

// idleSample is one line of reports/canary-idle.jsonl.
type idleSample struct {
	Time     string  `json:"time"`
	Host     string  `json:"host"`
	Kind     string  `json:"kind"`
	Pause    float64 `json:"pause_s"`
	Idle     float64 `json:"idle_s"`           // from the end of the last response to the close or the failure
	How      string  `json:"how,omitempty"`    // the end of the session or the request error
	ConnClos bool    `json:"conn_close"`       // the last response had Connection: close
	Age      float64 `json:"session_age_s"`    // the age of the connection at the event
	Requests int64   `json:"session_requests"` // requests the connection carried
	Remote   string  `json:"remote,omitempty"` // the server address
}

// probeStats sum up the samples.
type probeStats struct {
	Kinds       map[string]int `json:"kinds"`
	CloseHow    map[string]int `json:"close_how"`
	CloseIdle   [3]float64     `json:"close_idle_min_p50_max_s"`
	MaxSurvived float64        `json:"max_survived_pause_s"`
	closeIdle   []float64
}

type prober struct {
	cn     *canary
	h      host
	l      *link
	ladder []time.Duration
	last   time.Time // the end of the last response
	remote string

	mu sync.Mutex
	st probeStats
}

func newProber(cn *canary, h host, ladder []time.Duration, stop chan struct{}) *prober {
	return &prober{
		cn:     cn,
		h:      h,
		l:      newLink(h.name+"/probe", h.url, cn.ua, cn.log, stop),
		ladder: ladder,
		st:     probeStats{Kinds: map[string]int{}, CloseHow: map[string]int{}},
	}
}

func (p *prober) run(done chan<- struct{}) {
	defer close(done)
	defer p.l.close()
	i := 0
	for {
		if !p.l.c.IsConnected() {
			if !p.l.connect() {
				return
			}
			i = 0
			p.remote = ""
			if ra := p.l.c.Info().RemoteAddr; ra != nil {
				p.remote = ra.String()
			}
			if _, ok := p.request(); !ok {
				if !p.l.sl.sleep(minBackoff) {
					return
				}
				continue
			}
		}
		pause := p.ladder[i]
		t := time.NewTimer(pause)
		select {
		case <-p.l.sl.stop:
			t.Stop()
			return
		case <-p.l.ended:
			t.Stop()
			if p.l.sl.stopping() {
				return
			}
			p.record(kindClosed, pause, p.l.endAt, waitClass(p.l.endErr))
		case <-t.C:
			class, ok := p.request()
			p.l.settle(class)
			switch {
			case ok:
				p.record(kindSurvived, pause, time.Time{}, "")
				i = (i + 1) % len(p.ladder)
			case strings.HasPrefix(class, "not_sent/server_closed"):
				p.record(kindSendRace, pause, time.Now(), class)
			case strings.HasPrefix(class, "lost/"):
				p.record(kindLost, pause, time.Now(), class)
			case class == "timeout_sent":
				p.record(kindTimeout, pause, time.Now(), class)
			default:
				p.record(kindError, pause, time.Now(), class)
			}
		}
	}
}

// request sends the probe's request; the error class if it fails.
func (p *prober) request() (string, bool) {
	resp, class, err := p.l.do(&rscl.Request{Method: "GET", Path: p.h.probe})
	if err != nil {
		return class, false
	}
	resp.Release()
	p.last = time.Now()
	return "", true
}

// record writes a sample: at is the time of the close or failure (zero
// for a survived pause).
func (p *prober) record(kind string, pause time.Duration, at time.Time, how string) {
	s := idleSample{
		Time:     time.Now().UTC().Format(time.RFC3339Nano),
		Host:     p.h.name,
		Kind:     kind,
		Pause:    seconds(pause),
		How:      how,
		ConnClos: p.l.lastClose.Load(),
		Age:      seconds(time.Since(p.l.sessStart)),
		Requests: p.l.sessReqs.Load(),
		Remote:   p.remote,
	}
	if !at.IsZero() {
		s.Idle = seconds(at.Sub(p.last))
	} else {
		s.Idle = seconds(pause)
	}
	p.cn.sample(s)
	p.cn.log.event("%s/probe: %s after %.3fs idle (pause %v) %s", p.h.name, kind, s.Idle, pause, how)

	p.mu.Lock()
	defer p.mu.Unlock()
	p.st.Kinds[kind]++
	switch kind {
	case kindClosed:
		p.st.CloseHow[how]++
		p.st.closeIdle = append(p.st.closeIdle, s.Idle)
	case kindSurvived:
		p.st.MaxSurvived = max(p.st.MaxSurvived, s.Pause)
	}
}

func (p *prober) snapshot() probeStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.st
	s.Kinds = maps.Clone(p.st.Kinds)
	s.CloseHow = maps.Clone(p.st.CloseHow)
	if n := len(p.st.closeIdle); n > 0 {
		c := slices.Clone(p.st.closeIdle)
		slices.Sort(c)
		s.CloseIdle = [3]float64{c[0], quantile(c, 0.5), c[n-1]}
	}
	s.closeIdle = nil
	return s
}
