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

// Command canary runs rscl against the public REST APIs of Binance (spot
// and USDⓈ-M futures), Coinbase and Kraken (testing L9, criterion R8):
//
//   - every request is repeated through net/http and the responses are
//     compared: the structure for data that changes over time, the content
//     for static data;
//   - an idle probe per host measures how long the exchange keeps an idle
//     connection and how it closes it (data for D17);
//   - every error is classified into a row of the outcome tables of the
//     architecture; an unclassified error, a mismatch or a hung request is
//     a problem, and any problem makes the run red.
//
// Output in ~/rscl-run/reports: the event log, metrics every 10 s, the idle
// samples, a summary every hour and at the end; mismatched pairs are kept in
// ~/rscl-run/mismatch.
//
//	go run ./internal/cmd/canary                    // until Ctrl+C
//	go run ./internal/cmd/canary -duration 15m      // nightly
//	go run ./internal/cmd/canary -hosts kraken -ladder 1s,1m
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
)

func main() {
	home, _ := os.UserHomeDir()
	var (
		names    = flag.String("hosts", "binance,fapi,coinbase,kraken", "hosts to run")
		out      = flag.String("out", filepath.Join(home, "rscl-run"), "run directory")
		duration = flag.Duration("duration", 0, "stop after this long; 0: until a signal")
		ladder   = flag.String("ladder", defaultLadder, "pauses of the idle probe")
		noProbe  = flag.Bool("no-probe", false, "do not run the idle probes")
		ua       = flag.String("ua", "rscl-canary", "User-Agent of both clients")
		every    = flag.Duration("sample", 10*time.Second, "metrics interval")
		summary  = flag.Duration("summary", time.Hour, "summary interval")
	)
	flag.Parse()

	hs, err := hostsByName(strings.Split(*names, ","))
	if err != nil {
		fail(err)
	}
	pauses, err := parseLadder(*ladder)
	if err != nil {
		fail(err)
	}
	if *noProbe {
		pauses = nil
	}
	var minPause time.Duration
	if len(pauses) > 0 {
		minPause = slices.Min(pauses)
	}
	for _, h := range hs {
		if h.weightLimit > 0 {
			if w, limit := h.weightPerMinute(minPause), h.weightLimit*budget/100; w > float64(limit) {
				fail(fmt.Errorf("%s: %.0f weight per minute is above %d%% of %d", h.name, w, budget, h.weightLimit))
			}
		}
	}
	reports := filepath.Join(*out, "reports")
	if err := os.MkdirAll(reports, 0o755); err != nil {
		fail(err)
	}
	stamp := time.Now().UTC().Format("20060102T150405")
	open := func(name string) *os.File {
		f, err := os.OpenFile(filepath.Join(reports, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			fail(err)
		}
		return f
	}
	events, metrics, samples := open("canary-events.log"), open("canary-metrics.jsonl"), open("canary-idle.jsonl")
	defer events.Close()
	defer metrics.Close()
	defer samples.Close()

	cn := &canary{
		out:     *out,
		ua:      *ua,
		log:     &eventLog{w: io.MultiWriter(events, os.Stdout)},
		samples: json.NewEncoder(samples),
	}
	cn.log.event("canary %s: hosts %s, ladder %v, output %s", stamp, *names, pauses, *out)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *duration > 0 {
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}

	f := start(cn, hs, pauses)
	report(ctx, f, json.NewEncoder(metrics), *every, *summary, reports, stamp)
	cn.log.event("stopping")
	f.stop()
	sum := f.summary(true)
	writeSummary(sum, reports, stamp, true)
	cn.log.event("stopped: %d problems, verdict %s", sum.Problems, sum.Verdict)
	if sum.Problems > 0 {
		os.Exit(1)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "canary:", err)
	os.Exit(2)
}

func parseLadder(s string) ([]time.Duration, error) {
	var out []time.Duration
	for _, f := range strings.Split(s, ",") {
		d, err := time.ParseDuration(strings.TrimSpace(f))
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("ladder: bad pause %q", f)
		}
		out = append(out, d)
	}
	return out, nil
}

// fleet is the running runners and probes.
type fleet struct {
	cn      *canary
	start   time.Time
	stopCh  chan struct{}
	runners []*runner
	probers []*prober
	done    []chan struct{}
	watch   chan struct{}
}

// start starts a runner per host, and a prober per host unless ladder is
// empty, and the watchdog of hung calls.
func start(cn *canary, hs []host, ladder []time.Duration) *fleet {
	f := &fleet{cn: cn, start: time.Now(), stopCh: make(chan struct{}), watch: make(chan struct{})}
	for _, h := range hs {
		r := newRunner(cn, h, f.stopCh)
		f.runners = append(f.runners, r)
		d := make(chan struct{})
		f.done = append(f.done, d)
		go r.run(d)
		if len(ladder) > 0 {
			p := newProber(cn, h, ladder, f.stopCh)
			f.probers = append(f.probers, p)
			d := make(chan struct{})
			f.done = append(f.done, d)
			go p.run(d)
		}
	}
	go f.watchdog()
	return f
}

func (f *fleet) links() []*link {
	var ls []*link
	for _, r := range f.runners {
		ls = append(ls, r.l)
	}
	for _, p := range f.probers {
		ls = append(ls, p.l)
	}
	return ls
}

// watchdog reports a call that outlives its deadline: a hung request.
func (f *fleet) watchdog() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-f.watch:
			return
		case now := <-t.C:
			for _, l := range f.links() {
				if what, ok := l.g.overdue(now); ok {
					l.pr.add(f.cn.log, l.name, "hung: %s", what)
				}
			}
		}
	}
}

func (f *fleet) stop() {
	close(f.stopCh)
	for _, d := range f.done {
		<-d
	}
	close(f.watch)
}

// metricsLine is one line of reports/canary-metrics.jsonl.
type metricsLine struct {
	Time       string            `json:"time"`
	Uptime     float64           `json:"uptime_s"`
	HeapInuse  uint64            `json:"heap_inuse"`
	Goroutines int               `json:"goroutines"`
	FDs        int               `json:"fds"`
	Hosts      map[string]hostMx `json:"hosts"`
}

type hostMx struct {
	Connected  bool       `json:"connected"`
	Pending    int        `json:"pending"`
	Requests   int64      `json:"requests"`
	Compared   int64      `json:"compared"`
	Mismatches int64      `json:"mismatches"`
	Sessions   int        `json:"sessions"`
	Weight     int64      `json:"used_weight,omitempty"`
	Rscl       [2]float64 `json:"rscl_p50_p99_ms"`
	Ref        [2]float64 `json:"nethttp_p50_p99_ms"`
	Probe      string     `json:"probe,omitempty"`
	Problems   int        `json:"problems"`
}

func openFDs() int {
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(fds)
}

// report writes metrics every interval and a summary every summary
// interval until ctx is done.
func report(ctx context.Context, f *fleet, enc *json.Encoder, every, summary time.Duration, dir, stamp string) {
	t := time.NewTicker(every)
	defer t.Stop()
	next := time.Now().Add(summary)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		_ = enc.Encode(f.metrics())
		if time.Now().After(next) {
			next = next.Add(summary)
			writeSummary(f.summary(false), dir, stamp, false)
		}
	}
}

func (f *fleet) metrics() metricsLine {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	line := metricsLine{
		Time:       time.Now().UTC().Format(time.RFC3339),
		Uptime:     seconds(time.Since(f.start)),
		HeapInuse:  m.HeapInuse,
		Goroutines: runtime.NumGoroutine(),
		FDs:        openFDs(),
		Hosts:      map[string]hostMx{},
	}
	for _, r := range f.runners {
		ls, rs := r.l.snapshot(), r.snapshot()
		n, _ := r.l.pr.snapshot()
		r.mu.Lock()
		w := r.weight
		r.mu.Unlock()
		line.Hosts[r.h.name] = hostMx{
			Connected: r.l.c.IsConnected(), Pending: r.l.c.Pending(),
			Requests: ls.Requests, Compared: rs.Compared, Mismatches: rs.Mismatches,
			Sessions: ls.Sessions, Weight: w, Rscl: rs.LatencyRscl, Ref: rs.LatencyRef, Problems: n,
		}
	}
	for _, p := range f.probers {
		mx := line.Hosts[p.h.name]
		ps := p.snapshot()
		mx.Probe = fmt.Sprintf("closes %d, idle min/p50/max %v s, survived ≤ %v s", ps.Kinds[kindClosed], ps.CloseIdle, ps.MaxSurvived)
		n, _ := p.l.pr.snapshot()
		mx.Problems += n
		line.Hosts[p.h.name] = mx
	}
	return line
}

// summaryDoc is a summary report.
type summaryDoc struct {
	Start    string                 `json:"start"`
	Time     string                 `json:"time"`
	Elapsed  string                 `json:"elapsed"`
	Final    bool                   `json:"final"`
	Problems int                    `json:"problems"`
	Verdict  string                 `json:"verdict"` // green or red
	Hosts    map[string]hostSummary `json:"hosts"`
}

type hostSummary struct {
	Compare       runStats    `json:"compare"`
	Client        linkStats   `json:"client"`
	Probe         *probeStats `json:"probe,omitempty"`
	ProbeClient   *linkStats  `json:"probe_client,omitempty"`
	Problems      int         `json:"problems"`
	FirstProblems []string    `json:"first_problems,omitempty"`
}

func (f *fleet) summary(final bool) summaryDoc {
	s := summaryDoc{
		Start:   f.start.UTC().Format(time.RFC3339),
		Time:    time.Now().UTC().Format(time.RFC3339),
		Elapsed: time.Since(f.start).Round(time.Second).String(),
		Final:   final,
		Hosts:   map[string]hostSummary{},
	}
	for _, r := range f.runners {
		n, first := r.l.pr.snapshot()
		s.Hosts[r.h.name] = hostSummary{Compare: r.snapshot(), Client: r.l.snapshot(), Problems: n, FirstProblems: first}
	}
	for _, p := range f.probers {
		h := s.Hosts[p.h.name]
		ps, ls := p.snapshot(), p.l.snapshot()
		h.Probe, h.ProbeClient = &ps, &ls
		n, first := p.l.pr.snapshot()
		h.Problems += n
		h.FirstProblems = append(h.FirstProblems, first...)
		s.Hosts[p.h.name] = h
	}
	for _, h := range s.Hosts {
		s.Problems += h.Problems
	}
	s.Verdict = "green"
	if s.Problems > 0 {
		s.Verdict = "red"
	}
	return s
}

func writeSummary(s summaryDoc, dir, stamp string, final bool) {
	data, _ := json.MarshalIndent(s, "", "  ")
	name := fmt.Sprintf("canary-%s-%s.json", stamp, time.Now().UTC().Format("20060102T1504"))
	if final {
		name = fmt.Sprintf("canary-%s-final.json", stamp)
	}
	_ = os.WriteFile(filepath.Join(dir, name), append(data, '\n'), 0o644)
}
