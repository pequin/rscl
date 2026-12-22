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

// Package chaos is a TCP proxy that injects network faults between a
// client and a server: delay, bandwidth limits, fragmentation into small
// chunks, a frozen (half-open) connection, FIN or RST at a chosen byte, a
// black hole. Tests and the soak run route the client through it.
package chaos

import (
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

// Dir is a direction of the stream.
type Dir int

const (
	Up   Dir = iota // client → server
	Down            // server → client
)

// Kind is how a connection is cut.
type Kind int

const (
	FIN Kind = iota // graceful close: the peers read EOF
	RST             // abortive close: SO_LINGER 0, the peers get a reset
)

// Config shapes the forwarding. The zero value forwards as fast as
// possible.
type Config struct {
	Delay     time.Duration // added before every chunk
	Jitter    time.Duration // random extra delay in [0, Jitter)
	Bandwidth int           // bytes per second in each direction; 0 means unlimited
	Chunk     int           // largest chunk written at once; 0 means as read, 1 means byte by byte
	Random    bool          // random chunk sizes in [1, Chunk]
}

// Proxy forwards connections from Addr to the target.
type Proxy struct {
	Addr string // host:port to dial instead of the target

	target string
	ln     net.Listener
	wg     sync.WaitGroup

	mu        sync.Mutex
	cfg       Config
	links     map[*link]struct{}
	blackHole bool
	accepted  int
	closed    bool
}

// New starts a proxy on a free loopback port in front of target.
func New(target string) (*Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{Addr: ln.Addr().String(), target: target, ln: ln, links: map[*link]struct{}{}}
	p.wg.Add(1)
	go p.serve()
	return p, nil
}

// Close stops the proxy and cuts every connection with FIN.
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.closed = true
	links := p.snapshot()
	p.mu.Unlock()
	err := p.ln.Close()
	for _, l := range links {
		l.cut(FIN)
	}
	p.wg.Wait()
	return err
}

// SetConfig changes the forwarding of current and new connections.
func (p *Proxy) SetConfig(c Config) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cfg = c
}

func (p *Proxy) config() Config {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg
}

// BlackHole makes the proxy accept new connections and never answer or
// forward them, until it is turned off.
func (p *Proxy) BlackHole(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.blackHole = on
}

// Accepted returns the number of accepted client connections.
func (p *Proxy) Accepted() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.accepted
}

// Conns returns the number of open connections.
func (p *Proxy) Conns() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.links)
}

// Freeze stops forwarding in direction d on every open connection without
// closing anything: a half-open connection. Unfreeze resumes it.
func (p *Proxy) Freeze(d Dir) { p.each(func(l *link) { l.pumps[d].gate.set(true) }) }

// Unfreeze resumes forwarding in direction d.
func (p *Proxy) Unfreeze(d Dir) { p.each(func(l *link) { l.pumps[d].gate.set(false) }) }

// Cut closes every open connection at once.
func (p *Proxy) Cut(k Kind) { p.each(func(l *link) { l.cut(k) }) }

// CutAfter closes every open connection after n more bytes have been
// forwarded in direction d. The bytes after them are dropped, although
// the sender's kernel has accepted them.
func (p *Proxy) CutAfter(d Dir, n int64, k Kind) {
	p.each(func(l *link) { l.pumps[d].cutAfter(n, k) })
}

func (p *Proxy) each(fn func(*link)) {
	p.mu.Lock()
	links := p.snapshot()
	p.mu.Unlock()
	for _, l := range links {
		fn(l)
	}
}

func (p *Proxy) snapshot() []*link {
	links := make([]*link, 0, len(p.links))
	for l := range p.links {
		links = append(links, l)
	}
	return links
}

func (p *Proxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		p.accepted++
		hole, closed := p.blackHole, p.closed
		p.mu.Unlock()
		if closed {
			c.Close()
			continue
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			if hole {
				p.swallow(c)
				return
			}
			p.forward(c)
		}()
	}
}

// swallow reads and discards everything until the proxy closes or the
// client gives up.
func (p *Proxy) swallow(c net.Conn) {
	l := &link{client: c}
	l.pumps[Up].link, l.pumps[Down].link = l, l
	if !p.add(l) {
		c.Close()
		return
	}
	defer p.remove(l)
	_, _ = io.Copy(io.Discard, c)
	c.Close()
}

func (p *Proxy) forward(c net.Conn) {
	s, err := net.Dial("tcp", p.target)
	if err != nil {
		c.Close()
		return
	}
	l := &link{client: c, server: s}
	l.pumps[Up] = pump{link: l, src: c, dst: s, cutAt: -1}
	l.pumps[Down] = pump{link: l, src: s, dst: c, cutAt: -1}
	if !p.add(l) {
		c.Close()
		s.Close()
		return
	}
	defer p.remove(l)
	var wg sync.WaitGroup
	for d := range l.pumps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.pumps[d].run(p)
		}()
	}
	wg.Wait()
	l.cut(FIN)
}

func (p *Proxy) add(l *link) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.links[l] = struct{}{}
	return true
}

func (p *Proxy) remove(l *link) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.links, l)
}

// link is one proxied connection.
type link struct {
	client, server net.Conn
	pumps          [2]pump
	once           sync.Once
}

// cut closes both sides once. FIN first shuts down writing so that the
// peers read EOF after what was forwarded.
func (l *link) cut(k Kind) {
	l.once.Do(func() {
		for _, c := range []net.Conn{l.client, l.server} {
			if c == nil {
				continue
			}
			tc, _ := c.(*net.TCPConn)
			switch {
			case tc != nil && k == RST:
				_ = tc.SetLinger(0)
			case tc != nil:
				_ = tc.CloseWrite()
			}
			c.Close()
		}
		for d := range l.pumps {
			l.pumps[d].gate.set(false) // release a frozen pump
		}
	})
}

// pump forwards one direction.
type pump struct {
	link     *link
	src, dst net.Conn
	gate     gate

	mu      sync.Mutex
	cutAt   int64 // bytes left before the cut; -1: no cut
	cutKind Kind
}

func (u *pump) cutAfter(n int64, k Kind) {
	u.mu.Lock()
	u.cutAt, u.cutKind = n, k
	u.mu.Unlock()
	if n == 0 {
		u.link.cut(k)
	}
}

// take limits b to the bytes left before a cut. It reports whether the
// connection must be cut after writing the result.
func (u *pump) take(b []byte) ([]byte, bool, Kind) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.cutAt < 0 {
		return b, false, 0
	}
	if int64(len(b)) >= u.cutAt {
		b = b[:u.cutAt]
		u.cutAt = 0
		return b, true, u.cutKind
	}
	u.cutAt -= int64(len(b))
	return b, false, 0
}

func (u *pump) run(p *Proxy) {
	buf := make([]byte, 32<<10)
	for {
		n, err := u.src.Read(buf)
		if n > 0 && !u.send(p, buf[:n]) {
			return
		}
		if err != nil {
			// Pass EOF on as a half close; any other error ends the link.
			if tc, ok := u.dst.(*net.TCPConn); ok && errors.Is(err, io.EOF) {
				_ = tc.CloseWrite()
				return
			}
			u.link.cut(FIN)
			return
		}
	}
}

// send forwards b in chunks shaped by the config.
func (u *pump) send(p *Proxy, b []byte) bool {
	for len(b) > 0 {
		cfg := p.config()
		n := len(b)
		if cfg.Chunk > 0 && n > cfg.Chunk {
			n = cfg.Chunk
		}
		if cfg.Random && n > 1 {
			n = 1 + rand.IntN(n)
		}
		chunk := b[:n]
		b = b[n:]

		u.gate.wait()
		if d := cfg.Delay + jitter(cfg.Jitter) + pace(cfg.Bandwidth, n); d > 0 {
			time.Sleep(d)
		}
		chunk, cut, kind := u.take(chunk)
		if len(chunk) > 0 {
			if _, err := u.dst.Write(chunk); err != nil {
				u.link.cut(FIN)
				return false
			}
		}
		if cut {
			u.link.cut(kind)
			return false
		}
	}
	return true
}

func jitter(j time.Duration) time.Duration {
	if j <= 0 {
		return 0
	}
	return rand.N(j)
}

// pace is the time n bytes take at bandwidth bytes per second.
func pace(bandwidth, n int) time.Duration {
	if bandwidth <= 0 {
		return 0
	}
	return time.Duration(int64(n) * int64(time.Second) / int64(bandwidth))
}

// gate blocks a pump while the direction is frozen.
type gate struct {
	mu     sync.Mutex
	frozen bool
	open   chan struct{} // closed when unfrozen; nil while never frozen
}

func (g *gate) set(frozen bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case frozen && !g.frozen:
		g.frozen = true
		g.open = make(chan struct{})
	case !frozen && g.frozen:
		g.frozen = false
		close(g.open)
	}
}

func (g *gate) wait() {
	g.mu.Lock()
	if !g.frozen {
		g.mu.Unlock()
		return
	}
	c := g.open
	g.mu.Unlock()
	<-c
}
