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

package chaos

import (
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// echoServer echoes every connection until EOF and then closes it.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func start(t *testing.T, target string) *Proxy {
	t.Helper()
	p, err := New(target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func dial(t *testing.T, p *Proxy) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", p.Addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

// waitConns waits until the proxy has n open connections.
func waitConns(t *testing.T, p *Proxy, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for p.Conns() != n {
		if time.Now().After(deadline) {
			t.Fatalf("open connections = %d, want %d", p.Conns(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestForward(t *testing.T) {
	for name, cfg := range map[string]Config{
		"plain":        {},
		"byte by byte": {Chunk: 1},
		"random":       {Chunk: 100, Random: true},
		"delay":        {Delay: time.Millisecond, Jitter: time.Millisecond, Chunk: 4096},
	} {
		t.Run(name, func(t *testing.T) {
			p := start(t, echoServer(t))
			p.SetConfig(cfg)
			c := dial(t, p)
			msg := bytes.Repeat([]byte("0123456789"), 1000)
			go func() { _, _ = c.Write(msg) }()
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("echo: %v", err)
			}
		})
	}
}

func TestBandwidth(t *testing.T) {
	p := start(t, echoServer(t))
	p.SetConfig(Config{Bandwidth: 100 << 10, Chunk: 1024})
	c := dial(t, p)
	msg := make([]byte, 20<<10) // 0.2 s each way at 100 KiB/s
	start := time.Now()
	go func() { _, _ = c.Write(msg) }()
	if _, err := io.ReadFull(c, make([]byte, len(msg))); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Fatalf("took %v: bandwidth not limited", d)
	}
}

func TestFreeze(t *testing.T) {
	p := start(t, echoServer(t))
	c := dial(t, p)
	waitConns(t, p, 1)
	p.Freeze(Down)
	_, _ = c.Write([]byte("abc"))
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := c.Read(make([]byte, 3)); !errors.Is(err, net.ErrClosed) && !isTimeout(err) {
		t.Fatalf("read while frozen: %v", err)
	}
	p.Unfreeze(Down)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 3)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "abc" {
		t.Fatalf("after unfreeze: %q, %v", got, err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestCutAfter(t *testing.T) {
	for _, k := range []Kind{FIN, RST} {
		t.Run(map[Kind]string{FIN: "FIN", RST: "RST"}[k], func(t *testing.T) {
			p := start(t, echoServer(t))
			p.SetConfig(Config{Chunk: 3})
			c := dial(t, p)
			waitConns(t, p, 1)
			p.CutAfter(Down, 10, k)
			_, _ = c.Write(bytes.Repeat([]byte("x"), 100))
			var got []byte
			buf := make([]byte, 100)
			var err error
			for err == nil {
				var n int
				n, err = c.Read(buf)
				got = append(got, buf[:n]...)
			}
			switch k {
			case FIN:
				if len(got) != 10 || err != io.EOF {
					t.Fatalf("got %d bytes, %v; want 10, EOF", len(got), err)
				}
			case RST:
				if len(got) > 10 || !isReset(err) {
					t.Fatalf("got %d bytes, %v; want ≤ 10, ECONNRESET", len(got), err)
				}
			}
			waitConns(t, p, 0)
		})
	}
}

func TestCutNow(t *testing.T) {
	p := start(t, echoServer(t))
	c := dial(t, p)
	waitConns(t, p, 1)
	p.Freeze(Up)
	p.CutAfter(Up, 0, FIN)
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read = %v", err)
	}
	waitConns(t, p, 0)
	c2 := dial(t, p)
	waitConns(t, p, 1)
	p.Cut(RST)
	if _, err := c2.Read(make([]byte, 1)); !isReset(err) {
		t.Fatalf("read = %v", err)
	}
}

func TestHalfClose(t *testing.T) {
	p := start(t, echoServer(t))
	c := dial(t, p)
	_, _ = c.Write([]byte("bye"))
	_ = c.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "bye" {
		t.Fatalf("got %q, %v", got, err)
	}
	waitConns(t, p, 0)
}

func TestBlackHole(t *testing.T) {
	p := start(t, echoServer(t))
	p.BlackHole(true)
	c := dial(t, p)
	_, _ = c.Write([]byte("hello"))
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !isTimeout(err) {
		t.Fatalf("read = %v, want timeout", err)
	}
	p.BlackHole(false)
	c2 := dial(t, p)
	_, _ = c2.Write([]byte("x"))
	if _, err := io.ReadFull(c2, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if p.Accepted() != 2 {
		t.Fatalf("Accepted = %d", p.Accepted())
	}
	p.Cut(FIN) // also ends the swallowed connection
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("black hole after cut: %v", err)
	}
}

func TestTargetDown(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	p := start(t, addr)
	c := dial(t, p)
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("read succeeded without a target")
	}
}

func TestClose(t *testing.T) {
	p, err := New(echoServer(t))
	if err != nil {
		t.Fatal(err)
	}
	c := dial(t, p)
	waitConns(t, p, 1)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after Close = %v", err)
	}
	if _, err := net.Dial("tcp", p.Addr); err == nil {
		t.Fatal("dial after Close succeeded")
	}
}

// isReset reports a connection reset by the peer: ECONNRESET, or
// WSAECONNRESET (10054) on Windows, which errors.Is does not match with
// syscall.ECONNRESET.
func isReset(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == syscall.ECONNRESET || runtime.GOOS == "windows" && errno == 10054)
}
