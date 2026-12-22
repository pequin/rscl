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
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// benchServer answers /small with 64 bytes and /gzip with 1 MB of JSON
// compressed with gzip.
func benchServer(b *testing.B) *httptest.Server {
	small := []byte(strings.Repeat("x", 64))
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write([]byte(strings.Repeat(`{"symbol":"BTCUSDT","price":"97000.01","qty":"0.5"},`, 1<<20/52)))
	zw.Close()
	big := z.Bytes()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gzip" {
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(big)
			return
		}
		w.Write(small)
	}))
	b.Cleanup(srv.Close)
	return srv
}

func benchRscl(b *testing.B, url, path string, parallel bool) {
	c := New(url)
	if err := c.Connect(); err != nil {
		b.Fatal(err)
	}
	defer c.Abort()
	one := func() {
		resp, err := c.Get(path, nil)
		if err != nil {
			b.Fatal(err)
		}
		resp.Release()
	}
	one()
	b.ReportAllocs()
	b.ResetTimer()
	if !parallel {
		for b.Loop() {
			one()
		}
		return
	}
	b.SetParallelism(100 / max(1, runtime.GOMAXPROCS(0)))
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			one()
		}
	})
}

func benchNetHTTP(b *testing.B, url, path string, parallel bool) {
	tr := &http.Transport{MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, ForceAttemptHTTP2: false}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	one := func() {
		resp, err := client.Get(url + path)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadAll(resp.Body); err != nil {
			b.Fatal(err)
		}
		resp.Body.Close()
	}
	one()
	b.ReportAllocs()
	b.ResetTimer()
	if !parallel {
		for b.Loop() {
			one()
		}
		return
	}
	b.SetParallelism(100 / max(1, runtime.GOMAXPROCS(0)))
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			one()
		}
	})
}

// BenchmarkGet compares rscl with net/http over one keep-alive connection
// on loopback (rscl_testing.md §9).
func BenchmarkGet(b *testing.B) {
	srv := benchServer(b)
	for _, tt := range []struct {
		name     string
		path     string
		parallel bool
	}{
		{"64B", "/small", false},
		{"1MB-gzip", "/gzip", false},
		{"64B-100-goroutines", "/small", true},
	} {
		b.Run(tt.name+"/rscl", func(b *testing.B) { benchRscl(b, srv.URL, tt.path, tt.parallel) })
		b.Run(tt.name+"/net-http", func(b *testing.B) { benchNetHTTP(b, srv.URL, tt.path, tt.parallel) })
	}
}

// quietServer answers every GET with response and allocates nothing per
// request, so allocation counts in tests are the client's.
func quietServer(t testing.TB, response string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { ln.Close(); <-done })
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		resp := []byte(response)
		buf := make([]byte, 64<<10)
		n := 0
		for {
			m, err := conn.Read(buf[n:])
			if err != nil {
				return
			}
			n += m
			for {
				i := bytes.Index(buf[:n], []byte("\r\n\r\n"))
				if i < 0 {
					break
				}
				n = copy(buf, buf[i+4:n])
				if _, err := conn.Write(resp); err != nil {
					return
				}
			}
		}
	}()
	return "http://" + ln.Addr().String()
}

// R9: no allocation per request in the steady state, except what the
// caller does.
func TestSteadyStateAllocs(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops items under the race detector")
	}
	z := gzipped(strings.Repeat(`{"p":"1.0","q":"2.0"},`, 500))
	for name, response := range map[string]string{
		"plain":   "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Tue, 22 Dec 2026 22:00:00 GMT\r\nX-Mbx-Used-Weight-1m: 7\r\nContent-Length: 2\r\n\r\n{}",
		"gzip":    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: " + strconv.Itoa(len(z)) + "\r\n\r\n" + z,
		"chunked": "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			c := connect(t, quietServer(t, response))
			q := new(Query).Set("symbol", "BTCUSDT").Set("limit", "100")
			var err error
			get := func() {
				var resp *Response
				resp, err = c.Get("/api/v3/depth", q)
				if err == nil {
					resp.Release()
				}
			}
			for range 100 {
				get()
			}
			allocs := testing.AllocsPerRun(1000, get)
			if err != nil {
				t.Fatal(err)
			}
			if allocs != 0 {
				t.Errorf("%v allocations per request", allocs)
			}
		})
	}
}
