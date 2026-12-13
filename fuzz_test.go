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
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func mustGzipSeed(data []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(data)
	_ = zw.Close()
	return buf.Bytes()
}

func FuzzParseResponse(f *testing.F) {
	gzHello := mustGzipSeed([]byte(`{"ok":true}`))
	seeds := [][]byte{
		[]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"),
		[]byte("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok"),
		[]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0\r\nX-T: 1\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"),
		[]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\nHTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n"),
		append([]byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: "+strconv.Itoa(len(gzHello))+"\r\n\r\n"), gzHello...),
		[]byte("HTTP/1.0 200 OK\r\n\r\nclose-delimited"),
		[]byte("HTTP/1.1 100 Continue\r\nContent-Length: 47\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nSMUGGLED!"),
		[]byte("HTTP/1.1 204 No Content\r\nContent-Length: 12\r\n\r\nsmuggled1234"),
		[]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 0\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip, br\r\nContent-Length: 0\r\n\r\n"),
		[]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"),
	}
	for i, s := range seeds {
		f.Add(s, uint8(i), uint8(i)) //nolint:gosec // G115: bounded seed index modulo cast for fuzz corpus
	}

	fuzzMethods := [...]string{"GET", "HEAD", "POST", "DELETE", "PUT"}
	bufSizes := [...]int{16, 64, 512, 4096, defaultReadBufferSize}

	f.Fuzz(func(t *testing.T, wire []byte, methodSel, bufSel uint8) {
		method := fuzzMethods[int(methodSel)%len(fuzzMethods)]
		bufSize := bufSizes[int(bufSel)%len(bufSizes)]
		br := bufio.NewReaderSize(bytes.NewReader(wire), bufSize)

		var (
			st      parseState
			dec     bodyDecoder
			scratch []byte
		)
		for step := 0; step < 4; step++ {
			resp := acquireResponse()
			enc, closeAfter, err := parseResponse(br, method, resp, &scratch, &st)
			if err == nil && enc != "" {
				resp.Body, err = dec.decode(resp.Body, scratch, enc)
			}
			if cap(scratch) > defaultMaxPooledBodyCap {
				scratch = nil
			} else {
				scratch = scratch[:0]
			}
			if err != nil {
				if !errors.Is(err, ErrProtocol) &&
					!errors.Is(err, ErrResponseTooLarge) &&
					!errors.Is(err, ErrConnectionClosed) &&
					!errors.Is(err, ErrTimeout) {
					resp.Release()
					t.Fatalf("unexpected sentinel error: %v", err)
				}
				resp.Release()
				resp.Release()
				return
			}
			if resp.StatusCode < 200 || resp.StatusCode > 599 {
				resp.Release()
				t.Fatalf("unexpected final status code %d", resp.StatusCode)
			}
			if int64(len(resp.Body)) > defaultMaxBodySize {
				resp.Release()
				t.Fatalf("body length %d exceeds max %d", len(resp.Body), defaultMaxBodySize)
			}
			if (method == "HEAD" || resp.StatusCode == 204 || resp.StatusCode == 304) && len(resp.Body) != 0 {
				resp.Release()
				t.Fatalf("non-empty body (%d bytes) for %s %d", len(resp.Body), method, resp.StatusCode)
			}
			_ = resp.Header("Content-Type")
			_ = resp.Header("Content-Encoding")
			_ = resp.Header("Connection")
			resp.Release()
			resp.Release()
			if closeAfter {
				return
			}
		}
	})
}

func FuzzGzipBodyDecoder(f *testing.F) {
	single := mustGzipSeed([]byte(`{"symbol":"BTCUSDT","price":"100000.00"}`))
	part2 := mustGzipSeed([]byte(`-member-two`))
	multi := append(append([]byte(nil), single...), part2...)
	forgedISIZE := []byte("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x00\x00\x00\x00\x00\x00\x00\x01")
	recoveryStream := mustGzipSeed([]byte("recovery-ok"))

	seeds := [][]byte{
		{},
		single,
		multi,
		forgedISIZE,
		append(append([]byte(nil), single...), 'x'),
		append(append([]byte(nil), single...), "0123456789abcdef"...),
		single[:10],
	}
	for i, s := range seeds {
		f.Add(s, uint8(i)) //nolint:gosec // G115: bounded seed index modulo cast for fuzz corpus
	}

	codings := [...]string{"gzip", "x-gzip", "GZIP", "identity", "", "br", "gzip, br", "zstd"}

	f.Fuzz(func(t *testing.T, data []byte, encSel uint8) {
		enc := codings[int(encSel)%len(codings)]
		var dec bodyDecoder
		dst := make([]byte, 0, 32)
		out, err := dec.decode(dst, data, enc)

		gz, encErr := isGzipEncoding(enc)
		switch {
		case encErr != nil:
			if !errors.Is(err, ErrProtocol) {
				t.Fatalf("unsupported encoding %q: err = %v, want ErrProtocol", enc, err)
			}
		case !gz:
			if err != nil || !bytes.Equal(out, data) {
				t.Fatalf("identity encoding %q: err = %v, match = %v", enc, err, bytes.Equal(out, data))
			}
		case len(data) == 0:
			if err != nil || len(out) != 0 {
				t.Fatalf("empty gzip body: err = %v, len = %d", err, len(out))
			}
		default:
			zr, stdErr := gzip.NewReader(bytes.NewReader(data))
			var stdOut []byte
			var tooLarge bool
			if stdErr == nil {
				stdOut, stdErr = io.ReadAll(io.LimitReader(zr, defaultMaxBodySize+1))
				if int64(len(stdOut)) > defaultMaxBodySize {
					tooLarge = true
				} else if stdErr == nil {
					stdErr = zr.Close()
				}
			}
			switch {
			case tooLarge:
				if !errors.Is(err, ErrResponseTooLarge) {
					t.Fatalf("oversized gzip: err = %v, want ErrResponseTooLarge", err)
				}
			case stdErr != nil:
				if !errors.Is(err, ErrProtocol) {
					t.Fatalf("corrupt gzip (%v): err = %v, want ErrProtocol", stdErr, err)
				}
			default:
				if err != nil || !bytes.Equal(out, stdOut) {
					t.Fatalf("valid gzip mismatch: err = %v, got %d bytes, want %d bytes", err, len(out), len(stdOut))
				}
			}
		}

		recOut, recErr := dec.decode(nil, recoveryStream, "gzip")
		if recErr != nil || string(recOut) != "recovery-ok" {
			t.Fatalf("decoder failed to recover on subsequent valid stream: err=%v out=%q", recErr, recOut)
		}
	})
}

func FuzzRequestEncodingAndBaseURL(f *testing.F) {
	f.Add("https://api.example.com", "/v1/depth", "X-Api-Key", "k1", "symbol", "BTC USDT", []byte(`{"a":1}`), uint8(0))
	f.Add("http://[::1]:8080/", "/v1/coins/BTC%2FUSDT", "content-type", "application/json", "ts", "1", []byte{}, uint8(2))
	f.Add("https://[fe80::1%25eth0]:443", "/%", "Host", "evil", "", "v", []byte("x"), uint8(1))
	f.Add("http://0%250", "/a?b=1", "X-Bad", "a\r\nb: 1", "k", "100%", []byte("body"), uint8(3))
	f.Add("http://0:%25:1", "/ok", "X-Custom", "a\tb", "k&1", "v=2", []byte(nil), uint8(0))

	reqMethods := [...]string{"GET", "DELETE", "POST", "PUT"}
	const sentinelReq = "GET /__sentinel HTTP/1.1\r\nHost: sentinel.example\r\n\r\n"

	f.Fuzz(func(t *testing.T, rawURL, path, hName, hVal, qKey, qVal string, body []byte, methodSel uint8) {
		if got, want := string(appendQueryEscape(nil, qKey)), url.QueryEscape(qKey); got != want {
			t.Fatalf("appendQueryEscape(%q) = %q, want %q", qKey, got, want)
		}
		if got, want := string(appendQueryEscape(nil, qVal)), url.QueryEscape(qVal); got != want {
			t.Fatalf("appendQueryEscape(%q) = %q, want %q", qVal, got, want)
		}

		_, secretErr := parseBaseURL("https://u:S3CR3T_T0K3N@example.com/" + path)
		if !errors.Is(secretErr, ErrInvalidURL) {
			t.Fatalf("userinfo URL err = %v, want ErrInvalidURL", secretErr)
		}
		if strings.Contains(secretErr.Error(), "S3CR3T_T0K3N") {
			t.Fatalf("parseBaseURL error %q leaked credentials", secretErr.Error())
		}

		ep, urlErr := parseBaseURL(rawURL)
		if urlErr != nil {
			if !errors.Is(urlErr, ErrInvalidURL) {
				t.Fatalf("parseBaseURL(%q) err = %v, want ErrInvalidURL", rawURL, urlErr)
			}
			ep = endpoint{hostHeader: "api.example.com"}
		} else if ep.addr == "" || ep.hostHeader == "" || ep.serverName == "" ||
			strings.ContainsAny(ep.hostHeader, " \t\r\n/%@") {
			t.Fatalf("parseBaseURL(%q) produced invalid endpoint %+v", rawURL, ep)
		}

		var ch, rh Header
		ch.Set("x-client", "1")
		rh.Set(hName, hVal)
		var q Query
		if qKey != "" || (methodSel&0x80) != 0 {
			q.Set(qKey, qVal)
		}
		method := reqMethods[int(methodSel&0x7f)%len(reqMethods)]

		wire, err := appendRequest(nil, method, ep.hostHeader, path, &ch, &rh, &q, body)
		if err != nil {
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("appendRequest err = %v, want ErrInvalidRequest", err)
			}
			if len(wire) != 0 {
				t.Fatalf("appendRequest mutated dst on error: %d bytes", len(wire))
			}
			return
		}

		combined := make([]byte, 0, len(wire)+len(sentinelReq))
		combined = append(combined, wire...)
		combined = append(combined, sentinelReq...)
		br := bufio.NewReader(bytes.NewReader(combined))

		req1, rerr := http.ReadRequest(br)
		if rerr != nil {
			t.Fatalf("net/http rejected serialized request (%q): %v\nwire:\n%q", path, rerr, wire)
		}
		gotBody, berr := io.ReadAll(req1.Body)
		_ = req1.Body.Close()
		if berr != nil {
			t.Fatalf("reading serialized request body failed: %v", berr)
		}
		if req1.Method != method || req1.Host != ep.hostHeader {
			t.Fatalf("parsed method/host = %s/%q, want %s/%q", req1.Method, req1.Host, method, ep.hostHeader)
		}
		if method == "POST" || method == "PUT" {
			if !bytes.Equal(gotBody, body) {
				t.Fatalf("parsed body mismatch: got %d bytes, want %d bytes", len(gotBody), len(body))
			}
		} else if len(gotBody) != 0 {
			t.Fatalf("%s request carried unexpected %d-byte body", method, len(gotBody))
		}

		req2, rerr2 := http.ReadRequest(br)
		if rerr2 != nil {
			t.Fatalf("trailing sentinel request corrupted (framing split): %v\nwire:\n%q", rerr2, wire)
		}
		_ = req2.Body.Close()
		if req2.Method != "GET" || req2.URL.Path != "/__sentinel" || req2.Host != "sentinel.example" {
			t.Fatalf("unexpected sentinel request: %s %s host=%q", req2.Method, req2.URL.Path, req2.Host)
		}
	})
}
