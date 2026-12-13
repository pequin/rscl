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
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
)

type parsed struct {
	resp       *Response
	scratch    []byte
	enc        string
	closeAfter bool
	err        error
}

func parseRaw(t *testing.T, method, raw string) parsed {
	t.Helper()
	br := bufio.NewReaderSize(strings.NewReader(raw), defaultReadBufferSize)
	return parseFrom(t, br, method)
}

func parseFrom(t *testing.T, br *bufio.Reader, method string) parsed {
	t.Helper()
	p := parsed{resp: acquireResponse()}
	t.Cleanup(p.resp.Release)
	p.enc, p.closeAfter, p.err = parseResponse(br, method, p.resp, &p.scratch, nil)
	return p
}

func mustParse(t *testing.T, method, raw string) parsed {
	t.Helper()
	p := parseRaw(t, method, raw)
	if p.err != nil {
		t.Fatalf("parseResponse: %v", p.err)
	}
	return p
}

func TestParseContentLength(t *testing.T) {
	p := mustParse(t, "GET", "HTTP/1.1 200 OK\r\n"+
		"content-type:  application/json \r\n"+
		"X-MBX-USED-WEIGHT: 10\r\n"+
		"Content-Length: 5\r\n"+
		"\r\n"+
		"hello")
	if p.resp.StatusCode != 200 || string(p.resp.Body) != "hello" {
		t.Fatalf("status/body = %d/%q", p.resp.StatusCode, p.resp.Body)
	}
	if got := p.resp.Header("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := p.resp.Header("x-mbx-used-weight"); got != "10" {
		t.Errorf("X-Mbx-Used-Weight = %q", got)
	}
	if p.resp.headers[1].name != "X-Mbx-Used-Weight" {
		t.Errorf("header name not canonicalized: %q", p.resp.headers[1].name)
	}
	if p.closeAfter || p.enc != "" {
		t.Errorf("closeAfter/enc = %v/%q", p.closeAfter, p.enc)
	}
}

func TestParseEmptyReasonPhrase(t *testing.T) {
	for _, line := range []string{"HTTP/1.1 404 \r\n", "HTTP/1.1 404\r\n"} {
		p := mustParse(t, "GET", line+"Content-Length: 0\r\n\r\n")
		if p.resp.StatusCode != 404 {
			t.Errorf("%q: status = %d", line, p.resp.StatusCode)
		}
	}
}

func TestParseHTTP10ClosesAfter(t *testing.T) {
	p := mustParse(t, "GET", "HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
	if !p.closeAfter || string(p.resp.Body) != "ok" {
		t.Fatalf("closeAfter/body = %v/%q", p.closeAfter, p.resp.Body)
	}
}

func TestParseConnectionClose(t *testing.T) {
	p := mustParse(t, "GET", "HTTP/1.1 200 OK\r\nConnection: Keep-Alive, CLOSE\r\nContent-Length: 0\r\n\r\n")
	if !p.closeAfter {
		t.Fatal("Connection: close not detected")
	}
	p = mustParse(t, "GET", "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n")
	if p.closeAfter {
		t.Fatal("keep-alive response marked closeAfter")
	}
}

func TestParseInterimResponses(t *testing.T) {
	p := mustParse(t, "POST", "HTTP/1.1 100 Continue\r\nX-Interim: 1\r\n\r\n"+
		"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n"+
		"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok")
	if p.resp.StatusCode != 201 || string(p.resp.Body) != "ok" {
		t.Fatalf("status/body = %d/%q", p.resp.StatusCode, p.resp.Body)
	}
	if p.resp.Header("X-Interim") != "" || p.resp.Header("Link") != "" {
		t.Fatal("interim headers leaked into final response")
	}
	if len(p.resp.headers) != 1 {
		t.Fatalf("headers = %+v", p.resp.headers)
	}
}

func TestParseSwitchingProtocolsRejected(t *testing.T) {
	p := parseRaw(t, "GET", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
	if !errors.Is(p.err, ErrProtocol) {
		t.Fatalf("err = %v, want ErrProtocol", p.err)
	}
}

func TestParseInterimBudgetAndHTTP10InterimRejected(t *testing.T) {
	p := parseRaw(t, "POST", "HTTP/1.0 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	if !errors.Is(p.err, ErrProtocol) {
		t.Fatalf("HTTP/1.0 100 Continue: err = %v, want ErrProtocol", p.err)
	}

	// Each 103 block is well under 64 KiB on its own, but together they
	// exceed the shared defaultMaxHeaderBytes budget.
	hint := "HTTP/1.1 103 Early Hints\r\nLink: <" + strings.Repeat("a", 8192) + ">; rel=preload\r\n\r\n"
	var raw strings.Builder
	for i := 0; i < 10; i++ {
		raw.WriteString(hint)
	}
	raw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	p = parseRaw(t, "GET", raw.String())
	if !errors.Is(p.err, ErrResponseTooLarge) {
		t.Fatalf("cumulative interim headers: err = %v, want ErrResponseTooLarge", p.err)
	}
}

func TestParseNoBodyResponses(t *testing.T) {
	cases := []struct {
		method string
		raw    string
	}{
		{"HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"},
		{"HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n"},
		{"HEAD", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"},
		{"GET", "HTTP/1.1 204 No Content\r\n\r\n"},
		{"GET", "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"},
		{"GET", "HTTP/1.1 304 Not Modified\r\nContent-Length: 99999999999\r\n\r\n"},
		{"GET", "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n"},
	}
	for _, tc := range cases {
		br := bufio.NewReader(strings.NewReader(tc.raw + "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"))
		p := parseFrom(t, br, tc.method)
		if p.err != nil || len(p.resp.Body) != 0 || p.closeAfter {
			t.Fatalf("%q: err/body/close = %v/%q/%v", tc.raw, p.err, p.resp.Body, p.closeAfter)
		}
		next := parseFrom(t, br, "GET")
		if next.err != nil || string(next.resp.Body) != "x" {
			t.Fatalf("%q: following response err/body = %v/%q", tc.raw, next.err, next.resp.Body)
		}
	}
}

func TestParseChunked(t *testing.T) {
	p := mustParse(t, "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n"+
		"5\r\nhello\r\n"+
		"1;name=value\r\n \r\n"+
		"A ; ext\r\n0123456789\r\n"+
		"0\r\n"+
		"X-Trailer: t\r\n"+
		"\r\n")
	if want := "hello 0123456789"; string(p.resp.Body) != want {
		t.Fatalf("body = %q, want %q", p.resp.Body, want)
	}
	if p.closeAfter {
		t.Fatal("chunked response marked closeAfter")
	}
}

func TestParseChunkedErrors(t *testing.T) {
	head := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	cases := []struct {
		name string
		body string
		want error
	}{
		{"invalid hex", "zz\r\n", ErrProtocol},
		{"empty size", "\r\n", ErrProtocol},
		{"garbage after size", "5 x\r\nhello\r\n0\r\n\r\n", ErrProtocol},
		{"overflow", "fffffffffffffffffff\r\n", ErrProtocol},
		{"missing data crlf", "5\r\nhelloXX0\r\n\r\n", ErrProtocol},
		{"bare lf size line", "5\nhello\r\n0\r\n\r\n", ErrProtocol},
		{"too large", "1000001\r\n", ErrResponseTooLarge},
		{"bad trailer", "0\r\nbad trailer\r\n\r\n", ErrProtocol},
		{"ctl in trailer", "0\r\nX-Trailer: a\x7fb\r\n\r\n", ErrProtocol},
		{"bare cr in chunk ext", "5;ext=a\rb\r\nhello\r\n0\r\n\r\n", ErrProtocol},
		{"nul in chunk ext", "5;ext=a\x00b\r\nhello\r\n0\r\n\r\n", ErrProtocol},
		{"ctl in chunk ext", "5;ext=a\x1fb\r\nhello\r\n0\r\n\r\n", ErrProtocol},
		{"del in chunk ext", "5;ext=a\x7fb\r\nhello\r\n0\r\n\r\n", ErrProtocol},
		{"truncated data", "5\r\nhel", ErrConnectionClosed},
		{"truncated before last chunk", "5\r\nhello\r\n", ErrConnectionClosed},
		{"truncated trailers", "0\r\n", ErrConnectionClosed},
	}
	for _, tc := range cases {
		p := parseRaw(t, "GET", head+tc.body)
		if !errors.Is(p.err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, p.err, tc.want)
		}
	}
}

func TestParseChunkedCumulativeLimit(t *testing.T) {
	half := defaultMaxBodySize/2 + 1
	chunk := strings.Repeat("a", int(half))
	sizeLine := strings.ToLower(strings.TrimLeft(hex64(half), "0")) + "\r\n"
	raw := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
		sizeLine + chunk + "\r\n" + sizeLine
	p := parseRaw(t, "GET", raw)
	if !errors.Is(p.err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", p.err)
	}
}

func hex64(v int64) string {
	const digits = "0123456789abcdef"
	var b [16]byte
	for i := 15; i >= 0; i-- {
		b[i] = digits[v&0xf]
		v >>= 4
	}
	return string(b[:])
}

func TestParseTrailerLimit(t *testing.T) {
	trailer := "X-Big: " + strings.Repeat("a", defaultMaxHeaderBytes) + "\r\n"
	p := parseRaw(t, "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"+trailer+"\r\n")
	if !errors.Is(p.err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", p.err)
	}
}

func TestParseChunkedExtensionBudgetSharedAcrossChunks(t *testing.T) {
	head := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
	ext40k := ";ext=" + strings.Repeat("e", 40*1024)

	// Two chunks each carrying 40 KiB of chunk extensions exceed the single
	// shared 64 KiB metadata budget across the chunked body.
	twoExt := head + "1" + ext40k + "\r\nx\r\n1" + ext40k + "\r\ny\r\n0\r\n\r\n"
	if p := parseRaw(t, "GET", twoExt); !errors.Is(p.err, ErrResponseTooLarge) {
		t.Fatalf("two 40 KiB chunk extensions: err = %v, want ErrResponseTooLarge", p.err)
	}

	// Chunk extensions and trailers share the same 64 KiB metadata budget.
	extPlusTrailer := head + "1" + ext40k + "\r\nx\r\n0\r\nX-T: " + strings.Repeat("t", 30*1024) + "\r\n\r\n"
	if p := parseRaw(t, "GET", extPlusTrailer); !errors.Is(p.err, ErrResponseTooLarge) {
		t.Fatalf("40 KiB ext + 30 KiB trailer: err = %v, want ErrResponseTooLarge", p.err)
	}

	// Redundant leading zeros on chunk-size lines also charge the shared budget.
	var zeroPad strings.Builder
	zeroPad.WriteString(head)
	padChunk := strings.Repeat("0", 10000) + "1\r\nx\r\n"
	for i := 0; i < 8; i++ {
		zeroPad.WriteString(padChunk)
	}
	zeroPad.WriteString("0\r\n\r\n")
	if p := parseRaw(t, "GET", zeroPad.String()); !errors.Is(p.err, ErrResponseTooLarge) {
		t.Fatalf("leading-zero chunk flood: err = %v, want ErrResponseTooLarge", p.err)
	}

	// 1-byte micro-chunks without extensions hit the 1 MiB total framing cap.
	micro := head + strings.Repeat("1\r\nx\r\n", defaultMaxPooledBodyCap/5+10) + "0\r\n\r\n"
	if p := parseRaw(t, "GET", micro); !errors.Is(p.err, ErrResponseTooLarge) {
		t.Fatalf("micro-chunk flood: err = %v, want ErrResponseTooLarge", p.err)
	}

	// Legitimate multi-thousand-chunk 16 MiB body without extensions succeeds.
	const chunkSize = 4096
	const numChunks = int(defaultMaxBodySize) / chunkSize
	chunkBlock := "1000\r\n" + strings.Repeat("z", chunkSize) + "\r\n"
	var validLarge strings.Builder
	validLarge.Grow(len(head) + numChunks*len(chunkBlock) + 5)
	validLarge.WriteString(head)
	for i := 0; i < numChunks; i++ {
		validLarge.WriteString(chunkBlock)
	}
	validLarge.WriteString("0\r\n\r\n")
	p := mustParse(t, "GET", validLarge.String())
	if int64(len(p.resp.Body)) != defaultMaxBodySize {
		t.Fatalf("valid multi-chunk 16 MiB len = %d, want %d", len(p.resp.Body), defaultMaxBodySize)
	}
}

func TestParseSmugglingAndFraming(t *testing.T) {
	cases := []struct {
		name   string
		method string
		raw    string
		want   error
	}{
		{"te and cl", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n", ErrProtocol},
		{"cl and te", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", ErrProtocol},
		{"gzip te", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", ErrProtocol},
		{"multi coding te", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", ErrProtocol},
		{"duplicate te", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", ErrProtocol},
		{"conflicting cl", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!", ErrProtocol},
		{"conflicting cl list", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n\r\nhello!", ErrProtocol},
		{"negative cl", "GET", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", ErrProtocol},
		{"non-numeric cl", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 1e3\r\n\r\n", ErrProtocol},
		{"empty cl", "GET", "HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n", ErrProtocol},
		{"empty cl list item", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 5,\r\n\r\nhello", ErrProtocol},
		{"huge cl", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n", ErrResponseTooLarge},
		{"cl over limit", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\n\r\n", ErrResponseTooLarge},
		{"identical oversized cl", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 20000000\r\nContent-Length: 020000000\r\n\r\n", ErrResponseTooLarge},
		{"conflicting oversized cl", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 20000000\r\nContent-Length: 30000000\r\n\r\n", ErrProtocol},
		{"conflicting huge cl list", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 20000000, 99999999999999999999\r\n\r\n", ErrProtocol},
		{"truncated body", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", ErrConnectionClosed},
		{"conflicting content-encoding", "GET", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Encoding: br\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"duplicate content-encoding", "GET", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"interim 100 with cl smuggling", "POST", "HTTP/1.1 100 Continue\r\nContent-Length: 47\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nSMUGGLED!", ErrProtocol},
		{"interim 100 with zero cl", "POST", "HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"interim 103 with te", "GET", "HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"204 with non-zero cl", "GET", "HTTP/1.1 204 No Content\r\nContent-Length: 46\r\n\r\n", ErrProtocol},
		{"204 with huge cl", "GET", "HTTP/1.1 204 No Content\r\nContent-Length: 99999999999\r\n\r\n", ErrProtocol},
		{"204 with te chunked", "GET", "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", ErrProtocol},
		{"head 204 with non-zero cl", "HEAD", "HTTP/1.1 204 No Content\r\nContent-Length: 10\r\n\r\n", ErrProtocol},
		{"304 with te and cl", "GET", "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n", ErrProtocol},
		{"304 with invalid te", "GET", "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: gzip\r\n\r\n", ErrProtocol},
		{"304 with conflicting cl", "GET", "HTTP/1.1 304 Not Modified\r\nContent-Length: 5, 6\r\n\r\n", ErrProtocol},
		{"head with te and cl", "HEAD", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n", ErrProtocol},
		{"head with conflicting cl", "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n\r\n", ErrProtocol},
		{"head with negative cl", "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", ErrProtocol},
		{"unsupported encoding br on empty body", "GET", "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"unsupported encoding list on empty body", "GET", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip, br\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"unsupported encoding zstd on 204", "GET", "HTTP/1.1 204 No Content\r\nContent-Encoding: zstd\r\n\r\n", ErrProtocol},
		{"unsupported encoding rejected before reading body", "GET", "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 16777216\r\n\r\n", ErrProtocol},
	}
	for _, tc := range cases {
		p := parseRaw(t, tc.method, tc.raw)
		if !errors.Is(p.err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, p.err, tc.want)
		}
		if tc.name == "unsupported encoding rejected before reading body" && cap(p.scratch) != 0 {
			t.Errorf("unsupported encoding allocated scratch cap = %d, want 0", cap(p.scratch))
		}
	}
}

func TestParseIdenticalContentLengths(t *testing.T) {
	p := mustParse(t, "GET", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5, 005\r\n\r\nhello")
	if string(p.resp.Body) != "hello" {
		t.Fatalf("body = %q", p.resp.Body)
	}
}

func TestParseMalformedHead(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"http2 version", "HTTP/2.0 200 OK\r\n\r\n"},
		{"lowercase version", "http/1.1 200 OK\r\n\r\n"},
		{"two digit status", "HTTP/1.1 20 OK\r\n\r\n"},
		{"four digit status", "HTTP/1.1 2000 OK\r\n\r\n"},
		{"status below range", "HTTP/1.1 099 X\r\n\r\n"},
		{"status above range", "HTTP/1.1 600 X\r\n\r\n"},
		{"non-digit status", "HTTP/1.1 2x0 OK\r\n\r\n"},
		{"short status line", "HTTP/1.1\r\n\r\n"},
		{"bare lf status", "HTTP/1.1 200 OK\n\r\n"},
		{"bare lf header", "HTTP/1.1 200 OK\r\nA: b\n\r\n"},
		{"bare lf end", "HTTP/1.1 200 OK\r\nA: b\r\n\n"},
		{"obs fold", "HTTP/1.1 200 OK\r\nA: b\r\n c\r\n\r\n"},
		{"tab fold", "HTTP/1.1 200 OK\r\nA: b\r\n\tc\r\n\r\n"},
		{"space before colon", "HTTP/1.1 200 OK\r\nA : b\r\n\r\n"},
		{"empty name", "HTTP/1.1 200 OK\r\n: b\r\n\r\n"},
		{"no colon", "HTTP/1.1 200 OK\r\nInvalid\r\n\r\n"},
		{"non-token name", "HTTP/1.1 200 OK\r\nA(b): c\r\n\r\n"},
		{"nul in value", "HTTP/1.1 200 OK\r\nA: b\x00c\r\n\r\n"},
		{"cr in value", "HTTP/1.1 200 OK\r\nA: b\rc\r\n\r\n"},
		{"soh in value", "HTTP/1.1 200 OK\r\nA: b\x01c\r\n\r\n"},
		{"vt in value", "HTTP/1.1 200 OK\r\nA: b\vc\r\n\r\n"},
		{"ff in value", "HTTP/1.1 200 OK\r\nA: b\fc\r\n\r\n"},
		{"us in value", "HTTP/1.1 200 OK\r\nA: b\x1fc\r\n\r\n"},
		{"del in value", "HTTP/1.1 200 OK\r\nA: b\x7fc\r\n\r\n"},
		{"soh in reason", "HTTP/1.1 200 O\x01K\r\n\r\n"},
		{"vt in reason", "HTTP/1.1 200 O\vK\r\n\r\n"},
		{"ff in reason", "HTTP/1.1 200 O\fK\r\n\r\n"},
		{"us in reason", "HTTP/1.1 200 O\x1fK\r\n\r\n"},
		{"del in reason", "HTTP/1.1 200 O\x7fK\r\n\r\n"},
	}
	for _, tc := range cases {
		p := parseRaw(t, "GET", tc.raw)
		if !errors.Is(p.err, ErrProtocol) {
			t.Errorf("%s: err = %v, want ErrProtocol", tc.name, p.err)
		}
	}

	withTab := mustParse(t, "GET", "HTTP/1.1 200 O\tK\r\nX-Tab: a\tb\r\nContent-Length: 0\r\n\r\n")
	if got := withTab.resp.Header("X-Tab"); got != "a\tb" {
		t.Fatalf("X-Tab = %q, want %q", got, "a\tb")
	}
}

func TestParseHeaderLimit(t *testing.T) {
	// A header block just below the limit is accepted.
	status := "HTTP/1.1 200 OK\r\n"
	tail := "Content-Length: 0\r\n\r\n"
	filler := defaultMaxHeaderBytes - len(status) - len(tail) - len("X-Fill: \r\n")
	ok := status + "X-Fill: " + strings.Repeat("a", filler) + "\r\n" + tail
	if len(ok) != defaultMaxHeaderBytes {
		t.Fatalf("test setup: head is %d bytes", len(ok))
	}
	p := parseRaw(t, "GET", ok)
	if p.err != nil {
		t.Fatalf("head at limit rejected: %v", p.err)
	}
	if len(p.resp.Header("X-Fill")) != filler {
		t.Fatal("long header value truncated")
	}

	// One more byte exceeds the limit, also when split across many lines.
	over := status + "X-Fill: " + strings.Repeat("a", filler+1) + "\r\n" + tail
	if p := parseRaw(t, "GET", over); !errors.Is(p.err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", p.err)
	}
	var many strings.Builder
	many.WriteString(status)
	for many.Len() <= defaultMaxHeaderBytes {
		many.WriteString("X-Many: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n")
	}
	many.WriteString(tail)
	if p := parseRaw(t, "GET", many.String()); !errors.Is(p.err, ErrResponseTooLarge) {
		t.Fatalf("many lines: err = %v, want ErrResponseTooLarge", p.err)
	}
	endless := status + "X-Endless: " + strings.Repeat("a", 2*defaultMaxHeaderBytes)
	if p := parseRaw(t, "GET", endless); !errors.Is(p.err, ErrResponseTooLarge) {
		t.Fatalf("unterminated line: err = %v, want ErrResponseTooLarge", p.err)
	}
}

func TestParseCloseDelimited(t *testing.T) {
	p := mustParse(t, "GET", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nuntil the end")
	if string(p.resp.Body) != "until the end" || !p.closeAfter {
		t.Fatalf("body/closeAfter = %q/%v", p.resp.Body, p.closeAfter)
	}
}

func TestParseCloseDelimitedLimit(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("a", int(defaultMaxBodySize)+1)
	if p := parseRaw(t, "GET", raw); !errors.Is(p.err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", p.err)
	}
	raw = "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("a", int(defaultMaxBodySize))
	p := parseRaw(t, "GET", raw)
	if p.err != nil || int64(len(p.resp.Body)) != defaultMaxBodySize {
		t.Fatalf("body at limit: err = %v, len = %d", p.err, len(p.resp.Body))
	}
}

func TestParseUnbackedLargeBodyBoundsAllocation(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"unbacked content-length 16MiB", "HTTP/1.1 200 OK\r\nContent-Length: 16777216\r\n\r\n"},
		{"unbacked chunk 16MiB", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1000000\r\n"},
	}
	for _, tc := range cases {
		var resp Response
		var scratch []byte
		br := bufio.NewReaderSize(strings.NewReader(tc.raw), defaultReadBufferSize)
		_, _, err := parseResponse(br, "GET", &resp, &scratch, nil)
		if !errors.Is(err, ErrConnectionClosed) {
			t.Fatalf("%s: err = %v, want ErrConnectionClosed", tc.name, err)
		}
		if cap(resp.Body) > 64*1024 {
			t.Fatalf("%s: cap(resp.Body) = %d, want <= 65536", tc.name, cap(resp.Body))
		}
	}

	// Legitimate multi-MiB Content-Length and single-chunk bodies up to
	// defaultMaxBodySize must still decode completely via incremental growth.
	for _, bodySize := range []int{2*defaultMaxPooledBodyCap + 12345, int(defaultMaxBodySize)} {
		payload := strings.Repeat("z", bodySize)

		clRaw := "HTTP/1.1 200 OK\r\nContent-Length: " + strconv.Itoa(bodySize) + "\r\n\r\n" + payload
		p := mustParse(t, "GET", clRaw)
		if len(p.resp.Body) != bodySize || string(p.resp.Body) != payload {
			t.Fatalf("content-length %d: got len %d", bodySize, len(p.resp.Body))
		}

		chunkHex := strings.TrimLeft(hex64(int64(bodySize)), "0")
		chunkRaw := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
			chunkHex + "\r\n" + payload + "\r\n0\r\n\r\n"
		p = mustParse(t, "GET", chunkRaw)
		if len(p.resp.Body) != bodySize || string(p.resp.Body) != payload {
			t.Fatalf("chunked %d: got len %d", bodySize, len(p.resp.Body))
		}
	}
}

func TestParseCleanEOF(t *testing.T) {
	p := parseRaw(t, "GET", "")
	if !errors.Is(p.err, ErrConnectionClosed) || !errors.Is(p.err, io.EOF) {
		t.Fatalf("err = %v, want ErrConnectionClosed wrapping io.EOF", p.err)
	}
	p = parseRaw(t, "GET", "HTTP/1.1 200 OK\r\nA: b\r\n")
	if !errors.Is(p.err, ErrConnectionClosed) || !errors.Is(p.err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v, want ErrConnectionClosed wrapping io.ErrUnexpectedEOF", p.err)
	}
	p = parseRaw(t, "GET", "HTTP/1.1 200")
	if !errors.Is(p.err, ErrConnectionClosed) {
		t.Fatalf("partial status line: err = %v, want ErrConnectionClosed", p.err)
	}
}

type timeoutReader struct{}

func (timeoutReader) Read([]byte) (int, error) { return 0, timeoutError{} }

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func TestParseTimeoutMapping(t *testing.T) {
	p := parseFrom(t, bufio.NewReader(timeoutReader{}), "GET")
	if !errors.Is(p.err, ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", p.err)
	}
}

func TestIsTimeoutMultiErrorTree(t *testing.T) {
	nonTimeoutOpErr := &net.OpError{
		Op:  "dial",
		Net: "tcp4",
		Err: errors.New("connection refused"),
	}
	timeoutOpErr := &net.OpError{
		Op:  "dial",
		Net: "tcp6",
		Err: &net.DNSError{Err: "i/o timeout", IsTimeout: true},
	}
	otherNonTimeoutOpErr := &net.OpError{
		Op:  "dial",
		Net: "tcp6",
		Err: errors.New("network is unreachable"),
	}

	combinedTimeout := fmt.Errorf("tcp4: %w; tcp6: %w", nonTimeoutOpErr, timeoutOpErr)
	if !isTimeout(combinedTimeout) {
		t.Fatalf("isTimeout(%v) = false, want true", combinedTimeout)
	}
	combinedNonTimeout := fmt.Errorf("tcp4: %w; tcp6: %w", nonTimeoutOpErr, otherNonTimeoutOpErr)
	if isTimeout(combinedNonTimeout) {
		t.Fatalf("isTimeout(%v) = true, want false", combinedNonTimeout)
	}
	if isTimeout(nil) {
		t.Fatal("isTimeout(nil) = true, want false")
	}
}

func TestParseEncodedBodyGoesToScratch(t *testing.T) {
	p := mustParse(t, "GET", "HTTP/1.1 200 OK\r\nContent-Encoding: GZIP\r\nContent-Length: 4\r\n\r\nabcd")
	if p.enc != "GZIP" || string(p.scratch) != "abcd" || len(p.resp.Body) != 0 {
		t.Fatalf("enc/scratch/body = %q/%q/%q", p.enc, p.scratch, p.resp.Body)
	}
	p = mustParse(t, "GET", "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 4\r\n\r\nabcd")
	if p.enc != "" || string(p.resp.Body) != "abcd" || len(p.scratch) != 0 {
		t.Fatalf("identity enc/scratch/body = %q/%q/%q", p.enc, p.scratch, p.resp.Body)
	}
}

func TestParseKeepAliveSequence(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na" +
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nb\r\n0\r\n\r\n" +
		"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 1\r\n\r\nc"
	br := bufio.NewReader(strings.NewReader(raw))
	st := &parseState{}
	var scratch []byte
	for _, want := range []string{"a", "b", "c"} {
		resp := acquireResponse()
		_, closeAfter, err := parseResponse(br, "GET", resp, &scratch, st)
		if err != nil || string(resp.Body) != want || closeAfter {
			t.Fatalf("want %q: err/body/close = %v/%q/%v", want, err, resp.Body, closeAfter)
		}
		resp.Release()
	}
}

func TestParseSmallReadBuffer(t *testing.T) {
	long := strings.Repeat("v", 100)
	raw := "HTTP/1.1 200 OK\r\nX-Long: " + long + "\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: " + long + "\r\n\r\n"
	br := bufio.NewReaderSize(strings.NewReader(raw), 16)
	p := parseFrom(t, br, "GET")
	if p.err != nil || p.resp.Header("X-Long") != long || string(p.resp.Body) != "abc" {
		t.Fatalf("err/header/body = %v/%q/%q", p.err, p.resp.Header("X-Long"), p.resp.Body)
	}
}

// repeatReader serves the same payload forever.
type repeatReader struct {
	data []byte
	off  int
}

func (r *repeatReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		c := copy(p[n:], r.data[r.off:])
		n += c
		r.off = (r.off + c) % len(r.data)
	}
	return n, nil
}

func TestParseZeroAllocReuse(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops items at random under the race detector")
	}
	raw := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: application/json;charset=UTF-8\r\n" +
		"X-Mbx-Used-Weight: 1\r\n" +
		"Content-Length: 27\r\n" +
		"\r\n" +
		`{"symbol":"BTC","p":"1.00"}`
	br := bufio.NewReader(&repeatReader{data: []byte(raw)})
	st := &parseState{}
	var scratch []byte
	cycle := func() {
		resp := acquireResponse()
		if _, _, err := parseResponse(br, "GET", resp, &scratch, st); err != nil {
			t.Fatal(err)
		}
		if resp.Header("content-type") == "" || len(resp.Body) != 27 {
			t.Fatalf("unexpected response: %+v", resp)
		}
		resp.Release()
	}
	cycle() // warm up pool, buffers, and interned strings
	if allocs := testing.AllocsPerRun(200, cycle); allocs != 0 {
		t.Fatalf("allocs = %v, want 0", allocs)
	}
}

func BenchmarkParseResponse(b *testing.B) {
	raw := "HTTP/1.1 200 OK\r\n" +
		"Content-Type: application/json\r\n" +
		"Date: Mon, 01 Jan 2024 00:00:00 GMT\r\n" +
		"Content-Length: 27\r\n" +
		"\r\n" +
		`{"symbol":"BTC","p":"1.00"}`
	br := bufio.NewReader(&repeatReader{data: []byte(raw)})
	st := &parseState{}
	var scratch []byte
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp := acquireResponse()
		if _, _, err := parseResponse(br, "GET", resp, &scratch, st); err != nil {
			b.Fatal(err)
		}
		resp.Release()
	}
}
