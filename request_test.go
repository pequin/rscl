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
	"errors"
	"net/url"
	"strings"
	"testing"
)

func encodeForTest(t *testing.T, method, path string, client, headers *Header, query *Query, body []byte) string {
	t.Helper()
	out, err := appendRequest(nil, method, "api.example.com", path, client, headers, query, body)
	if err != nil {
		t.Fatalf("appendRequest: %v", err)
	}
	return string(out)
}

func TestAppendRequestGet(t *testing.T) {
	var q Query
	q.Set("symbol", "BTCUSDT")
	q.Set("limit", "5")
	got := encodeForTest(t, "GET", "/api/v3/depth", nil, nil, &q, nil)
	want := "GET /api/v3/depth?symbol=BTCUSDT&limit=5 HTTP/1.1\r\n" +
		"Host: api.example.com\r\n" +
		"Accept-Encoding: gzip\r\n" +
		"\r\n"
	if got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

func TestAppendRequestDeleteIgnoresBodyAndLength(t *testing.T) {
	got := encodeForTest(t, "DELETE", "/order", nil, nil, nil, []byte("ignored"))
	want := "DELETE /order HTTP/1.1\r\n" +
		"Host: api.example.com\r\n" +
		"Accept-Encoding: gzip\r\n" +
		"\r\n"
	if got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

func TestAppendRequestPostNilBody(t *testing.T) {
	got := encodeForTest(t, "POST", "/x", nil, nil, nil, nil)
	want := "POST /x HTTP/1.1\r\n" +
		"Host: api.example.com\r\n" +
		"Accept-Encoding: gzip\r\n" +
		"Content-Length: 0\r\n" +
		"\r\n"
	if got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

func TestAppendRequestPostAndPutWithBody(t *testing.T) {
	var h Header
	h.Set("content-type", "application/json")
	for _, method := range []string{"POST", "PUT"} {
		got := encodeForTest(t, method, "/v1/items", nil, &h, nil, []byte(`{"a":1}`))
		want := method + " /v1/items HTTP/1.1\r\n" +
			"Host: api.example.com\r\n" +
			"Content-Type: application/json\r\n" +
			"Accept-Encoding: gzip\r\n" +
			"Content-Length: 7\r\n" +
			"\r\n" +
			`{"a":1}`
		if got != want {
			t.Fatalf("%s: got\n%q\nwant\n%q", method, got, want)
		}
	}
}

func TestAppendRequestHeaderMergeOverride(t *testing.T) {
	var client Header
	client.Set("x-mbx-apikey", "client-key")
	client.Set("Accept", "application/json")
	client.Set("X-Client-Only", "1")

	var req Header
	req.Set("X-MBX-APIKEY", "request-key")
	req.Set("X-Request-Only", "2")

	got := encodeForTest(t, "GET", "/", &client, &req, nil, nil)
	want := "GET / HTTP/1.1\r\n" +
		"Host: api.example.com\r\n" +
		"Accept: application/json\r\n" +
		"X-Client-Only: 1\r\n" +
		"X-Mbx-Apikey: request-key\r\n" +
		"X-Request-Only: 2\r\n" +
		"Accept-Encoding: gzip\r\n" +
		"\r\n"
	if got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	if strings.Count(got, "X-Mbx-Apikey") != 1 {
		t.Fatal("duplicate overridden header emitted")
	}
}

func TestAppendRequestQueryOrderAndEscaping(t *testing.T) {
	var q Query
	q.Set("symbol", "BTC USDT")
	q.Set("a&b", "c=d/é")
	q.Set("timestamp", "1")
	q.Set("symbol", "ETH+USDT") // replaced in place
	q.Set("signature", "abc~._-")
	got := encodeForTest(t, "GET", "/q", nil, nil, &q, nil)
	wantLine := "GET /q?symbol=ETH%2BUSDT&a%26b=c%3Dd%2F%C3%A9&timestamp=1&signature=abc~._- HTTP/1.1\r\n"
	if !strings.HasPrefix(got, wantLine) {
		t.Fatalf("got request line %q, want %q", strings.SplitN(got, "\n", 2)[0], wantLine)
	}
}

func TestAppendRequestEmptyQueryOmitsQuestionMark(t *testing.T) {
	var q Query
	got := encodeForTest(t, "GET", "/p", nil, nil, &q, nil)
	if !strings.HasPrefix(got, "GET /p HTTP/1.1\r\n") {
		t.Fatalf("unexpected request line in %q", got)
	}
}

func TestAppendQueryEscapeMatchesStdlib(t *testing.T) {
	var all strings.Builder
	for c := 0; c < 256; c++ {
		all.WriteByte(byte(c))
	}
	inputs := []string{"", "plain", "a b+c", "ключ", "100%", "x=y&z", all.String()}
	for _, in := range inputs {
		got := string(appendQueryEscape(nil, in))
		if want := url.QueryEscape(in); got != want {
			t.Errorf("appendQueryEscape(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAppendRequestValidation(t *testing.T) {
	emptyKey := &Query{}
	emptyKey.Set("", "v")

	crlf := &Header{}
	crlf.Set("X-A", "v\r\nInjected: 1")
	lf := &Header{}
	lf.Set("X-A", "v\nx")
	nul := &Header{}
	nul.Set("X-A", "v\x00")
	badName := &Header{}
	badName.Set("Bad Name", "v")
	emptyName := &Header{}
	emptyName.Set("  ", "v")

	cases := []struct {
		name    string
		path    string
		headers *Header
		query   *Query
		body    []byte
	}{
		{"empty path", "", nil, nil, nil},
		{"relative path", "api", nil, nil, nil},
		{"space in path", "/a b", nil, nil, nil},
		{"control in path", "/a\x01", nil, nil, nil},
		{"del in path", "/a\x7f", nil, nil, nil},
		{"non-ascii in path", "/non-ascii-\xff", nil, nil, nil},
		{"trailing percent in path", "/%", nil, nil, nil},
		{"incomplete percent in path", "/%2", nil, nil, nil},
		{"invalid hex percent in path", "/%zz", nil, nil, nil},
		{"half-valid hex percent in path", "/%0g", nil, nil, nil},
		{"question mark in path", "/a?b=1", nil, nil, nil},
		{"fragment in path", "/a#b", nil, nil, nil},
		{"empty query key", "/", nil, emptyKey, nil},
		{"crlf injection", "/", crlf, nil, nil},
		{"lf injection", "/", lf, nil, nil},
		{"nul injection", "/", nul, nil, nil},
		{"non-token name", "/", badName, nil, nil},
		{"empty name", "/", emptyName, nil, nil},
		{"body too large", "/", nil, nil, make([]byte, defaultMaxBodySize+1)},
	}
	for _, tc := range cases {
		dst := []byte("prefix")
		out, err := appendRequest(dst, "POST", "h", tc.path, nil, tc.headers, tc.query, tc.body)
		if !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: err = %v, want ErrInvalidRequest", tc.name, err)
		}
		if string(out) != "prefix" {
			t.Errorf("%s: dst modified on error: %q", tc.name, out)
		}
	}

	got := encodeForTest(t, "GET", "/v1/coins/BTC%2FUSDT%20spot", nil, nil, nil, nil)
	if !strings.HasPrefix(got, "GET /v1/coins/BTC%2FUSDT%20spot HTTP/1.1\r\n") {
		t.Fatalf("valid percent-encoded path rejected or altered: %q", got)
	}
}

func TestAppendRequestBodyAtLimit(t *testing.T) {
	body := make([]byte, defaultMaxBodySize)
	if _, err := appendRequest(nil, "PUT", "h", "/", nil, nil, nil, body); err != nil {
		t.Fatalf("body at limit rejected: %v", err)
	}
}

func TestAppendRequestReservedHeaders(t *testing.T) {
	names := []string{
		"host", "content-length", "transfer-encoding", "connection", "keep-alive",
		"proxy-connection", "upgrade", "TE", "trailer", "accept-encoding", "expect",
	}
	if len(names) != len(reservedHeaders) {
		t.Fatalf("test covers %d reserved headers, package defines %d", len(names), len(reservedHeaders))
	}
	for _, name := range names {
		var h Header
		h.Set(name, "x")
		if _, err := appendRequest(nil, "GET", "h", "/", nil, &h, nil, nil); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("request header %q: err = %v, want ErrInvalidRequest", name, err)
		}
		if err := validateHeader(&h); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("client header %q: err = %v, want ErrInvalidRequest", name, err)
		}
	}
}

func TestValidateHeaderNil(t *testing.T) {
	if err := validateHeader(nil); err != nil {
		t.Fatalf("validateHeader(nil) = %v", err)
	}
}

func TestValidateHeaderControlBytesAndTab(t *testing.T) {
	for _, b := range []byte{0x01, '\v', '\f', 0x1f, 0x7f} {
		var h Header
		h.Set("X-Custom", "a"+string(b)+"b")
		if _, err := appendRequest(nil, "GET", "h", "/", nil, &h, nil, nil); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("control byte 0x%02x: err = %v, want ErrInvalidRequest", b, err)
		}
	}

	var withTab Header
	withTab.Set("X-Custom", "a\tb")
	got := encodeForTest(t, "GET", "/", nil, &withTab, nil, nil)
	if !strings.Contains(got, "X-Custom: a\tb\r\n") {
		t.Fatalf("horizontal tab inside header value not preserved: %q", got)
	}
}

func TestAppendRequestDoesNotRetainInputs(t *testing.T) {
	var h Header
	h.Set("X-A", "1")
	var q Query
	q.Set("k", "v")
	body := []byte("abc")
	out, err := appendRequest(nil, "POST", "h", "/", nil, &h, &q, body)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := string(out)
	body[0] = 'z'
	h.Set("X-A", "2")
	q.Set("k", "w")
	if string(out) != snapshot {
		t.Fatal("encoded output changed after mutating inputs")
	}
}

func TestRequestBufPoolReuse(t *testing.T) {
	rb := acquireRequestBuf()
	if len(rb.b) != 0 || cap(rb.b) == 0 {
		t.Fatalf("fresh buffer len/cap = %d/%d", len(rb.b), cap(rb.b))
	}
	rb.b = append(rb.b, "data"...)
	releaseRequestBuf(rb)
	if len(rb.b) != 0 {
		t.Fatalf("released buffer len = %d, want 0", len(rb.b))
	}

	big := acquireRequestBuf()
	big.b = make([]byte, 0, defaultMaxPooledBodyCap+1)
	releaseRequestBuf(big)
	if big.b != nil {
		t.Fatal("oversized request buffer retained")
	}
	releaseRequestBuf(nil) // must not crash
}

func TestAppendRequestZeroAllocWithPooledBuffer(t *testing.T) {
	if raceEnabled {
		t.Skip("sync.Pool drops items at random under the race detector")
	}
	var client, req Header
	client.Set("X-Mbx-Apikey", "key")
	req.Set("Content-Type", "application/x-www-form-urlencoded")
	var q Query
	q.Set("symbol", "BTCUSDT")
	q.Set("timestamp", "1700000000000")
	body := bytes.Repeat([]byte("a"), 128)

	allocs := testing.AllocsPerRun(200, func() {
		rb := acquireRequestBuf()
		var err error
		rb.b, err = appendRequest(rb.b, "POST", "api.example.com", "/api/v3/order", &client, &req, &q, body)
		if err != nil {
			t.Fatal(err)
		}
		releaseRequestBuf(rb)
	})
	if allocs != 0 {
		t.Fatalf("allocs = %v, want 0", allocs)
	}
}

func BenchmarkEncodeRequest(b *testing.B) {
	var client, req Header
	client.Set("X-Mbx-Apikey", "key")
	req.Set("Content-Type", "application/json")
	var q Query
	q.Set("symbol", "BTCUSDT")
	q.Set("timestamp", "1700000000000")
	q.Set("signature", "0123456789abcdef0123456789abcdef")
	body := []byte(`{"side":"BUY","quantity":"1.0"}`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rb := acquireRequestBuf()
		var err error
		rb.b, err = appendRequest(rb.b, "POST", "api.example.com", "/api/v3/order", &client, &req, &q, body)
		if err != nil {
			b.Fatal(err)
		}
		releaseRequestBuf(rb)
	}
}
