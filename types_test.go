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

import "testing"

func TestTrimOWS(t *testing.T) {
	cases := map[string]string{
		"":              "",
		"  \t ":         "",
		" a ":           "a",
		"\tfoo bar\t  ": "foo bar",
		"x":             "x",
	}
	for in, want := range cases {
		if got := trimOWS(in); got != want {
			t.Errorf("trimOWS(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonicalHeaderName(t *testing.T) {
	cases := []struct{ in, want string }{
		{"content-type", "Content-Type"},
		{"CONTENT-TYPE", "Content-Type"},
		{"Content-Type", "Content-Type"},
		{"X-MBX-USED-WEIGHT", "X-Mbx-Used-Weight"},
		{"x-mbx-used-weight", "X-Mbx-Used-Weight"},
		{"a", "A"},
		{"-a", "-A"},
		{"etag", "Etag"},
		{"www-authenticate", "Www-Authenticate"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := canonicalHeaderName(tc.in); got != tc.want {
			t.Errorf("canonicalHeaderName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCanonicalHeaderNameNoAllocWhenCanonical(t *testing.T) {
	allocs := testing.AllocsPerRun(100, func() {
		_ = canonicalHeaderName("Content-Type")
	})
	if allocs != 0 {
		t.Fatalf("allocs = %v, want 0", allocs)
	}
}

func TestIsToken(t *testing.T) {
	valid := []string{"Content-Type", "X-Custom_1", "a!#$%&'*+-.^_`|~9"}
	for _, s := range valid {
		if !isToken(s) {
			t.Errorf("isToken(%q) = false, want true", s)
		}
	}
	invalid := []string{"", "a b", "a:b", "a\r", "a\x00", "é", "a(b)", "a\"b", "a/b"}
	for _, s := range invalid {
		if isToken(s) {
			t.Errorf("isToken(%q) = true, want false", s)
		}
	}
}

func TestHeaderSetZeroValue(t *testing.T) {
	var h Header
	h.Set("  content-type  ", "  application/json\t")
	h.Set("X-MBX-APIKEY", "k1")
	h.Set("x-mbx-apikey", "k2")
	h.Set("CONTENT-TYPE", "text/plain")

	want := []headerKV{
		{name: "Content-Type", value: "text/plain"},
		{name: "X-Mbx-Apikey", value: "k2"},
	}
	if len(h.kv) != len(want) {
		t.Fatalf("len = %d, want %d (%v)", len(h.kv), len(want), h.kv)
	}
	for i := range want {
		if h.kv[i] != want[i] {
			t.Errorf("kv[%d] = %+v, want %+v", i, h.kv[i], want[i])
		}
	}
}

func TestHeaderSetNil(t *testing.T) {
	var h *Header
	h.Set("A", "b") // must not crash
	c := h.clone()
	if len(c.kv) != 0 {
		t.Fatalf("clone of nil header has %d entries", len(c.kv))
	}
}

func TestHeaderCloneIsIndependent(t *testing.T) {
	var h Header
	h.Set("A", "1")
	c := h.clone()
	h.Set("A", "2")
	h.Set("B", "3")
	if len(c.kv) != 1 || c.kv[0].value != "1" {
		t.Fatalf("clone mutated: %+v", c.kv)
	}
}

func TestQuerySetOrderAndReplace(t *testing.T) {
	var q Query
	q.Set("symbol", "BTCUSDT")
	q.Set("limit", "10")
	q.Set("timestamp", "1")
	q.Set("limit", "20")
	q.Set("Symbol", "other")
	q.Set("signature", "sig")

	want := []queryKV{
		{key: "symbol", value: "BTCUSDT"},
		{key: "limit", value: "20"},
		{key: "timestamp", value: "1"},
		{key: "Symbol", value: "other"},
		{key: "signature", value: "sig"},
	}
	if len(q.kv) != len(want) {
		t.Fatalf("len = %d, want %d (%v)", len(q.kv), len(want), q.kv)
	}
	for i := range want {
		if q.kv[i] != want[i] {
			t.Errorf("kv[%d] = %+v, want %+v", i, q.kv[i], want[i])
		}
	}

	var nilQ *Query
	nilQ.Set("a", "b") // must not crash
}

func TestResponseHeaderLookup(t *testing.T) {
	r := acquireResponse()
	defer r.Release()
	r.headers = append(r.headers,
		headerKV{name: "Content-Type", value: "application/json"},
		headerKV{name: "X-Dup", value: "first"},
		headerKV{name: "X-Dup", value: "second"},
	)
	cases := []struct{ name, want string }{
		{"content-type", "application/json"},
		{"CONTENT-TYPE", "application/json"},
		{" Content-Type\t", "application/json"},
		{"x-dup", "first"},
		{"missing", ""},
	}
	for _, tc := range cases {
		if got := r.Header(tc.name); got != tc.want {
			t.Errorf("Header(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
	allocs := testing.AllocsPerRun(100, func() { _ = r.Header("content-type") })
	if allocs != 0 {
		t.Errorf("Header allocs = %v, want 0", allocs)
	}

	var nilResp *Response
	if got := nilResp.Header("a"); got != "" {
		t.Errorf("nil Header = %q, want empty", got)
	}
}

func TestResponseReleaseResetsAndKeepsSmallBuffers(t *testing.T) {
	r := acquireResponse()
	r.StatusCode = 200
	r.Body = append(make([]byte, 0, 4096), "hello"...)
	r.headers = append(make([]headerKV, 0, 8), headerKV{name: "A", value: "b"})
	backing := r.headers[:1]

	r.Release()

	if r.StatusCode != 0 {
		t.Errorf("StatusCode = %d, want 0", r.StatusCode)
	}
	if len(r.Body) != 0 || cap(r.Body) != 4096 {
		t.Errorf("Body len/cap = %d/%d, want 0/4096", len(r.Body), cap(r.Body))
	}
	if len(r.headers) != 0 || cap(r.headers) != 8 {
		t.Errorf("headers len/cap = %d/%d, want 0/8", len(r.headers), cap(r.headers))
	}
	if backing[0] != (headerKV{}) {
		t.Errorf("header entries not cleared: %+v", backing[0])
	}
	if !r.released.Load() {
		t.Error("released flag not set")
	}
}

func TestResponseReleaseDropsOversizedBuffers(t *testing.T) {
	r := acquireResponse()
	r.Body = make([]byte, 10, defaultMaxPooledBodyCap+1)
	r.headers = make([]headerKV, 1, defaultMaxPooledHeadersCap+1)

	r.Release()

	if r.Body != nil {
		t.Errorf("oversized Body retained: cap %d", cap(r.Body))
	}
	if r.headers != nil {
		t.Errorf("oversized headers retained: cap %d", cap(r.headers))
	}
}

func TestResponseReleaseKeepsExactLimitBuffers(t *testing.T) {
	r := acquireResponse()
	r.Body = make([]byte, 10, defaultMaxPooledBodyCap)
	r.headers = make([]headerKV, 1, defaultMaxPooledHeadersCap)

	r.Release()

	if cap(r.Body) != defaultMaxPooledBodyCap {
		t.Errorf("Body cap = %d, want %d", cap(r.Body), defaultMaxPooledBodyCap)
	}
	if cap(r.headers) != defaultMaxPooledHeadersCap {
		t.Errorf("headers cap = %d, want %d", cap(r.headers), defaultMaxPooledHeadersCap)
	}
}

func TestResponseReleaseNilAndDuplicate(t *testing.T) {
	var nilResp *Response
	nilResp.Release() // must not crash

	r := acquireResponse()
	r.StatusCode = 404
	r.Release()
	r.StatusCode = 500 // simulate misuse after release
	r.Release()        // duplicate release must be a no-op
	if r.StatusCode != 500 {
		t.Errorf("duplicate Release mutated the response: StatusCode = %d", r.StatusCode)
	}
}

func TestAcquireResponseResetsReleasedFlag(t *testing.T) {
	r := acquireResponse()
	r.Release()
	r2 := acquireResponse()
	defer r2.Release()
	if r2.released.Load() {
		t.Fatal("acquired response is marked as released")
	}
	if r2.StatusCode != 0 || len(r2.Body) != 0 || len(r2.headers) != 0 {
		t.Fatalf("acquired response is not cleared: %+v", r2)
	}
}
