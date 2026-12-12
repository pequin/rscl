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
	"strings"
	"sync"
	"sync/atomic"
)

// headerKV is a single header field with a canonical name.
type headerKV struct {
	name  string
	value string
}

// Header stores HTTP request headers in insertion order.
// Its zero value is ready to use without initialization.
type Header struct {
	kv []headerKV
}

// Set trims surrounding spaces and tabs from name and value, converts name
// to canonical MIME case ("content-type" becomes "Content-Type"), and adds
// the header or silently replaces the value of an existing entry with the
// same case-insensitive name. Set on a nil *Header is a no-op.
func (h *Header) Set(name, value string) {
	if h == nil {
		return
	}
	name = canonicalHeaderName(trimOWS(name))
	value = trimOWS(value)
	for i := range h.kv {
		if h.kv[i].name == name {
			h.kv[i].value = value
			return
		}
	}
	h.kv = append(h.kv, headerKV{name: name, value: value})
}

// clone returns an independent copy of h. A nil h yields an empty Header.
func (h *Header) clone() Header {
	if h == nil || len(h.kv) == 0 {
		return Header{}
	}
	kv := make([]headerKV, len(h.kv))
	copy(kv, h.kv)
	return Header{kv: kv}
}

// queryKV is a single query parameter.
type queryKV struct {
	key   string
	value string
}

// Query stores URL query parameters in exact insertion order.
// Its zero value is ready to use without initialization.
type Query struct {
	kv []queryKV
}

// Set appends key=value to the end of the parameter list, or silently
// replaces the value in place when key already exists (exact byte match),
// preserving insertion order. Set on a nil *Query is a no-op.
func (q *Query) Set(key, value string) {
	if q == nil {
		return
	}
	for i := range q.kv {
		if q.kv[i].key == key {
			q.kv[i].value = value
			return
		}
	}
	q.kv = append(q.kv, queryKV{key: key, value: value})
}

// Response is a fully read HTTP response backed by an internal pool.
// Header fields are accessed through (*Response).Header.
type Response struct {
	// StatusCode is the final HTTP status code (100..599).
	StatusCode int
	// Body is the decoded response body (gzip already decompressed).
	// It is valid only until Release is called.
	Body []byte

	headers  []headerKV
	released atomic.Bool
}

var responsePool = sync.Pool{
	New: func() any { return new(Response) },
}

// acquireResponse returns a cleared Response from the pool.
func acquireResponse() *Response {
	r, ok := responsePool.Get().(*Response)
	if !ok {
		r = new(Response)
	}
	r.released.Store(false)
	return r
}

// Header returns the value of the first response header whose name matches
// name case-insensitively, or "" when absent or when r is nil.
func (r *Response) Header(name string) string {
	if r == nil {
		return ""
	}
	name = trimOWS(name)
	for i := range r.headers {
		if strings.EqualFold(r.headers[i].name, name) {
			return r.headers[i].value
		}
	}
	return ""
}

// Release clears the Response and returns it, together with its Body and
// header buffers, to the internal pool. It is safe to call on nil and
// duplicate calls are no-ops. Neither r nor r.Body may be accessed after
// Release returns.
func (r *Response) Release() {
	if r == nil || !r.released.CompareAndSwap(false, true) {
		return
	}
	clear(r.headers)
	if cap(r.headers) > defaultMaxPooledHeadersCap {
		r.headers = nil
	} else {
		r.headers = r.headers[:0]
	}
	if cap(r.Body) > defaultMaxPooledBodyCap {
		r.Body = nil
	} else {
		r.Body = r.Body[:0]
	}
	r.StatusCode = 0
	responsePool.Put(r)
}

// trimOWS strips leading and trailing spaces and horizontal tabs.
func trimOWS(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	return s[start:end]
}

// canonicalHeaderName converts s to canonical MIME header case: the first
// character and every character following '-' are upper-cased, and all other
// ASCII letters are lower-cased. It does not allocate when s is already
// canonical.
func canonicalHeaderName(s string) string {
	upper := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (upper && 'a' <= c && c <= 'z') || (!upper && 'A' <= c && c <= 'Z') {
			return canonicalizeFrom(s, i)
		}
		upper = c == '-'
	}
	return s
}

// canonicalizeFrom rewrites s into canonical MIME case starting at index
// from; bytes before from are already canonical.
func canonicalizeFrom(s string, from int) string {
	b := []byte(s)
	upper := from == 0 || b[from-1] == '-'
	for i := from; i < len(b); i++ {
		c := b[i]
		switch {
		case upper && 'a' <= c && c <= 'z':
			b[i] = c - ('a' - 'A')
		case !upper && 'A' <= c && c <= 'Z':
			b[i] = c + ('a' - 'A')
		}
		upper = c == '-'
	}
	return string(b)
}

// tokenTable marks bytes allowed in an RFC 9110 token.
var tokenTable = func() [256]bool {
	var t [256]bool
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	for c := 'a'; c <= 'z'; c++ {
		t[c] = true
		t[c-'a'+'A'] = true
	}
	for _, c := range "!#$%&'*+-.^_`|~" {
		t[c] = true
	}
	return t
}()

// isToken reports whether s is a non-empty RFC 9110 token.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !tokenTable[s[i]] {
			return false
		}
	}
	return true
}

// isInvalidFieldByte reports whether c is an ASCII control byte forbidden in
// HTTP field values, status-line reason phrases, and chunk extensions
// (RFC 9110 Section 5.5, RFC 9112 Sections 4 and 7.1.1). Horizontal tab is
// allowed.
func isInvalidFieldByte(c byte) bool {
	return (c < 0x20 && c != '\t') || c == 0x7f
}
