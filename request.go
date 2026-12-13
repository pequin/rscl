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
	"fmt"
	"strconv"
	"sync"
)

// reservedHeaders lists canonical header names that rscl manages itself and
// that callers must never supply.
var reservedHeaders = [...]string{
	"Host",
	"Content-Length",
	"Transfer-Encoding",
	"Connection",
	"Keep-Alive",
	"Proxy-Connection",
	"Upgrade",
	"Te",
	"Trailer",
	"Accept-Encoding",
	"Expect",
}

// isReservedHeader reports whether the canonical name is managed by rscl.
func isReservedHeader(name string) bool {
	for _, r := range reservedHeaders {
		if name == r {
			return true
		}
	}
	return false
}

// validateHeader checks every entry of h. A nil h is valid.
func validateHeader(h *Header) error {
	if h == nil {
		return nil
	}
	for i := range h.kv {
		name, value := h.kv[i].name, h.kv[i].value
		if !isToken(name) {
			return fmt.Errorf("%w: invalid header name %q", ErrInvalidRequest, name)
		}
		if isReservedHeader(name) {
			return fmt.Errorf("%w: reserved header %q", ErrInvalidRequest, name)
		}
		for j := 0; j < len(value); j++ {
			if isInvalidFieldByte(value[j]) {
				return fmt.Errorf("%w: forbidden control byte in header %q", ErrInvalidRequest, name)
			}
		}
	}
	return nil
}

// validatePath checks that path is an absolute RFC 9112 origin-form path
// containing strictly printable ASCII bytes, valid %XX escapes, and no query
// or fragment delimiter.
func validatePath(path string) error {
	if path == "" || path[0] != '/' {
		return fmt.Errorf("%w: path must start with \"/\"", ErrInvalidRequest)
	}
	for i := 0; i < len(path); i++ {
		switch c := path[i]; {
		case c <= 0x20 || c >= 0x7f:
			return fmt.Errorf("%w: forbidden byte 0x%02x in path", ErrInvalidRequest, c)
		case c == '?' || c == '#':
			return fmt.Errorf("%w: forbidden %q in path", ErrInvalidRequest, c)
		case c == '%':
			if i+2 >= len(path) {
				return fmt.Errorf("%w: invalid percent-encoding in path", ErrInvalidRequest)
			}
			_, ok1 := unhex(path[i+1])
			_, ok2 := unhex(path[i+2])
			if !ok1 || !ok2 {
				return fmt.Errorf("%w: invalid percent-encoding in path", ErrInvalidRequest)
			}
		}
	}
	return nil
}

// validateQuery rejects empty keys. A nil or empty q is valid.
func validateQuery(q *Query) error {
	if q == nil {
		return nil
	}
	for i := range q.kv {
		if q.kv[i].key == "" {
			return fmt.Errorf("%w: empty query key", ErrInvalidRequest)
		}
	}
	return nil
}

// validateBody enforces the request body size limit.
func validateBody(body []byte) error {
	if int64(len(body)) > defaultMaxBodySize {
		return fmt.Errorf("%w: body of %d bytes exceeds %d bytes", ErrInvalidRequest, len(body), defaultMaxBodySize)
	}
	return nil
}

// requestBuf wraps a reusable encoding buffer so it can be pooled without
// allocating on Put.
type requestBuf struct {
	b []byte
}

var requestBufPool = sync.Pool{
	New: func() any { return &requestBuf{b: make([]byte, 0, defaultWriteBufferSize)} },
}

// acquireRequestBuf returns an empty pooled request buffer.
func acquireRequestBuf() *requestBuf {
	rb, ok := requestBufPool.Get().(*requestBuf)
	if !ok {
		rb = &requestBuf{b: make([]byte, 0, defaultWriteBufferSize)}
	}
	rb.b = rb.b[:0]
	return rb
}

// releaseRequestBuf returns rb to the pool, dropping oversized backing
// arrays so a single large request does not pin memory indefinitely.
func releaseRequestBuf(rb *requestBuf) {
	if rb == nil {
		return
	}
	if cap(rb.b) > defaultMaxPooledBodyCap {
		rb.b = nil
	} else {
		rb.b = rb.b[:0]
	}
	requestBufPool.Put(rb)
}

// appendRequest validates the per-request inputs and appends the HTTP/1.1
// wire form of the request to dst. clientHeaders must already be validated
// (see validateHeader); per-request headers override client headers with the
// same canonical name. On error dst is returned unchanged. appendRequest
// never retains headers, query, or body.
func appendRequest(dst []byte, method, host, path string, clientHeaders, headers *Header, query *Query, body []byte) ([]byte, error) {
	if err := validatePath(path); err != nil {
		return dst, err
	}
	if err := validateQuery(query); err != nil {
		return dst, err
	}
	if err := validateHeader(headers); err != nil {
		return dst, err
	}
	if err := validateBody(body); err != nil {
		return dst, err
	}

	dst = append(dst, method...)
	dst = append(dst, ' ')
	dst = append(dst, path...)
	if query != nil && len(query.kv) > 0 {
		dst = append(dst, '?')
		for i := range query.kv {
			if i > 0 {
				dst = append(dst, '&')
			}
			dst = appendQueryEscape(dst, query.kv[i].key)
			dst = append(dst, '=')
			dst = appendQueryEscape(dst, query.kv[i].value)
		}
	}
	dst = append(dst, " HTTP/1.1\r\nHost: "...)
	dst = append(dst, host...)
	dst = append(dst, "\r\n"...)

	if clientHeaders != nil {
		for i := range clientHeaders.kv {
			if headers.has(clientHeaders.kv[i].name) {
				continue
			}
			dst = appendHeaderLine(dst, clientHeaders.kv[i])
		}
	}
	if headers != nil {
		for i := range headers.kv {
			dst = appendHeaderLine(dst, headers.kv[i])
		}
	}
	if defaultGzipEnabled {
		dst = append(dst, "Accept-Encoding: gzip\r\n"...)
	}
	if method == "POST" || method == "PUT" {
		dst = append(dst, "Content-Length: "...)
		dst = strconv.AppendInt(dst, int64(len(body)), 10)
		dst = append(dst, "\r\n"...)
	}
	dst = append(dst, "\r\n"...)
	if method == "POST" || method == "PUT" {
		dst = append(dst, body...)
	}
	return dst, nil
}

// has reports whether h contains the canonical name. A nil h has no entries.
func (h *Header) has(name string) bool {
	if h == nil {
		return false
	}
	for i := range h.kv {
		if h.kv[i].name == name {
			return true
		}
	}
	return false
}

// appendHeaderLine appends "Name: value\r\n" to dst.
func appendHeaderLine(dst []byte, kv headerKV) []byte {
	dst = append(dst, kv.name...)
	dst = append(dst, ": "...)
	dst = append(dst, kv.value...)
	return append(dst, "\r\n"...)
}

const upperHex = "0123456789ABCDEF"

// appendQueryEscape appends s escaped exactly like url.QueryEscape (space
// becomes '+', and every byte other than ASCII letters, digits, '-', '_',
// '.', and '~' becomes %XX) without allocating.
func appendQueryEscape(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			dst = append(dst, c)
		case c == ' ':
			dst = append(dst, '+')
		default:
			dst = append(dst, '%', upperHex[c>>4], upperHex[c&0x0f])
		}
	}
	return dst
}
