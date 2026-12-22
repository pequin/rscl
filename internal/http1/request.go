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

package http1

import (
	"fmt"
	"strconv"
)

// Request is a request to encode. Header holds the client's header fields,
// Extra those of this request; a field of Extra replaces the field of
// Header with the same canonical name. All names must be canonical.
type Request struct {
	Method string
	Host   string // the Host header value: "host" or "host:port"
	Path   string
	Query  []Field
	Header []Field
	Extra  []Field
	Body   []byte
}

// Validate checks everything a caller can get wrong in r: the method, the
// path, the query and the fields of Extra. The fields of Header are the
// client's and must have been checked once, when the client was created.
func (r *Request) Validate() error {
	switch r.Method {
	case "GET", "DELETE":
		if len(r.Body) > 0 {
			return fmt.Errorf("%w: %s request with a body", ErrInvalid, r.Method)
		}
	case "POST", "PUT":
	default:
		return fmt.Errorf("%w: unsupported method %q", ErrInvalid, r.Method)
	}
	if err := ValidatePath(r.Path); err != nil {
		return err
	}
	for _, q := range r.Query {
		if q.Name == "" {
			return fmt.Errorf("%w: empty query parameter name", ErrInvalid)
		}
	}
	for _, f := range r.Extra {
		if err := ValidateField(f); err != nil {
			return err
		}
	}
	return nil
}

// ValidatePath checks an origin-form path (RFC 9112 §3.2.1) without the
// query: it starts with "/" and holds only segments of RFC 3986 pchar
// (unreserved, sub-delims, ":", "@" and percent-encoded bytes). The path is
// sent as it is: the client never escapes it.
func ValidatePath(path string) error {
	if path == "" || path[0] != '/' {
		return fmt.Errorf("%w: path %q does not start with \"/\"", ErrInvalid, path)
	}
	for i := 0; i < len(path); i++ {
		switch c := path[i]; {
		case pathTable[c]:
		case c == '?' || c == '#':
			return fmt.Errorf("%w: %q in path; pass the query separately", ErrInvalid, c)
		case c == '%':
			if i+2 >= len(path) || !isHex(path[i+1]) || !isHex(path[i+2]) {
				return fmt.Errorf("%w: invalid percent-encoding in path %q", ErrInvalid, path)
			}
			i += 2
		default:
			return fmt.Errorf("%w: byte %q in path; percent-encode it", ErrInvalid, c)
		}
	}
	return nil
}

// pathTable marks the bytes a path holds as they are: "/" and RFC 3986
// pchar except percent-encoding.
var pathTable = func() (t [256]bool) {
	for c := 'a'; c <= 'z'; c++ {
		t[c] = true
	}
	for c := 'A'; c <= 'Z'; c++ {
		t[c] = true
	}
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	for _, c := range "/-._~!$&'()*+,;=:@" {
		t[c] = true
	}
	return t
}()

// ValidateField checks a request header field: a token name in canonical
// case that the client does not manage itself, and a valid value.
func ValidateField(f Field) error {
	switch {
	case !IsToken(f.Name):
		return fmt.Errorf("%w: invalid header name %q", ErrInvalid, f.Name)
	case CanonicalName(f.Name) != f.Name:
		return fmt.Errorf("%w: header name %q is not canonical", ErrInvalid, f.Name)
	case IsReserved(f.Name):
		return fmt.Errorf("%w: header %q is managed by the client", ErrInvalid, f.Name)
	case !ValidValue(f.Value):
		return fmt.Errorf("%w: invalid value of header %q", ErrInvalid, f.Name)
	}
	return nil
}

// AppendRequest appends the encoded request to dst. r must have passed
// Validate. The request always offers gzip, and a POST or PUT request
// always carries Content-Length, even for an empty body.
func AppendRequest(dst []byte, r *Request) []byte {
	dst = append(dst, r.Method...)
	dst = append(dst, ' ')
	dst = append(dst, r.Path...)
	for i, q := range r.Query {
		if i == 0 {
			dst = append(dst, '?')
		} else {
			dst = append(dst, '&')
		}
		dst = appendQueryEscape(dst, q.Name)
		dst = append(dst, '=')
		dst = appendQueryEscape(dst, q.Value)
	}
	dst = append(dst, " HTTP/1.1\r\nHost: "...)
	dst = append(dst, r.Host...)
	dst = append(dst, "\r\n"...)
	for _, f := range r.Header {
		if !hasField(r.Extra, f.Name) {
			dst = appendField(dst, f)
		}
	}
	for _, f := range r.Extra {
		dst = appendField(dst, f)
	}
	dst = append(dst, "Accept-Encoding: gzip\r\n"...)
	if r.Method == "POST" || r.Method == "PUT" {
		dst = append(dst, "Content-Length: "...)
		dst = strconv.AppendInt(dst, int64(len(r.Body)), 10)
		dst = append(dst, "\r\n"...)
	}
	dst = append(dst, "\r\n"...)
	return append(dst, r.Body...)
}

func hasField(fields []Field, name string) bool {
	for _, f := range fields {
		if f.Name == name {
			return true
		}
	}
	return false
}

func appendField(dst []byte, f Field) []byte {
	dst = append(dst, f.Name...)
	dst = append(dst, ": "...)
	dst = append(dst, f.Value...)
	return append(dst, "\r\n"...)
}

const upperHex = "0123456789ABCDEF"

// appendQueryEscape appends s escaped exactly like url.QueryEscape: a space
// becomes '+', and every byte other than ASCII letters, digits, '-', '_',
// '.' and '~' becomes %XX.
func appendQueryEscape(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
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

func isHex(c byte) bool {
	_, ok := unhex(c)
	return ok
}

// unhex decodes one hexadecimal digit.
func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
