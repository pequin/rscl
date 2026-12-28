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

// Package http1 encodes HTTP/1.1 requests and parses HTTP/1.1 responses
// (RFC 9112). It does no I/O of its own beyond reading from the
// bufio.Reader it is given, sets no deadlines and knows nothing of
// sessions: the caller owns the connection.
package http1

import "errors"

var (
	// ErrInvalid: the request is invalid; nothing was encoded.
	ErrInvalid = errors.New("http1: invalid request")

	// ErrProtocol: the response violates HTTP/1.1.
	ErrProtocol = errors.New("http1: protocol violation")

	// ErrTooLarge: the response head or body exceeds its limit.
	ErrTooLarge = errors.New("http1: response too large")
)

// Field is one header field or one query parameter.
type Field struct {
	Name  string
	Value string
}

// tokenTable marks the bytes allowed in an RFC 9110 token (§5.6.2).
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

// IsToken reports whether s is a non-empty RFC 9110 token, the syntax of a
// method and a header field name.
func IsToken[S ~string | ~[]byte](s S) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !tokenTable[s[i]] {
			return false
		}
	}
	return true
}

// ValidValue reports whether s is a valid header field value: no control
// bytes except horizontal tab, and no leading or trailing whitespace.
func ValidValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if invalidFieldByte(s[i]) {
			return false
		}
	}
	return s == "" || (!isOWS(s[0]) && !isOWS(s[len(s)-1]))
}

// invalidFieldByte reports whether c may not appear in a field value or a
// reason phrase: a control byte other than horizontal tab, or DEL.
func invalidFieldByte(c byte) bool {
	return (c < 0x20 && c != '\t') || c == 0x7f
}

func isOWS(c byte) bool { return c == ' ' || c == '\t' }

// CanonicalName returns name in canonical MIME header case ("content-type"
// becomes "Content-Type"). It allocates only when name changes.
func CanonicalName(name string) string {
	upper := true
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (upper && 'a' <= c && c <= 'z') || (!upper && 'A' <= c && c <= 'Z') {
			return string(appendCanonical(make([]byte, 0, len(name)), name))
		}
		upper = c == '-'
	}
	return name
}

// appendCanonical appends name in canonical MIME header case to dst.
func appendCanonical[S string | []byte](dst []byte, name S) []byte {
	upper := true
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case upper && 'a' <= c && c <= 'z':
			c -= 'a' - 'A'
		case !upper && 'A' <= c && c <= 'Z':
			c += 'a' - 'A'
		}
		dst = append(dst, c)
		upper = c == '-'
	}
	return dst
}

// reserved lists the request header fields the client manages itself
// (canonical names). A caller may not set them.
var reserved = [...]string{
	"Host", "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive",
	"Proxy-Connection", "Upgrade", "Te", "Trailer", "Accept-Encoding", "Expect",
}

// IsReserved reports whether the canonical name belongs to a header field
// the client manages itself.
func IsReserved(canonical string) bool {
	for _, r := range reserved {
		if canonical == r {
			return true
		}
	}
	return false
}
