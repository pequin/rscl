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
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// commonHeaderNames interns frequent canonical response header names so
// parsing them does not allocate.
var commonHeaderNames = func() map[string]string {
	names := []string{
		"Accept-Ranges", "Access-Control-Allow-Credentials", "Access-Control-Allow-Headers",
		"Access-Control-Allow-Methods", "Access-Control-Allow-Origin", "Access-Control-Expose-Headers",
		"Access-Control-Max-Age", "Age", "Allow", "Alt-Svc", "Cache-Control", "Connection",
		"Content-Disposition", "Content-Encoding", "Content-Language", "Content-Length",
		"Content-Location", "Content-Range", "Content-Security-Policy", "Content-Type", "Date",
		"Etag", "Expires", "Keep-Alive", "Last-Modified", "Link", "Location", "Pragma",
		"Referrer-Policy", "Retry-After", "Server", "Set-Cookie", "Strict-Transport-Security",
		"Trailer", "Transfer-Encoding", "Vary", "Via", "Www-Authenticate", "X-Cache",
		"X-Content-Type-Options", "X-Frame-Options", "X-Request-Id", "X-Xss-Protection",
	}
	m := make(map[string]string, len(names))
	for _, n := range names {
		m[n] = n
	}
	return m
}()

// parseState is reusable parser state owned by the single goroutine that
// reads a connection. It keeps scratch buffers and the header strings of the
// previous response so identical header fields are reused without
// allocating. The zero value is ready to use.
type parseState struct {
	line  []byte     // accumulates lines longer than the bufio buffer
	name  []byte     // canonicalization scratch for header names
	cache []headerKV // header strings of the previous final response
}

// intern returns header strings for the canonical name and trimmed value at
// position idx, reusing previously allocated strings when the bytes match.
func (st *parseState) intern(idx int, name, value []byte) headerKV {
	var kv headerKV
	var haveName, haveValue bool
	if idx < len(st.cache) {
		c := st.cache[idx]
		if string(name) == c.name {
			kv.name, haveName = c.name, true
		}
		if string(value) == c.value {
			kv.value, haveValue = c.value, true
		}
	}
	if !haveName {
		if s, ok := commonHeaderNames[string(name)]; ok {
			kv.name = s
		} else {
			kv.name = string(name)
		}
	}
	if !haveValue && len(value) > 0 {
		kv.value = string(value)
	}
	return kv
}

// remember stores the header strings of a final response for reuse.
func (st *parseState) remember(headers []headerKV) {
	if len(headers) > defaultMaxPooledHeadersCap {
		headers = headers[:defaultMaxPooledHeadersCap]
	}
	clear(st.cache)
	st.cache = append(st.cache[:0], headers...)
}

// parseResponse reads one complete HTTP/1.1 response to a request with the
// given method from br into resp, skipping interim 1xx responses.
//
// When the response carries a non-identity Content-Encoding, the framed wire
// body is stored in *scratch, resp.Body is left empty, and the encoding is
// returned in contentEncoding; otherwise the body is stored directly in
// resp.Body and contentEncoding is empty. closeAfter reports whether the
// connection must not be reused. A nil st uses throwaway parser state. On
// error the caller owns releasing resp.
func parseResponse(br *bufio.Reader, method string, resp *Response, scratch *[]byte, st *parseState) (contentEncoding string, closeAfter bool, err error) {
	if st == nil {
		st = &parseState{}
	}
	resp.Body = resp.Body[:0]
	*scratch = (*scratch)[:0]

	budget := defaultMaxHeaderBytes
	var http10 bool
	for first := true; ; first = false {
		var code int
		code, http10, err = readHead(br, resp, st, &budget, first)
		if err != nil {
			return "", false, err
		}
		if code == 101 {
			return "", false, fmt.Errorf("%w: unexpected 101 switching protocols", ErrProtocol)
		}
		if code < 200 && http10 {
			return "", false, fmt.Errorf("%w: unexpected http/1.0 interim response", ErrProtocol)
		}
		if code >= 200 {
			resp.StatusCode = code
			break
		}
		if hasHeader(resp.headers, "Transfer-Encoding") || hasHeader(resp.headers, "Content-Length") {
			return "", false, fmt.Errorf("%w: framing header in interim %d response", ErrProtocol, code)
		}
		clear(resp.headers)
		resp.headers = resp.headers[:0]
	}
	st.remember(resp.headers)

	contentEncoding, err = responseContentEncoding(resp.headers)
	if err != nil {
		return "", false, err
	}
	closeAfter = http10 || connectionClose(resp.headers)

	dst := &resp.Body
	if contentEncoding != "" {
		dst = scratch
	}

	switch {
	case resp.StatusCode == 204:
		if hasHeader(resp.headers, "Transfer-Encoding") {
			return "", false, fmt.Errorf("%w: transfer-encoding in 204 response", ErrProtocol)
		}
		hasNonZero, clErr := validateMetadataContentLength(resp.headers)
		if clErr != nil {
			return "", false, clErr
		}
		if hasNonZero {
			return "", false, fmt.Errorf("%w: non-zero content-length in 204 response", ErrProtocol)
		}
		return contentEncoding, closeAfter, nil
	case method == "HEAD" || resp.StatusCode == 304:
		if hasHeader(resp.headers, "Transfer-Encoding") {
			if err = checkChunked(resp.headers); err != nil {
				return "", false, err
			}
		} else if _, err = validateMetadataContentLength(resp.headers); err != nil {
			return "", false, err
		}
		return contentEncoding, closeAfter, nil
	case hasHeader(resp.headers, "Transfer-Encoding"):
		if err = checkChunked(resp.headers); err != nil {
			return "", false, err
		}
		if err = readChunked(br, dst, st); err != nil {
			return "", false, err
		}
	default:
		n, ok, clErr := responseContentLength(resp.headers)
		if clErr != nil {
			return "", false, clErr
		}
		if ok {
			err = readFixed(br, dst, n)
		} else {
			closeAfter = true
			err = readUntilEOF(br, dst)
		}
		if err != nil {
			return "", false, err
		}
	}
	return contentEncoding, closeAfter, nil
}

// readHead reads a status line and header block into resp.headers, charging
// wire bytes against *budget, and returns the status code and whether the
// response is HTTP/1.0.
func readHead(br *bufio.Reader, resp *Response, st *parseState, budget *int, first bool) (code int, http10 bool, err error) {
	line, err := readLine(br, st, budget)
	if err != nil {
		return 0, false, eofError(err, first)
	}
	line, err = stripCRLF(line)
	if err != nil {
		return 0, false, err
	}
	code, http10, err = parseStatusLine(line)
	if err != nil {
		return 0, false, err
	}
	for {
		line, err = readLine(br, st, budget)
		if err != nil {
			return 0, false, eofError(err, false)
		}
		if line, err = stripCRLF(line); err != nil {
			return 0, false, err
		}
		if len(line) == 0 {
			return code, http10, nil
		}
		name, value, err := parseHeaderLine(line)
		if err != nil {
			return 0, false, err
		}
		st.name = appendCanonical(st.name[:0], name)
		resp.headers = append(resp.headers, st.intern(len(resp.headers), st.name, value))
	}
}

// errCleanEOF marks EOF before the first byte of a line. It never escapes
// the parser: callers convert it with eofError.
var errCleanEOF = errors.New("rscl: eof before line start")

// eofError converts errCleanEOF into a connection-closed error. A clean EOF
// at a message boundary keeps io.EOF as the cause; anywhere else it is an
// unexpected EOF.
func eofError(err error, atBoundary bool) error {
	if !errors.Is(err, errCleanEOF) {
		return err
	}
	if atBoundary {
		return fmt.Errorf("%w: %w", ErrConnectionClosed, io.EOF)
	}
	return fmt.Errorf("%w: %w", ErrConnectionClosed, io.ErrUnexpectedEOF)
}

// readLine returns the next line including its terminating '\n', charging
// its length against *budget. The returned slice is valid only until the
// next read from br.
func readLine(br *bufio.Reader, st *parseState, budget *int) ([]byte, error) {
	line, err := br.ReadSlice('\n')
	if err == nil {
		if len(line) > *budget {
			return nil, fmt.Errorf("%w: header block exceeds %d bytes", ErrResponseTooLarge, defaultMaxHeaderBytes)
		}
		*budget -= len(line)
		return line, nil
	}
	if !errors.Is(err, bufio.ErrBufferFull) {
		if errors.Is(err, io.EOF) && len(line) == 0 {
			return nil, errCleanEOF
		}
		return nil, readError(err)
	}
	st.line = append(st.line[:0], line...)
	for {
		if len(st.line) > *budget {
			return nil, fmt.Errorf("%w: header block exceeds %d bytes", ErrResponseTooLarge, defaultMaxHeaderBytes)
		}
		line, err = br.ReadSlice('\n')
		st.line = append(st.line, line...)
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, readError(err)
		}
	}
	if len(st.line) > *budget {
		return nil, fmt.Errorf("%w: header block exceeds %d bytes", ErrResponseTooLarge, defaultMaxHeaderBytes)
	}
	*budget -= len(st.line)
	return st.line, nil
}

// readError maps a mid-message read failure to a session-ending sentinel
// while keeping the root cause checkable.
func readError(err error) error {
	if isTimeout(err) {
		return fmt.Errorf("%w: %w", ErrTimeout, err)
	}
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("%w: %w", ErrConnectionClosed, err)
}

// isTimeout reports whether err or any error in its unwrap tree is a deadline
// or timeout error.
func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	return hasTimeoutNode(err)
}

// hasTimeoutNode walks both single-error and multi-error unwrap trees so a
// non-timeout branch never masks a sibling timeout error.
func hasTimeoutNode(err error) bool {
	for err != nil {
		if te, ok := err.(interface{ Timeout() bool }); ok && te.Timeout() { //nolint:errorlint // explicit per-node walk across Unwrap() error and Unwrap() []error trees
			return true
		}
		switch u := err.(type) { //nolint:errorlint // explicit unwrap tree traversal
		case interface{ Unwrap() error }:
			err = u.Unwrap()
		case interface{ Unwrap() []error }:
			for _, child := range u.Unwrap() {
				if hasTimeoutNode(child) {
					return true
				}
			}
			return false
		default:
			return false
		}
	}
	return false
}

// stripCRLF removes the mandatory "\r\n" terminator from line.
func stripCRLF(line []byte) ([]byte, error) {
	n := len(line)
	if n < 2 || line[n-2] != '\r' || line[n-1] != '\n' {
		return nil, fmt.Errorf("%w: line not terminated by crlf", ErrProtocol)
	}
	return line[:n-2], nil
}

// parseStatusLine parses "HTTP/1.x SP 3DIGIT [SP reason]" without CRLF.
func parseStatusLine(line []byte) (code int, http10 bool, err error) {
	if len(line) < 12 {
		return 0, false, fmt.Errorf("%w: malformed status line", ErrProtocol)
	}
	switch string(line[:9]) {
	case "HTTP/1.1 ":
	case "HTTP/1.0 ":
		http10 = true
	default:
		return 0, false, fmt.Errorf("%w: unsupported http version", ErrProtocol)
	}
	for _, c := range line[9:12] {
		if c < '0' || c > '9' {
			return 0, false, fmt.Errorf("%w: malformed status code", ErrProtocol)
		}
		code = code*10 + int(c-'0')
	}
	if code < 100 || code > 599 {
		return 0, false, fmt.Errorf("%w: status code %d out of range", ErrProtocol, code)
	}
	if len(line) > 12 && line[12] != ' ' {
		return 0, false, fmt.Errorf("%w: malformed status line", ErrProtocol)
	}
	for _, c := range line[12:] {
		if isInvalidFieldByte(c) {
			return 0, false, fmt.Errorf("%w: control byte in status line", ErrProtocol)
		}
	}
	return code, http10, nil
}

// parseHeaderLine splits a header field line (without CRLF) into its name
// and OWS-trimmed value.
func parseHeaderLine(line []byte) (name, value []byte, err error) {
	if line[0] == ' ' || line[0] == '\t' {
		return nil, nil, fmt.Errorf("%w: obsolete header line folding", ErrProtocol)
	}
	i := bytes.IndexByte(line, ':')
	if i <= 0 {
		return nil, nil, fmt.Errorf("%w: malformed header field", ErrProtocol)
	}
	name = line[:i]
	if !isTokenBytes(name) {
		return nil, nil, fmt.Errorf("%w: invalid header field name", ErrProtocol)
	}
	value = trimOWSBytes(line[i+1:])
	for _, c := range value {
		if isInvalidFieldByte(c) {
			return nil, nil, fmt.Errorf("%w: control byte in header field value", ErrProtocol)
		}
	}
	return name, value, nil
}

// isTokenBytes reports whether b is a non-empty RFC 9110 token.
func isTokenBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !tokenTable[c] {
			return false
		}
	}
	return true
}

// trimOWSBytes strips leading and trailing spaces and horizontal tabs.
func trimOWSBytes(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	return b
}

// appendCanonical appends name in canonical MIME header case to dst.
func appendCanonical(dst, name []byte) []byte {
	upper := true
	for _, c := range name {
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

// hasHeader reports whether headers contain the canonical name.
func hasHeader(headers []headerKV, name string) bool {
	for i := range headers {
		if headers[i].name == name {
			return true
		}
	}
	return false
}

// responseContentEncoding returns the single non-identity Content-Encoding,
// or "" when absent or identity. Multiple Content-Encoding fields or
// unsupported codings fail with ErrProtocol.
func responseContentEncoding(headers []headerKV) (string, error) {
	var enc string
	var seen bool
	for i := range headers {
		if headers[i].name != "Content-Encoding" {
			continue
		}
		if seen {
			return "", fmt.Errorf("%w: multiple content-encoding fields", ErrProtocol)
		}
		enc, seen = headers[i].value, true
	}
	gz, err := isGzipEncoding(enc)
	if err != nil {
		return "", err
	}
	if !gz {
		return "", nil
	}
	return enc, nil
}

// connectionClose reports whether any Connection field lists "close".
func connectionClose(headers []headerKV) bool {
	for i := range headers {
		if headers[i].name == "Connection" && hasListToken(headers[i].value, "close") {
			return true
		}
	}
	return false
}

// hasListToken reports whether the comma-separated list contains token
// (case-insensitive).
func hasListToken(list, token string) bool {
	for list != "" {
		var item string
		if i := strings.IndexByte(list, ','); i >= 0 {
			item, list = list[:i], list[i+1:]
		} else {
			item, list = list, ""
		}
		if strings.EqualFold(trimOWS(item), token) {
			return true
		}
	}
	return false
}

// checkChunked validates Transfer-Encoding framing: exactly one field with
// the single coding "chunked" and no Content-Length (smuggling defense).
func checkChunked(headers []headerKV) error {
	count := 0
	for i := range headers {
		switch headers[i].name {
		case "Content-Length":
			return fmt.Errorf("%w: both transfer-encoding and content-length present", ErrProtocol)
		case "Transfer-Encoding":
			count++
			if count > 1 || !strings.EqualFold(headers[i].value, "chunked") {
				return fmt.Errorf("%w: unsupported transfer-encoding", ErrProtocol)
			}
		}
	}
	return nil
}

// validateMetadataContentLength validates Content-Length syntax and
// cross-field equality on responses without a wire body (HEAD, 204, 304)
// without enforcing defaultMaxBodySize on representation metadata.
func validateMetadataContentLength(headers []headerKV) (hasNonZero bool, err error) {
	var canon string
	var seen bool
	for i := range headers {
		if headers[i].name != "Content-Length" {
			continue
		}
		list := headers[i].value
		for {
			var item string
			idx := strings.IndexByte(list, ',')
			if idx >= 0 {
				item, list = list[:idx], list[idx+1:]
			} else {
				item = list
			}
			item = trimOWS(item)
			if item == "" {
				return false, fmt.Errorf("%w: empty content-length", ErrProtocol)
			}
			for j := 0; j < len(item); j++ {
				if item[j] < '0' || item[j] > '9' {
					return false, fmt.Errorf("%w: invalid content-length", ErrProtocol)
				}
			}
			c := trimLeadingZeros(item)
			if seen && c != canon {
				return false, fmt.Errorf("%w: conflicting content-length values", ErrProtocol)
			}
			canon, seen = c, true
			if idx < 0 {
				break
			}
		}
	}
	return seen && canon != "0", nil
}

// responseContentLength returns the declared body length. ok is false when
// no Content-Length field is present. Multiple or list values must be
// identical; values above defaultMaxBodySize fail with ErrResponseTooLarge.
func responseContentLength(headers []headerKV) (n int64, ok bool, err error) {
	var canon string
	for i := range headers {
		if headers[i].name != "Content-Length" {
			continue
		}
		list := headers[i].value
		for {
			var item string
			idx := strings.IndexByte(list, ',')
			if idx >= 0 {
				item, list = list[:idx], list[idx+1:]
			} else {
				item = list
			}
			item = trimOWS(item)
			v, perr := parseContentLength(item)
			if perr != nil {
				return 0, false, perr
			}
			c := trimLeadingZeros(item)
			if ok && c != canon {
				return 0, false, fmt.Errorf("%w: conflicting content-length values", ErrProtocol)
			}
			n, canon, ok = v, c, true
			if idx < 0 {
				break
			}
		}
	}
	if ok && n > defaultMaxBodySize {
		return 0, false, fmt.Errorf("%w: content-length exceeds %d bytes", ErrResponseTooLarge, defaultMaxBodySize)
	}
	return n, ok, nil
}

// trimLeadingZeros strips leading '0' bytes from a non-empty digit string,
// leaving a single "0" when every digit is zero.
func trimLeadingZeros(s string) string {
	for len(s) > 1 && s[0] == '0' {
		s = s[1:]
	}
	return s
}

// parseContentLength parses a non-negative decimal, saturating at
// defaultMaxBodySize+1 so oversized values are reported as too large.
func parseContentLength(s string) (int64, error) {
	if s == "" {
		return 0, fmt.Errorf("%w: empty content-length", ErrProtocol)
	}
	var n int64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("%w: invalid content-length", ErrProtocol)
		}
		if n <= defaultMaxBodySize {
			n = n*10 + int64(c-'0')
		}
	}
	if n > defaultMaxBodySize {
		n = defaultMaxBodySize + 1
	}
	return n, nil
}

// growBuf returns buf resized to length need, preserving its contents and
// growing geometrically up to defaultMaxBodySize.
func growBuf(buf []byte, need int) []byte {
	if need <= cap(buf) {
		return buf[:need]
	}
	newCap := 2 * cap(buf)
	if newCap < 4096 {
		newCap = 4096
	}
	if newCap < need {
		newCap = need
	}
	if limit := int(defaultMaxBodySize) + 1; newCap > limit && need <= limit {
		newCap = limit
	}
	nb := make([]byte, need, newCap)
	copy(nb, buf)
	return nb
}

// readFixed reads exactly n body bytes into *dst.
func readFixed(br *bufio.Reader, dst *[]byte, n int64) error {
	size := int(n)
	buf := (*dst)[:0]
	if size <= defaultMaxPooledBodyCap || cap(buf) >= size {
		if cap(buf) < size {
			buf = make([]byte, size)
		} else {
			buf = buf[:size]
		}
		*dst = buf
		if _, err := io.ReadFull(br, buf); err != nil {
			return readError(err)
		}
		return nil
	}
	var err error
	*dst, err = readIncremental(br, buf, size)
	return err
}

// readIncremental reads exactly size bytes from br and appends them to buf,
// growing capacity geometrically from defaultReadBufferSize up to
// len(buf)+size so an unbacked wire length cannot force a multi-MiB
// allocation before bytes arrive.
func readIncremental(br *bufio.Reader, buf []byte, size int) ([]byte, error) {
	want := len(buf) + size
	rem := size
	for rem > 0 {
		if len(buf) == cap(buf) {
			newCap := 2 * cap(buf)
			if newCap < defaultReadBufferSize {
				newCap = defaultReadBufferSize
			}
			if newCap > want {
				newCap = want
			}
			nb := make([]byte, len(buf), newCap)
			copy(nb, buf)
			buf = nb
		}
		avail := min(cap(buf)-len(buf), rem)
		m, err := br.Read(buf[len(buf) : len(buf)+avail])
		buf = buf[:len(buf)+m]
		rem -= m
		if rem == 0 {
			return buf, nil
		}
		if err != nil {
			return buf, readError(err)
		}
	}
	return buf, nil
}

// readUntilEOF reads a close-delimited body into *dst, bounded by
// defaultMaxBodySize.
func readUntilEOF(br *bufio.Reader, dst *[]byte) error {
	buf := (*dst)[:0]
	defer func() { *dst = buf }()
	for {
		if len(buf) == cap(buf) {
			if int64(len(buf)) > defaultMaxBodySize {
				return fmt.Errorf("%w: body exceeds %d bytes", ErrResponseTooLarge, defaultMaxBodySize)
			}
			buf = growBuf(buf, len(buf)+1)[:len(buf)]
		}
		n, err := br.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if int64(len(buf)) > defaultMaxBodySize {
			return fmt.Errorf("%w: body exceeds %d bytes", ErrResponseTooLarge, defaultMaxBodySize)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return readError(err)
		}
	}
}

// readChunked decodes a chunked body into *dst and discards trailers.
// Non-minimal chunk-size bytes (redundant leading zeros, whitespace, and
// chunk extensions) share a single defaultMaxHeaderBytes metadata budget with
// trailers, while total chunk-framing bytes are bounded by
// defaultMaxPooledBodyCap.
func readChunked(br *bufio.Reader, dst *[]byte, st *parseState) error {
	buf := (*dst)[:0]
	defer func() { *dst = buf }()
	var (
		total        int64
		metaBudget   = defaultMaxHeaderBytes
		framingBytes int
	)
	for {
		lineCap := min(defaultMaxHeaderBytes, metaBudget+64)
		rawLine, err := readLine(br, st, &lineCap)
		if err != nil {
			return eofError(err, false)
		}
		rawLen := len(rawLine)
		line, err := stripCRLF(rawLine)
		if err != nil {
			return err
		}
		size, overhead, err := parseChunkSize(line)
		if err != nil {
			return err
		}
		if overhead > metaBudget {
			return fmt.Errorf("%w: chunk metadata exceeds %d bytes", ErrResponseTooLarge, defaultMaxHeaderBytes)
		}
		metaBudget -= overhead
		framingBytes += rawLen
		if framingBytes > defaultMaxPooledBodyCap {
			return fmt.Errorf("%w: chunk framing exceeds %d bytes", ErrResponseTooLarge, defaultMaxPooledBodyCap)
		}
		if size == 0 {
			break
		}
		if total+size > defaultMaxBodySize {
			return fmt.Errorf("%w: body exceeds %d bytes", ErrResponseTooLarge, defaultMaxBodySize)
		}
		if size <= defaultMaxPooledBodyCap || cap(buf)-len(buf) >= int(size) {
			start := len(buf)
			buf = growBuf(buf, start+int(size))
			if _, err := io.ReadFull(br, buf[start:]); err != nil {
				return readError(err)
			}
		} else {
			buf, err = readIncremental(br, buf, int(size))
			if err != nil {
				return err
			}
		}
		total += size
		if err := expectCRLF(br); err != nil {
			return err
		}
		framingBytes += 2
		if framingBytes > defaultMaxPooledBodyCap {
			return fmt.Errorf("%w: chunk framing exceeds %d bytes", ErrResponseTooLarge, defaultMaxPooledBodyCap)
		}
	}
	return discardTrailers(br, st, &metaBudget, &framingBytes)
}

// expectCRLF consumes the "\r\n" that terminates chunk data.
func expectCRLF(br *bufio.Reader) error {
	for _, want := range [2]byte{'\r', '\n'} {
		c, err := br.ReadByte()
		if err != nil {
			return readError(err)
		}
		if c != want {
			return fmt.Errorf("%w: chunk data not terminated by crlf", ErrProtocol)
		}
	}
	return nil
}

// parseChunkSize parses "hex-size [BWS ; extensions]" without CRLF and
// returns the chunk size alongside the number of non-minimal bytes (redundant
// leading zeros, whitespace, and chunk extensions).
func parseChunkSize(line []byte) (size int64, overhead int, err error) {
	var n int64
	i := 0
	for ; i < len(line); i++ {
		d, ok := unhex(line[i])
		if !ok {
			break
		}
		if n > (1<<62)>>4 {
			return 0, 0, fmt.Errorf("%w: chunk size overflow", ErrProtocol)
		}
		n = n<<4 | int64(d)
	}
	if i == 0 {
		return 0, 0, fmt.Errorf("%w: invalid chunk size", ErrProtocol)
	}
	rest := trimOWSBytes(line[i:])
	if len(rest) > 0 && rest[0] != ';' {
		return 0, 0, fmt.Errorf("%w: invalid chunk size", ErrProtocol)
	}
	for _, c := range rest {
		if isInvalidFieldByte(c) {
			return 0, 0, fmt.Errorf("%w: control byte in chunk extension", ErrProtocol)
		}
	}
	leadingZeros := 0
	for leadingZeros < i && line[leadingZeros] == '0' {
		leadingZeros++
	}
	minDigits := i - leadingZeros
	if minDigits == 0 {
		minDigits = 1
	}
	return n, len(line) - minDigits, nil
}

// unhex decodes a single hexadecimal digit.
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

// discardTrailers parses and drops trailer fields up to the final empty
// line, charging wire bytes against the shared chunk metadata and framing
// budgets.
func discardTrailers(br *bufio.Reader, st *parseState, budget, framingBytes *int) error {
	for {
		line, err := readLine(br, st, budget)
		if err != nil {
			return eofError(err, false)
		}
		*framingBytes += len(line)
		if *framingBytes > defaultMaxPooledBodyCap {
			return fmt.Errorf("%w: chunk framing exceeds %d bytes", ErrResponseTooLarge, defaultMaxPooledBodyCap)
		}
		if line, err = stripCRLF(line); err != nil {
			return err
		}
		if len(line) == 0 {
			return nil
		}
		if _, _, err := parseHeaderLine(line); err != nil {
			return err
		}
	}
}
