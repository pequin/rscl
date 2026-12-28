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
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

const (
	// MaxHead limits the status line plus the header block, counted over all
	// interim (1xx) responses and the final one together; chunk extensions
	// and trailers have a budget of the same size.
	MaxHead = 64 << 10

	// maxFraming limits the bytes of chunk framing (size lines, CRLFs and
	// trailers) of one body, so a body of tiny chunks cannot cost much more
	// to read than its payload.
	maxFraming = 1 << 20

	// exactAlloc is the largest body allocated at once from its declared
	// length; a longer one grows as its bytes arrive, so a forged length
	// cannot force a large allocation.
	exactAlloc = 1 << 20

	// minGrow is the first capacity of a body buffer that grows as bytes
	// arrive.
	minGrow = 4 << 10
)

// framing is how the length of a response body is determined (RFC 9112 §6.3).
type framing uint8

const (
	bodyNone    framing = iota // 204, 304
	bodyLength                 // Content-Length
	bodyChunked                // Transfer-Encoding: chunked
	bodyEOF                    // until the server closes the connection
)

// Head is the status and header of a final response.
type Head struct {
	Status int
	Header []Field // canonical names, in wire order
	Gzip   bool    // Content-Encoding is gzip: the body must be decompressed
	Close  bool    // the connection cannot carry another request

	framing framing
	length  int64
}

// Get returns the first value of the header field name, matched without
// regard to case.
func (h *Head) Get(name string) (string, bool) {
	for _, f := range h.Header {
		if strings.EqualFold(f.Name, name) {
			return f.Value, true
		}
	}
	return "", false
}

// Reader reads responses from one connection. It is owned by a single
// goroutine and reuses its buffers and the header strings of the previous
// response, so a steady stream of similar responses does not allocate.
type Reader struct {
	br      *bufio.Reader
	maxBody int64

	line  []byte  // a line longer than the bufio buffer
	name  []byte  // canonicalization scratch
	cache []Field // header strings of the previous final response
}

// NewReader returns a Reader that reads from br and accepts response bodies
// of at most maxBody bytes as they are on the wire.
func NewReader(br *bufio.Reader, maxBody int64) *Reader {
	return &Reader{br: br, maxBody: maxBody}
}

// ReadHead reads one final response head into h, skipping interim 1xx
// responses, and validates its framing. It returns io.EOF if the connection
// was closed before the first byte, io.ErrUnexpectedEOF if it was closed
// within the head, ErrProtocol or ErrTooLarge for an invalid response, and
// any other read error as it is.
func (r *Reader) ReadHead(h *Head) error {
	clear(h.Header)
	*h = Head{Header: h.Header[:0]}
	budget := MaxHead
	var http10 bool
	for first := true; ; first = false {
		var err error
		if http10, err = r.readHead(h, &budget, first); err != nil {
			return err
		}
		if h.Status >= 200 {
			break
		}
		switch {
		case h.Status == 101:
			return fmt.Errorf("%w: unexpected 101 Switching Protocols", ErrProtocol)
		case http10:
			return fmt.Errorf("%w: interim response in HTTP/1.0", ErrProtocol)
		case hasName(h.Header, "Content-Length") || hasName(h.Header, "Transfer-Encoding"):
			return fmt.Errorf("%w: framing header in interim %d response", ErrProtocol, h.Status)
		}
		clear(h.Header)
		h.Header = h.Header[:0]
	}
	r.remember(h.Header)

	var err error
	if h.Gzip, err = contentEncoding(h.Header); err != nil {
		return err
	}
	h.Close = http10 || connectionClose(h.Header)
	if http10 && hasName(h.Header, "Transfer-Encoding") {
		// HTTP/1.0 has no transfer codings (RFC 9112 §6.1): such a response
		// comes from a broken server or an intermediary, and its length is
		// ambiguous.
		return fmt.Errorf("%w: Transfer-Encoding in an HTTP/1.0 response", ErrProtocol)
	}
	return r.framing(h)
}

// framing decides how the body of h is delimited (RFC 9112 §6.3) and
// rejects ambiguous framing, the root of request smuggling.
func (r *Reader) framing(h *Head) error {
	te := hasName(h.Header, "Transfer-Encoding")
	if te {
		if err := checkChunked(h.Header); err != nil {
			return err
		}
	}
	n, hasLength, err := contentLength(h.Header)
	if err != nil {
		return err
	}
	switch {
	case h.Status == 204:
		if te || n > 0 {
			return fmt.Errorf("%w: body framing in a 204 response", ErrProtocol)
		}
		h.framing = bodyNone
	case h.Status == 304:
		h.framing = bodyNone // Content-Length describes the representation, not this message
	case te:
		h.framing = bodyChunked
	case hasLength:
		if n > r.maxBody {
			return fmt.Errorf("%w: Content-Length %d exceeds %d bytes", ErrTooLarge, n, r.maxBody)
		}
		h.framing, h.length = bodyLength, n
	default:
		h.framing, h.Close = bodyEOF, true
	}
	return nil
}

// ReadBody reads the body of the response whose head is h, as it is on the
// wire (not decompressed), and returns it appended to dst[:0]. Errors are
// those of ReadHead, except that io.EOF never appears: an early close is
// io.ErrUnexpectedEOF.
func (r *Reader) ReadBody(h *Head, dst []byte) ([]byte, error) {
	dst = dst[:0]
	switch h.framing {
	case bodyLength:
		return r.readN(dst, int(h.length))
	case bodyChunked:
		return r.readChunked(dst)
	case bodyEOF:
		return r.readUntilEOF(dst)
	}
	return dst, nil
}

// readHead reads one status line and header block into h, charging the
// bytes against *budget, and reports whether the response is HTTP/1.0.
func (r *Reader) readHead(h *Head, budget *int, first bool) (http10 bool, err error) {
	line, err := r.readLine(budget, first)
	if err != nil {
		return false, err
	}
	if h.Status, http10, err = parseStatusLine(line); err != nil {
		return false, err
	}
	for {
		if line, err = r.readLine(budget, false); err != nil {
			return false, err
		}
		if len(line) == 0 {
			return http10, nil
		}
		name, value, err := parseFieldLine(line)
		if err != nil {
			return false, err
		}
		r.name = appendCanonical(r.name[:0], name)
		h.Header = append(h.Header, r.intern(len(h.Header), r.name, value))
	}
}

// readLine returns the next line without its CRLF, charging its length
// against *budget. It returns io.EOF only if the connection was closed
// before the first byte of the line and atBoundary is set. The line is valid
// until the next read.
func (r *Reader) readLine(budget *int, atBoundary bool) ([]byte, error) {
	line, err := r.br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		r.line = append(r.line[:0], line...)
		for errors.Is(err, bufio.ErrBufferFull) && len(r.line) <= *budget {
			line, err = r.br.ReadSlice('\n')
			r.line = append(r.line, line...)
		}
		line = r.line
	}
	if len(line) > *budget {
		return nil, fmt.Errorf("%w: header or trailer section exceeds %d bytes", ErrTooLarge, MaxHead)
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			if atBoundary && len(line) == 0 {
				return nil, io.EOF
			}
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	*budget -= len(line)
	n := len(line)
	if n < 2 || line[n-2] != '\r' {
		return nil, fmt.Errorf("%w: line not terminated by CRLF", ErrProtocol)
	}
	return line[:n-2], nil
}

// parseStatusLine parses "HTTP/1.x SP 3DIGIT [SP reason]".
func parseStatusLine(line []byte) (code int, http10 bool, err error) {
	if len(line) < 12 || (len(line) > 12 && line[12] != ' ') {
		return 0, false, fmt.Errorf("%w: malformed status line", ErrProtocol)
	}
	switch string(line[:9]) {
	case "HTTP/1.1 ":
	case "HTTP/1.0 ":
		http10 = true
	default:
		return 0, false, fmt.Errorf("%w: unsupported HTTP version", ErrProtocol)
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
	for _, c := range line[12:] {
		if invalidFieldByte(c) {
			return 0, false, fmt.Errorf("%w: control byte in reason phrase", ErrProtocol)
		}
	}
	return code, http10, nil
}

// parseFieldLine splits a header field line into its name and its value
// without surrounding whitespace (RFC 9112 §5).
func parseFieldLine(line []byte) (name, value []byte, err error) {
	if isOWS(line[0]) {
		return nil, nil, fmt.Errorf("%w: obsolete line folding", ErrProtocol)
	}
	i := bytes.IndexByte(line, ':')
	if i < 0 || !IsToken(line[:i]) {
		return nil, nil, fmt.Errorf("%w: malformed header field", ErrProtocol)
	}
	value = trimOWS(line[i+1:])
	for _, c := range value {
		if invalidFieldByte(c) {
			return nil, nil, fmt.Errorf("%w: control byte in header field value", ErrProtocol)
		}
	}
	return line[:i], value, nil
}

func trimOWS(b []byte) []byte {
	for len(b) > 0 && isOWS(b[0]) {
		b = b[1:]
	}
	for len(b) > 0 && isOWS(b[len(b)-1]) {
		b = b[:len(b)-1]
	}
	return b
}

// commonNames interns frequent canonical response header names.
var commonNames = func() map[string]string {
	names := []string{
		"Accept-Ranges", "Access-Control-Allow-Credentials", "Access-Control-Allow-Headers",
		"Access-Control-Allow-Methods", "Access-Control-Allow-Origin", "Access-Control-Expose-Headers",
		"Access-Control-Max-Age", "Age", "Alt-Svc", "Cache-Control", "Connection",
		"Content-Encoding", "Content-Length", "Content-Security-Policy", "Content-Type", "Date",
		"Etag", "Expires", "Keep-Alive", "Last-Modified", "Location", "Pragma", "Retry-After",
		"Server", "Set-Cookie", "Strict-Transport-Security", "Transfer-Encoding", "Vary", "Via",
		"X-Amz-Cf-Id", "X-Amz-Cf-Pop", "X-Cache", "X-Content-Type-Options", "X-Frame-Options",
		"X-Mbx-Used-Weight", "X-Mbx-Used-Weight-1m", "X-Mbx-Uuid", "X-Xss-Protection",
	}
	m := make(map[string]string, len(names))
	for _, n := range names {
		m[n] = n
	}
	return m
}()

// intern returns the field for the canonical name and value at position
// idx, reusing the strings of the previous response when the bytes match.
func (r *Reader) intern(idx int, name, value []byte) Field {
	var f Field
	var haveName, haveValue bool
	if idx < len(r.cache) {
		c := r.cache[idx]
		if string(name) == c.Name {
			f.Name, haveName = c.Name, true
		}
		if string(value) == c.Value {
			f.Value, haveValue = c.Value, true
		}
	}
	if !haveName {
		if s, ok := commonNames[string(name)]; ok {
			f.Name = s
		} else {
			f.Name = string(name)
		}
	}
	if !haveValue && len(value) > 0 {
		f.Value = string(value)
	}
	return f
}

// remember keeps the header strings of a final response for intern.
func (r *Reader) remember(header []Field) {
	clear(r.cache)
	r.cache = append(r.cache[:0], header[:min(len(header), 64)]...)
}

func hasName(header []Field, name string) bool {
	for _, f := range header {
		if f.Name == name {
			return true
		}
	}
	return false
}

// contentEncoding reports whether the body is gzip-compressed. Only gzip is
// ever offered, so any other coding, or more than one, is a violation.
func contentEncoding(header []Field) (gzip bool, err error) {
	seen := false
	for _, f := range header {
		if f.Name != "Content-Encoding" {
			continue
		}
		if seen {
			return false, fmt.Errorf("%w: several Content-Encoding fields", ErrProtocol)
		}
		seen = true
		switch {
		case f.Value == "" || strings.EqualFold(f.Value, "identity"):
		case strings.EqualFold(f.Value, "gzip") || strings.EqualFold(f.Value, "x-gzip"):
			gzip = true
		default:
			return false, fmt.Errorf("%w: unsupported Content-Encoding %q", ErrProtocol, f.Value)
		}
	}
	return gzip, nil
}

// connectionClose reports whether a Connection field lists "close".
func connectionClose(header []Field) bool {
	for _, f := range header {
		if f.Name != "Connection" {
			continue
		}
		for item := range strings.SplitSeq(f.Value, ",") {
			if strings.EqualFold(strings.TrimSpace(item), "close") {
				return true
			}
		}
	}
	return false
}

// checkChunked accepts exactly one Transfer-Encoding field whose only coding
// is chunked, and no Content-Length beside it (RFC 9112 §6.1, §6.3).
func checkChunked(header []Field) error {
	count := 0
	for _, f := range header {
		switch f.Name {
		case "Content-Length":
			return fmt.Errorf("%w: both Transfer-Encoding and Content-Length", ErrProtocol)
		case "Transfer-Encoding":
			count++
			if count > 1 || !strings.EqualFold(f.Value, "chunked") {
				return fmt.Errorf("%w: unsupported Transfer-Encoding", ErrProtocol)
			}
		}
	}
	return nil
}

// contentLength returns the value of the Content-Length fields. Several
// fields are accepted only if they are identical, as in net/http ("2" and
// "02" conflict); a list in one field ("5, 5"), which RFC 9110 §8.6 lets a
// recipient accept, is rejected, as net/http does. A value too large for
// int64 is reported as math.MaxInt64.
func contentLength(header []Field) (n int64, ok bool, err error) {
	var first string
	for _, f := range header {
		if f.Name != "Content-Length" {
			continue
		}
		if ok {
			if f.Value != first {
				return 0, false, fmt.Errorf("%w: conflicting Content-Length values", ErrProtocol)
			}
			continue
		}
		if n, err = parseLength(f.Value); err != nil {
			return 0, false, err
		}
		first, ok = f.Value, true
	}
	return n, ok, nil
}

// parseLength parses 1*DIGIT, saturating at math.MaxInt64.
func parseLength(s string) (int64, error) {
	if s == "" {
		return 0, fmt.Errorf("%w: empty Content-Length", ErrProtocol)
	}
	const limit = (1<<63 - 1) / 10
	var n int64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("%w: invalid Content-Length %q", ErrProtocol, s)
		}
		if n > limit {
			n = 1<<63 - 1
			continue
		}
		n = n*10 + int64(c-'0')
		if n < 0 {
			n = 1<<63 - 1
		}
	}
	return n, nil
}

// readN appends exactly n body bytes to buf. A length up to exactAlloc, or
// one that fits the spare capacity, is allocated at once; a longer one
// grows as the bytes arrive.
func (r *Reader) readN(buf []byte, n int) ([]byte, error) {
	if n <= exactAlloc || cap(buf)-len(buf) >= n {
		buf = slices.Grow(buf, n)
		start := len(buf)
		buf = buf[:start+n]
		if _, err := io.ReadFull(r.br, buf[start:]); err != nil {
			return buf[:start], bodyError(err)
		}
		return buf, nil
	}
	for n > 0 {
		if len(buf) == cap(buf) {
			buf = slices.Grow(buf, max(min(cap(buf), n), minGrow))
		}
		m := min(cap(buf)-len(buf), n)
		start := len(buf)
		buf = buf[:start+m]
		if _, err := io.ReadFull(r.br, buf[start:]); err != nil {
			return buf[:start], bodyError(err)
		}
		n -= m
	}
	return buf, nil
}

// readUntilEOF appends a body delimited by the end of the connection,
// bounded by maxBody.
func (r *Reader) readUntilEOF(buf []byte) ([]byte, error) {
	for {
		if len(buf) == cap(buf) {
			buf = slices.Grow(buf, max(cap(buf), minGrow))
		}
		n, err := r.br.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if int64(len(buf)) > r.maxBody {
			return buf, fmt.Errorf("%w: body exceeds %d bytes", ErrTooLarge, r.maxBody)
		}
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
}

// readChunked appends a chunked body (RFC 9112 §7.1) and discards its
// trailers. Chunk extensions, redundant leading zeros and trailers share a
// budget of MaxHead bytes; all framing together is bounded by maxFraming.
func (r *Reader) readChunked(buf []byte) ([]byte, error) {
	var total int64
	meta, framing := MaxHead, 0
	for {
		lineBudget := MaxHead
		line, err := r.readLine(&lineBudget, false)
		if err != nil {
			return buf, err
		}
		size, overhead, err := parseChunkSize(line)
		if err != nil {
			return buf, err
		}
		if meta -= overhead; meta < 0 {
			return buf, fmt.Errorf("%w: chunk extensions exceed %d bytes", ErrTooLarge, MaxHead)
		}
		if framing += len(line) + 4; framing > maxFraming { // the line's CRLF and the data's CRLF
			return buf, fmt.Errorf("%w: chunk framing exceeds %d bytes", ErrTooLarge, maxFraming)
		}
		if size == 0 {
			break
		}
		if total += size; total > r.maxBody {
			return buf, fmt.Errorf("%w: body exceeds %d bytes", ErrTooLarge, r.maxBody)
		}
		if buf, err = r.readN(buf, int(size)); err != nil {
			return buf, err
		}
		if err := r.expectCRLF(); err != nil {
			return buf, err
		}
	}
	return buf, r.discardTrailers(&meta, &framing)
}

// parseChunkSize parses "chunk-size [ chunk-ext ]" and returns the size and
// the number of bytes beyond its minimal form (leading zeros, whitespace
// and extensions).
func parseChunkSize(line []byte) (size int64, overhead int, err error) {
	i := 0
	for ; i < len(line); i++ {
		d, ok := unhex(line[i])
		if !ok {
			break
		}
		if size > (1<<62)>>4 {
			return 0, 0, fmt.Errorf("%w: chunk size overflow", ErrProtocol)
		}
		size = size<<4 | int64(d)
	}
	if i == 0 {
		return 0, 0, fmt.Errorf("%w: invalid chunk size", ErrProtocol)
	}
	rest := trimOWS(line[i:])
	if len(rest) > 0 && rest[0] != ';' {
		return 0, 0, fmt.Errorf("%w: invalid chunk size", ErrProtocol)
	}
	for _, c := range rest {
		if invalidFieldByte(c) {
			return 0, 0, fmt.Errorf("%w: control byte in chunk extension", ErrProtocol)
		}
	}
	digits := i
	for digits > 1 && line[i-digits] == '0' {
		digits--
	}
	return size, len(line) - digits, nil
}

// expectCRLF consumes the CRLF that ends chunk data.
func (r *Reader) expectCRLF() error {
	for _, want := range [2]byte{'\r', '\n'} {
		c, err := r.br.ReadByte()
		if err != nil {
			return bodyError(err)
		}
		if c != want {
			return fmt.Errorf("%w: chunk data not terminated by CRLF", ErrProtocol)
		}
	}
	return nil
}

// discardTrailers reads and drops the trailer fields after the last chunk.
func (r *Reader) discardTrailers(meta, framing *int) error {
	for {
		before := *meta
		line, err := r.readLine(meta, false)
		if err != nil {
			return err
		}
		if *framing += before - *meta; *framing > maxFraming {
			return fmt.Errorf("%w: chunk framing exceeds %d bytes", ErrTooLarge, maxFraming)
		}
		if len(line) == 0 {
			return nil
		}
		if _, _, err := parseFieldLine(line); err != nil {
			return err
		}
	}
}

// bodyError turns an early end of the connection inside a body into
// io.ErrUnexpectedEOF.
func bodyError(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
