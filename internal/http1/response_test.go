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
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// read parses one response from raw and returns its head and wire body.
func read(raw string, maxBody int64) (Head, string, error) {
	r := NewReader(bufio.NewReaderSize(strings.NewReader(raw), 16), maxBody)
	var h Head
	if err := r.ReadHead(&h); err != nil {
		return h, "", err
	}
	body, err := r.ReadBody(&h, nil)
	return h, string(body), err
}

func TestReadValid(t *testing.T) {
	tests := []struct {
		name   string
		raw    string
		status int
		body   string
		gzip   bool
		close  bool
	}{
		{"content-length", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 200, "hello", false, false},
		{"no reason", "HTTP/1.1 404\r\nContent-Length: 0\r\n\r\n", 404, "", false, false},
		{"empty reason", "HTTP/1.1 500 \r\nContent-Length: 0\r\n\r\n", 500, "", false, false},
		{"reason with obs-text", "HTTP/1.1 200 Gut\xfc\tok\r\nContent-Length: 0\r\n\r\n", 200, "", false, false},
		{"leading zeros", "HTTP/1.1 200 OK\r\nContent-Length: 005\r\n\r\nhello", 200, "hello", false, false},
		{"equal duplicate length", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi", 200, "hi", false, false},
		{"chunked", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", 200, "hello world", false, false},
		{"chunked case", "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\nA\r\n0123456789\r\n0\r\n\r\n", 200, "0123456789", false, false},
		{"chunk extensions and trailers", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;a=b ; c\r\nabc\r\n0 ;x\r\nX-T: 1\r\nX-U: 2\r\n\r\n", 200, "abc", false, false},
		{"chunk size with zeros", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0003\r\nabc\r\n000\r\n\r\n", 200, "abc", false, false},
		{"until close", "HTTP/1.1 200 OK\r\n\r\nthe rest", 200, "the rest", false, true},
		{"204", "HTTP/1.1 204 No Content\r\n\r\n", 204, "", false, false},
		{"204 zero length", "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", 204, "", false, false},
		{"304 with length", "HTTP/1.1 304 Not Modified\r\nContent-Length: 1234\r\n\r\n", 304, "", false, false},
		{"304 chunked", "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n", 304, "", false, false},
		{"interim", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 200, "ok", false, false},
		{"http/1.0", "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", 200, "ok", false, true},
		{"connection close", "HTTP/1.1 200 OK\r\nConnection: keep-alive, Close\r\nContent-Length: 2\r\n\r\nok", 200, "ok", false, true},
		{"gzip", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nxyz", 200, "xyz", true, false},
		{"x-gzip", "HTTP/1.1 200 OK\r\nContent-Encoding: X-GZIP\r\nContent-Length: 0\r\n\r\n", 200, "", true, false},
		{"identity", "HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 0\r\n\r\n", 200, "", false, false},
		{"empty values and spacing", "HTTP/1.1 200 OK\r\nX-Empty:\r\nX-Pad: \t v \t\r\nContent-Length:0\r\n\r\n", 200, "", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, body, err := read(tt.raw, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			if h.Status != tt.status || body != tt.body || h.Gzip != tt.gzip || h.Close != tt.close {
				t.Errorf("got status %d body %q gzip %v close %v", h.Status, body, h.Gzip, h.Close)
			}
		})
	}
}

func TestReadHeader(t *testing.T) {
	h, _, err := read("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nX-MBX-USED-WEIGHT-1M: 41\r\n"+
		"Set-Cookie: a\r\nSet-Cookie: b\r\nX-Pad:  v  \r\nContent-Length: 0\r\n\r\n", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	want := []Field{{"Content-Type", "application/json"}, {"X-Mbx-Used-Weight-1m", "41"},
		{"Set-Cookie", "a"}, {"Set-Cookie", "b"}, {"X-Pad", "v"}, {"Content-Length", "0"}}
	if fmt.Sprint(h.Header) != fmt.Sprint(want) {
		t.Errorf("header %v, want %v", h.Header, want)
	}
	for name, want := range map[string]string{"x-mbx-used-weight-1m": "41", "SET-COOKIE": "a", "x-pad": "v"} {
		if v, ok := h.Get(name); !ok || v != want {
			t.Errorf("Get(%q) = %q, %v", name, v, ok)
		}
	}
	if v, ok := h.Get("Retry-After"); ok || v != "" {
		t.Errorf("Get of a missing field = %q, %v", v, ok)
	}
}

func TestReadInvalid(t *testing.T) {
	const big = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
	tests := []struct {
		name string
		raw  string
		want error
	}{
		{"bare LF", "HTTP/1.1 200 OK\nContent-Length: 0\n\n", ErrProtocol},
		{"bare LF in field", "HTTP/1.1 200 OK\r\nContent-Length: 0\n\r\n", ErrProtocol},
		{"http/2", "HTTP/2.0 200 OK\r\n\r\n", ErrProtocol},
		{"lowercase version", "http/1.1 200 OK\r\n\r\n", ErrProtocol},
		{"short status", "HTTP/1.1 20\r\n\r\n", ErrProtocol},
		{"letters in status", "HTTP/1.1 2x0 OK\r\n\r\n", ErrProtocol},
		{"status 600", "HTTP/1.1 600 X\r\n\r\n", ErrProtocol},
		{"status 099", "HTTP/1.1 099 X\r\n\r\n", ErrProtocol},
		{"no space after status", "HTTP/1.1 200OK\r\n\r\n", ErrProtocol},
		{"control in reason", "HTTP/1.1 200 O\x00K\r\n\r\n", ErrProtocol},
		{"101", "HTTP/1.1 101 Switching Protocols\r\n\r\n", ErrProtocol},
		{"interim in 1.0", "HTTP/1.0 100 Continue\r\n\r\nHTTP/1.0 200 OK\r\n\r\n", ErrProtocol},
		{"length in interim", "HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"obs-fold", "HTTP/1.1 200 OK\r\nX-A: 1\r\n 2\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"space before colon", "HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n", ErrProtocol},
		{"no colon", "HTTP/1.1 200 OK\r\nContent-Length\r\n\r\n", ErrProtocol},
		{"empty name", "HTTP/1.1 200 OK\r\n: x\r\n\r\n", ErrProtocol},
		{"control in value", "HTTP/1.1 200 OK\r\nX-A: a\x01b\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"DEL in value", "HTTP/1.1 200 OK\r\nX-A: a\x7fb\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"length and chunked", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", ErrProtocol},
		{"chunked and length", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n0\r\n\r\n", ErrProtocol},
		{"gzip transfer coding", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", ErrProtocol},
		{"two transfer-encodings", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", ErrProtocol},
		{"identity transfer coding", "HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\n", ErrProtocol},
		{"chunked in 1.0", "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", ErrProtocol},
		{"conflicting lengths", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc", ErrProtocol},
		{"differently written lengths", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 02\r\n\r\nab", ErrProtocol},
		{"length list", "HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\n\r\nab", ErrProtocol},
		{"plus length", "HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nab", ErrProtocol},
		{"negative length", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", ErrProtocol},
		{"empty length", "HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n", ErrProtocol},
		{"hex length", "HTTP/1.1 200 OK\r\nContent-Length: 0x10\r\n\r\n", ErrProtocol},
		{"204 with length", "HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\n", ErrProtocol},
		{"204 chunked", "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", ErrProtocol},
		{"brotli", "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"gzip twice", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip, gzip\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"two content-encodings", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n", ErrProtocol},
		{"bad chunk size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", ErrProtocol},
		{"empty chunk size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\n", ErrProtocol},
		{"space in chunk size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nhello\r\n0\r\n\r\n", ErrProtocol},
		{"junk after chunk size", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5x\r\nhello\r\n0\r\n\r\n", ErrProtocol},
		{"chunk size overflow", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n", ErrProtocol},
		{"control in chunk extension", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;\x01\r\na\r\n0\r\n\r\n", ErrProtocol},
		{"chunk data without CRLF", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\naX\r\n0\r\n\r\n", ErrProtocol},
		{"invalid trailer", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nbad trailer\r\n\r\n", ErrProtocol},
		{"length over limit", "HTTP/1.1 200 OK\r\nContent-Length: 1025\r\n\r\n", ErrTooLarge},
		{"huge length", "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n", ErrTooLarge},
		{"chunked over limit", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n400\r\n" + strings.Repeat("a", 1024) + "\r\n1\r\nb\r\n0\r\n\r\n", ErrTooLarge},
		{"until close over limit", "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("a", 1025), ErrTooLarge},
		{"head too large", big + "X-A: " + strings.Repeat("a", MaxHead) + "\r\n\r\n", ErrTooLarge},
		{"head too large over interims", strings.Repeat("HTTP/1.1 100 Continue\r\nX-A: "+strings.Repeat("a", 1000)+"\r\n\r\n", 70) + big + "\r\n", ErrTooLarge},
		{"chunk extensions too large", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + strings.Repeat("1;"+strings.Repeat("e", 1000)+"\r\na\r\n", 70) + "0\r\n\r\n", ErrTooLarge},
		{"trailers too large", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + strings.Repeat("X-T: "+strings.Repeat("t", 1000)+"\r\n", 70) + "\r\n", ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := read(tt.raw, 1024)
			if !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

// Chunk framing is bounded even when every chunk is minimal: "1\r\na\r\n"
// carries one byte of data and five of framing.
func TestReadChunkFramingLimit(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + strings.Repeat("1\r\na\r\n", maxFraming/5+1) + "0\r\n\r\n"
	if _, _, err := read(raw, 1<<30); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}

func TestReadEOF(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want error
	}{
		{"before the first byte", "", io.EOF},
		{"within the status line", "HTTP/1.1 2", io.ErrUnexpectedEOF},
		{"within the header", "HTTP/1.1 200 OK\r\nContent-Le", io.ErrUnexpectedEOF},
		{"after an interim response", "HTTP/1.1 100 Continue\r\n\r\n", io.ErrUnexpectedEOF},
		{"within a fixed body", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", io.ErrUnexpectedEOF},
		{"within a chunk", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab", io.ErrUnexpectedEOF},
		{"before the chunk CRLF", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab", io.ErrUnexpectedEOF},
		{"before the last chunk", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n", io.ErrUnexpectedEOF},
		{"within the trailers", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: 1\r\n", io.ErrUnexpectedEOF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := read(tt.raw, 1024)
			if err != tt.want { //nolint:errorlint // the error must be exactly io.EOF or io.ErrUnexpectedEOF
				t.Errorf("err = %#v, want %v", err, tt.want)
			}
		})
	}
}

// A read error other than EOF is returned as it is, so the caller can tell
// a timeout from a broken connection.
func TestReadErrorPassesThrough(t *testing.T) {
	cause := errors.New("i/o timeout")
	raw := "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"
	for _, cut := range []int{0, 5, len(raw) - 1} {
		src := io.MultiReader(strings.NewReader(raw[:cut]), iotest.ErrReader(cause))
		r := NewReader(bufio.NewReaderSize(src, 16), 1024)
		var h Head
		err := r.ReadHead(&h)
		if err == nil {
			_, err = r.ReadBody(&h, nil)
		}
		if err != cause { //nolint:errorlint // the cause must not be wrapped
			t.Errorf("cut %d: err = %v", cut, err)
		}
	}
}

// Several responses on one connection, read with one Reader and one Head,
// as a keep-alive session does.
func TestReadKeepAlive(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-A: 1\r\n\r\na" +
		"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nbc\r\n0\r\n\r\n" +
		"HTTP/1.1 204 No Content\r\n\r\n" +
		"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-A: 1\r\n\r\nd"
	r := NewReader(bufio.NewReader(strings.NewReader(raw)), 1024)
	var h Head
	var body []byte
	var got []string
	for {
		err := r.ReadHead(&h)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if body, err = r.ReadBody(&h, body); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%d:%s:%d", h.Status, body, len(h.Header)))
	}
	if want := "200:a:2 201:bc:1 204::0 200:d:2"; strings.Join(got, " ") != want {
		t.Errorf("got %q, want %q", strings.Join(got, " "), want)
	}
}

// A long body declared by Content-Length is read in full whether it is
// allocated at once or grown as it arrives.
func TestReadLongBodies(t *testing.T) {
	for _, n := range []int{0, 1, exactAlloc, exactAlloc + 1, 3*exactAlloc + 7} {
		payload := strings.Repeat("x", n)
		raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", n, payload)
		if _, body, err := read(raw, 1<<30); err != nil || body != payload {
			t.Errorf("length %d: got %d bytes, err %v", n, len(body), err)
		}
		chunked := fmt.Sprintf("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", n, payload)
		if n == 0 {
			chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
		}
		if _, body, err := read(chunked, 1<<30); err != nil || body != payload {
			t.Errorf("chunked %d: got %d bytes, err %v", n, len(body), err)
		}
		if _, body, err := read("HTTP/1.1 200 OK\r\n\r\n"+payload, 1<<30); err != nil || body != payload {
			t.Errorf("until close %d: got %d bytes, err %v", n, len(body), err)
		}
	}
}

// A forged Content-Length beyond exactAlloc does not allocate its size
// before the bytes arrive.
func TestReadForgedLengthDoesNotPreallocate(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\nabc"
	r := NewReader(bufio.NewReader(strings.NewReader(raw)), 1<<40)
	var h Head
	if err := r.ReadHead(&h); err != nil {
		t.Fatal(err)
	}
	body, err := r.ReadBody(&h, nil)
	if err != io.ErrUnexpectedEOF { //nolint:errorlint // exact value
		t.Fatalf("err = %v", err)
	}
	if cap(body) > 1<<20 {
		t.Errorf("allocated %d bytes for 3 received", cap(body))
	}
}

// loop serves the same bytes forever, like a server answering the same
// request again and again.
type loop struct {
	data string
	off  int
}

func (l *loop) Read(p []byte) (int, error) {
	n := copy(p, l.data[l.off:])
	l.off = (l.off + n) % len(l.data)
	return n, nil
}

// In steady state, reading a response allocates nothing: buffers and
// header strings are reused.
func TestReadSteadyStateAllocs(t *testing.T) {
	for _, raw := range []string{
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Mbx-Used-Weight-1m: 41\r\nContent-Length: 16\r\n\r\n{\"result\":\"ok\"}\n",
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n",
	} {
		r := NewReader(bufio.NewReader(&loop{data: raw}), 1<<20)
		var h Head
		var body []byte
		step := func() {
			if err := r.ReadHead(&h); err != nil {
				t.Fatal(err)
			}
			var err error
			if body, err = r.ReadBody(&h, body); err != nil {
				t.Fatal(err)
			}
		}
		step()
		if n := testing.AllocsPerRun(100, step); n != 0 {
			t.Errorf("%q: %v allocations per response", raw[:40], n)
		}
	}
}
