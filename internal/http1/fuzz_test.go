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
	"io"
	"net/http"
	"net/url"
	"testing"
	"testing/iotest"
)

// fuzzMaxBody bounds bodies in the fuzz targets.
const fuzzMaxBody = 1 << 16

var responseSeeds = []string{
	"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
	"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;e=1\r\nhello\r\n0\r\nX-T: 1\r\n\r\n",
	"HTTP/1.1 200 OK\r\n\r\nuntil close",
	"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok",
	"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n",
	"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n",
	"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab",
	"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
	"HTTP/1.1 200 OK\r\nX-A:\tv \r\nContent-Length: 1\r\n\r\nx",
	"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3\r\nContent-Length: 0\r\n\r\n",
}

// ours parses one response the way a session does.
func ours(src io.Reader) (Head, []byte, error) {
	r := NewReader(bufio.NewReaderSize(src, 16), fuzzMaxBody)
	var h Head
	if err := r.ReadHead(&h); err != nil {
		return h, nil, err
	}
	body, err := r.ReadBody(&h, nil)
	return h, body, err
}

// reference parses one final response with net/http.
func reference(raw []byte) (int, []byte, error) {
	br := bufio.NewReader(bytes.NewReader(raw))
	for {
		resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
		if err != nil {
			return 0, nil, err
		}
		if resp.StatusCode >= 200 || resp.StatusCode == 101 {
			body, err := io.ReadAll(io.LimitReader(resp.Body, fuzzMaxBody+1))
			return resp.StatusCode, body, err
		}
	}
}

// FuzzResponse checks the parser against net/http. A response the parser
// accepts must be accepted by net/http with the same status and body; the
// parser may be stricter, never more lenient. The result must not depend on
// how the bytes arrive.
//
// Run it with a bounded -fuzzminimizetime (100x, say): minimizing a large
// input takes long enough to look like a hang.
func FuzzResponse(f *testing.F) {
	for _, s := range responseSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		h, body, err := ours(bytes.NewReader(raw))
		h1, body1, err1 := ours(iotest.OneByteReader(bytes.NewReader(raw)))
		if (err == nil) != (err1 == nil) || h.Status != h1.Status || !bytes.Equal(body, body1) {
			t.Fatalf("result depends on read sizes: %v/%v, %d/%d", err, err1, h.Status, h1.Status)
		}
		if err != nil {
			return
		}
		status, refBody, refErr := reference(raw)
		if refErr != nil {
			t.Fatalf("accepted a response net/http rejects (%v):\n%q", refErr, raw)
		}
		if status != h.Status || !bytes.Equal(body, refBody) {
			t.Fatalf("net/http disagrees: status %d vs %d, body %q vs %q\n%q", h.Status, status, body, refBody, raw)
		}
	})
}

// FuzzRequest checks that every request that passes Validate is read back
// by net/http into the same method, path, query and header.
func FuzzRequest(f *testing.F) {
	f.Add(uint8(0), "/api/v3/depth", "symbol", "BTCUSDT", "X-Trace", "1", []byte(nil))
	f.Add(uint8(2), "/a%2Fb", "q", "x y&z=ü", "Authorization", "Bearer t", []byte("{}"))
	f.Fuzz(func(t *testing.T, m uint8, path, key, value, name, hvalue string, body []byte) {
		methods := [...]string{"GET", "DELETE", "POST", "PUT"}
		req := Request{
			Method: methods[m%4], Host: "example.com", Path: path,
			Query: []Field{{key, value}}, Extra: []Field{{name, hvalue}}, Body: body,
		}
		if req.Validate() != nil {
			return
		}
		got, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(AppendRequest(nil, &req))))
		if err != nil {
			t.Fatalf("net/http rejects %q: %v", AppendRequest(nil, &req), err)
		}
		if got.Method != req.Method || got.URL.EscapedPath() != path {
			t.Fatalf("request line %s %s", got.Method, got.URL.EscapedPath())
		}
		q, err := url.ParseQuery(got.URL.RawQuery)
		if err != nil || len(q) != 1 || len(q[key]) != 1 || q[key][0] != value {
			t.Fatalf("query %q, %v", got.URL.RawQuery, err)
		}
		if v := got.Header.Values(name); len(v) != 1 || v[0] != hvalue {
			t.Fatalf("header %s = %q", name, v)
		}
		b, _ := io.ReadAll(got.Body)
		if !bytes.Equal(b, body) {
			t.Fatalf("body %q", b)
		}
	})
}
