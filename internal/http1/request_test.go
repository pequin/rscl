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
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestIsToken(t *testing.T) {
	for _, s := range []string{"GET", "X-Mbx-Apikey", "a!#$%&'*+-.^_`|~9"} {
		if !IsToken(s) || !IsToken([]byte(s)) {
			t.Errorf("IsToken(%q) = false", s)
		}
	}
	for _, s := range []string{"", "a b", "a:b", "a\x00", "ü", "a(b)", "a\"b"} {
		if IsToken(s) {
			t.Errorf("IsToken(%q) = true", s)
		}
	}
}

func TestValidValue(t *testing.T) {
	for _, s := range []string{"", "abc", "a b\tc", "ünïcode", "Bearer x=="} {
		if !ValidValue(s) {
			t.Errorf("ValidValue(%q) = false", s)
		}
	}
	for _, s := range []string{"a\r\nb", "a\nb", "a\x00", "a\x7f", " a", "a ", "\ta"} {
		if ValidValue(s) {
			t.Errorf("ValidValue(%q) = true", s)
		}
	}
}

func TestCanonicalName(t *testing.T) {
	tests := map[string]string{
		"content-type":         "Content-Type",
		"CONTENT-TYPE":         "Content-Type",
		"x-mbx-used-weight-1m": "X-Mbx-Used-Weight-1m",
		"Te":                   "Te",
		"a--b":                 "A--B",
		"":                     "",
	}
	for in, want := range tests {
		if got := CanonicalName(in); got != want {
			t.Errorf("CanonicalName(%q) = %q, want %q", in, got, want)
		}
		if got := http.CanonicalHeaderKey(in); got != want {
			t.Fatalf("test table disagrees with net/http on %q: %q", in, got)
		}
	}
	if n := testing.AllocsPerRun(100, func() { _ = CanonicalName("Content-Type") }); n != 0 {
		t.Errorf("CanonicalName of a canonical name allocates %v times", n)
	}
}

func TestIsReserved(t *testing.T) {
	for _, name := range []string{"Host", "Content-Length", "Transfer-Encoding", "Connection",
		"Keep-Alive", "Proxy-Connection", "Upgrade", "Te", "Trailer", "Accept-Encoding", "Expect"} {
		if !IsReserved(name) {
			t.Errorf("IsReserved(%q) = false", name)
		}
	}
	for _, name := range []string{"User-Agent", "Authorization", "X-Mbx-Apikey", "host"} {
		if IsReserved(name) {
			t.Errorf("IsReserved(%q) = true", name)
		}
	}
}

func TestValidate(t *testing.T) {
	valid := []Request{
		{Method: "GET", Path: "/"},
		{Method: "GET", Path: "/api/v3/depth", Query: []Field{{"symbol", "BTCUSDT"}, {"limit", ""}}},
		{Method: "DELETE", Path: "/a%2Fb"},
		{Method: "POST", Path: "/x", Body: []byte("{}")},
		{Method: "PUT", Path: "/x"},
		{Method: "GET", Path: "/x", Extra: []Field{{"X-Trace", "1"}, {"Authorization", ""}}},
		{Method: "GET", Path: "/~user/a-b_c.d!$&'()*+,;=:@"},
	}
	for _, r := range valid {
		if err := r.Validate(); err != nil {
			t.Errorf("Validate(%s %s) = %v", r.Method, r.Path, err)
		}
	}
	invalid := []Request{
		{Method: "HEAD", Path: "/"},
		{Method: "get", Path: "/"},
		{Method: "PATCH", Path: "/"},
		{Method: "", Path: "/"},
		{Method: "GET", Path: "/", Body: []byte("x")},
		{Method: "DELETE", Path: "/", Body: []byte("x")},
		{Method: "GET", Path: ""},
		{Method: "GET", Path: "api"},
		{Method: "GET", Path: "/a b"},
		{Method: "GET", Path: "/a?b"},
		{Method: "GET", Path: "/a#b"},
		{Method: "GET", Path: "/a\x00"},
		{Method: "GET", Path: "/ü"},
		{Method: "GET", Path: "/%"},
		{Method: "GET", Path: "/%4"},
		{Method: "GET", Path: "/%zz"},
		{Method: "GET", Path: "/a<b"},
		{Method: "GET", Path: "/a|b"},
		{Method: "GET", Path: "/a[b]"},
		{Method: "GET", Path: "/a\\b"},
		{Method: "GET", Path: "/a\"b"},
		{Method: "GET", Path: "/", Query: []Field{{"", "x"}}},
		{Method: "GET", Path: "/", Extra: []Field{{"Bad Name", "x"}}},
		{Method: "GET", Path: "/", Extra: []Field{{"x-trace", "1"}}},
		{Method: "GET", Path: "/", Extra: []Field{{"Host", "evil"}}},
		{Method: "GET", Path: "/", Extra: []Field{{"Content-Length", "1"}}},
		{Method: "GET", Path: "/", Extra: []Field{{"X-Trace", "a\r\nInjected: 1"}}},
		{Method: "GET", Path: "/", Extra: []Field{{"X-Trace", " padded"}}},
	}
	for _, r := range invalid {
		if err := r.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("Validate(%q %q %v %v) = %v, want ErrInvalid", r.Method, r.Path, r.Query, r.Extra, err)
		}
	}
}

func TestAppendRequest(t *testing.T) {
	tests := []struct {
		name string
		req  Request
		want string
	}{
		{
			name: "get",
			req: Request{
				Method: "GET", Host: "data-api.binance.vision", Path: "/api/v3/depth",
				Query:  []Field{{"symbol", "BTCUSDT"}, {"limit", "100"}},
				Header: []Field{{"User-Agent", "exmd"}},
			},
			want: "GET /api/v3/depth?symbol=BTCUSDT&limit=100 HTTP/1.1\r\n" +
				"Host: data-api.binance.vision\r\nUser-Agent: exmd\r\nAccept-Encoding: gzip\r\n\r\n",
		},
		{
			name: "query escaping",
			req: Request{
				Method: "GET", Host: "h", Path: "/p",
				Query: []Field{{"symbols", `["BTCUSDT","ETH USDT"]`}, {"a&b", "c=d/é~"}},
			},
			want: "GET /p?symbols=%5B%22BTCUSDT%22%2C%22ETH+USDT%22%5D&a%26b=c%3Dd%2F%C3%A9~ HTTP/1.1\r\n" +
				"Host: h\r\nAccept-Encoding: gzip\r\n\r\n",
		},
		{
			name: "request headers replace client headers",
			req: Request{
				Method: "DELETE", Host: "h:8080", Path: "/",
				Header: []Field{{"User-Agent", "a"}, {"X-Keep", "1"}},
				Extra:  []Field{{"User-Agent", "b"}, {"X-New", "2"}},
			},
			want: "DELETE / HTTP/1.1\r\nHost: h:8080\r\nX-Keep: 1\r\nUser-Agent: b\r\nX-New: 2\r\n" +
				"Accept-Encoding: gzip\r\n\r\n",
		},
		{
			name: "post",
			req:  Request{Method: "POST", Host: "h", Path: "/o", Body: []byte(`{"a":1}`)},
			want: "POST /o HTTP/1.1\r\nHost: h\r\nAccept-Encoding: gzip\r\nContent-Length: 7\r\n\r\n{\"a\":1}",
		},
		{
			name: "put with empty body",
			req:  Request{Method: "PUT", Host: "h", Path: "/o"},
			want: "PUT /o HTTP/1.1\r\nHost: h\r\nAccept-Encoding: gzip\r\nContent-Length: 0\r\n\r\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.req.Validate(); err != nil {
				t.Fatal(err)
			}
			if got := string(AppendRequest([]byte("prefix"), &tt.req)); got != "prefix"+tt.want {
				t.Errorf("got\n%q\nwant\n%q", got, "prefix"+tt.want)
			}
		})
	}
}

// net/http must read an encoded request back into the same method, path,
// query (in order) and header.
func TestAppendRequestRoundTrip(t *testing.T) {
	req := Request{
		Method: "POST", Host: "api.example.com:8443", Path: "/v1/a%2Fb/c",
		Query:  []Field{{"z", "1"}, {"a", "x y+z"}, {"m", ""}, {"ü", "€"}},
		Header: []Field{{"User-Agent", "rscl"}, {"X-A", "1"}},
		Extra:  []Field{{"X-A", "2"}, {"Authorization", "Bearer t"}},
		Body:   []byte("payload"),
	}
	if err := req.Validate(); err != nil {
		t.Fatal(err)
	}
	got, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(AppendRequest(nil, &req))))
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != "POST" || got.Host != "api.example.com:8443" || got.URL.EscapedPath() != "/v1/a%2Fb/c" {
		t.Errorf("request line: %s %s %s", got.Method, got.Host, got.URL.EscapedPath())
	}
	q, err := url.ParseQuery(got.URL.RawQuery)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range req.Query {
		if q.Get(f.Name) != f.Value {
			t.Errorf("query %q = %q, want %q", f.Name, q.Get(f.Name), f.Value)
		}
	}
	var order []string
	for item := range strings.SplitSeq(got.URL.RawQuery, "&") {
		k, _, _ := strings.Cut(item, "=")
		k, _ = url.QueryUnescape(k)
		order = append(order, k)
	}
	if strings.Join(order, ",") != "z,a,m,ü" {
		t.Errorf("query order %v", order)
	}
	for name, want := range map[string]string{
		"User-Agent": "rscl", "X-A": "2", "Authorization": "Bearer t", "Accept-Encoding": "gzip",
	} {
		if v := got.Header.Values(name); len(v) != 1 || v[0] != want {
			t.Errorf("header %s = %q, want %q", name, v, want)
		}
	}
	body, _ := io.ReadAll(got.Body)
	if string(body) != "payload" || got.ContentLength != 7 {
		t.Errorf("body %q, length %d", body, got.ContentLength)
	}
}

func TestAppendRequestAllocs(t *testing.T) {
	req := Request{
		Method: "GET", Host: "h", Path: "/api/v3/depth",
		Query:  []Field{{"symbol", "BTCUSDT"}, {"limit", "100"}},
		Header: []Field{{"User-Agent", "exmd"}},
	}
	buf := make([]byte, 0, 512)
	if n := testing.AllocsPerRun(100, func() {
		if err := req.Validate(); err != nil {
			t.Fatal(err)
		}
		buf = AppendRequest(buf[:0], &req)
	}); n != 0 {
		t.Errorf("Validate + AppendRequest allocate %v times", n)
	}
}
