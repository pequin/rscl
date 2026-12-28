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

package dial

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestProxyAddr(t *testing.T) {
	tests := []struct {
		in, want string
		err      error
	}{
		{"http://proxy", "proxy:80", nil},
		{"http://proxy:3128", "proxy:3128", nil},
		{"https://proxy", "proxy:443", nil},
		{"http://[::1]:8080", "[::1]:8080", nil},
		{"socks5://proxy:1080", "", ErrScheme},
		{"http://:3128", "", ErrScheme},
	}
	for _, tt := range tests {
		u, err := url.Parse(tt.in)
		if err != nil {
			t.Fatal(err)
		}
		got, err := proxyAddr(u)
		if got != tt.want || !errors.Is(err, tt.err) {
			t.Errorf("proxyAddr(%s) = %q, %v; want %q, %v", tt.in, got, err, tt.want, tt.err)
		}
	}
}

// run starts Connect against a scripted proxy on a pipe. The proxy reads the
// CONNECT request, passes it to check, and writes response.
func run(t *testing.T, proxyURL, response string, check func(*http.Request)) error {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		req, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			t.Errorf("proxy: %v", err)
			return
		}
		if check != nil {
			check(req)
		}
		_, _ = io.WriteString(server, response)
	}()
	u, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	err = tunnel(client, "example.com:443", u)
	client.Close()
	<-done
	return err
}

func TestTunnelOK(t *testing.T) {
	err := run(t, "http://proxy:3128", "HTTP/1.1 200 Connection established\r\n\r\n", func(r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "example.com:443" || r.RequestURI != "example.com:443" {
			t.Errorf("request %s %s, Host %s", r.Method, r.RequestURI, r.Host)
		}
		if h := r.Header.Get("Proxy-Authorization"); h != "" {
			t.Errorf("unexpected Proxy-Authorization %q", h)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTunnelBasicAuth(t *testing.T) {
	err := run(t, "http://u%40ser:p%3As@proxy:3128", "HTTP/1.1 200 OK\r\n\r\n", func(r *http.Request) {
		r.Header.Set("Authorization", r.Header.Get("Proxy-Authorization"))
		user, pass, ok := r.BasicAuth()
		if !ok || user != "u@ser" || pass != "p:s" {
			t.Errorf("Proxy-Authorization decodes to %q %q %v", user, pass, ok)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	err = run(t, "http://user@proxy:3128", "HTTP/1.1 200 OK\r\n\r\n", func(r *http.Request) {
		r.Header.Set("Authorization", r.Header.Get("Proxy-Authorization"))
		if user, pass, ok := r.BasicAuth(); !ok || user != "user" || pass != "" {
			t.Errorf("Proxy-Authorization decodes to %q %q %v", user, pass, ok)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTunnelErrors(t *testing.T) {
	tests := []struct {
		name     string
		response string
		want     error
	}{
		{"407", "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n", ErrRefused},
		{"502", "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n", ErrRefused},
		{"garbage", "SSH-2.0-OpenSSH_9.6\r\n\r\n", ErrResponse},
		{"data after response", "HTTP/1.1 200 OK\r\n\r\nhello", ErrResponse},
		{"too large", "HTTP/1.1 200 OK\r\nX: " + strings.Repeat("a", maxResponseHead) + "\r\n\r\n", ErrResponse},
		{"closed", "", io.ErrUnexpectedEOF},
		{"truncated", "HTTP/1.1 200 OK\r\n", io.ErrUnexpectedEOF},
	}
	for _, tt := range tests {
		if err := run(t, "http://proxy:3128", tt.response, nil); !errors.Is(err, tt.want) {
			t.Errorf("%s: err = %v, want %v", tt.name, err, tt.want)
		}
	}
}

func TestTunnelWriteError(t *testing.T) {
	client, server := net.Pipe()
	server.Close()
	u, _ := url.Parse("http://proxy")
	if err := tunnel(client, "example.com:443", u); err == nil {
		t.Fatal("tunnel on a closed pipe succeeded")
	}
}
