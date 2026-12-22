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
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
)

// maxResponseHead limits the size of the proxy's response head.
const maxResponseHead = 64 << 10

var (
	// ErrScheme: the proxy URL scheme is neither http nor https. SOCKS
	// proxies are reached through the NetDialer option instead.
	ErrScheme = errors.New("dial: unsupported proxy scheme")

	// ErrRefused: the proxy answered CONNECT with a non-2xx status.
	ErrRefused = errors.New("dial: CONNECT refused")

	// ErrResponse: the proxy's response is malformed, too large, or is
	// followed by unexpected data.
	ErrResponse = errors.New("dial: invalid CONNECT response")
)

// proxyAddr returns the host:port of the proxy, with the default port of its
// scheme: 80 for http, 443 for https.
func proxyAddr(u *url.URL) (string, error) {
	port := u.Port()
	switch u.Scheme {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
	default:
		return "", fmt.Errorf("%w %q", ErrScheme, u.Scheme)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("%w: empty proxy host", ErrScheme)
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

// tunnel sends CONNECT addr through conn, which is connected to the proxy
// (and wrapped in TLS for an https proxy), and waits for a 2xx response.
// If proxyURL carries userinfo, it is sent as Proxy-Authorization: Basic.
func tunnel(conn net.Conn, addr string, proxyURL *url.URL) error {
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if u := proxyURL.User; u != nil {
		pass, _ := u.Password()
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pass)) + "\r\n"
	}
	req += "\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}

	lr := &io.LimitedReader{R: conn, N: maxResponseHead}
	br := bufio.NewReaderSize(lr, 4096)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		if lr.N <= 0 {
			return fmt.Errorf("%w: response head exceeds %d bytes", ErrResponse, maxResponseHead)
		}
		var ne net.Error
		if errors.As(err, &ne) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrResponse, err)
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%w: %s", ErrRefused, resp.Status)
	}
	// The tunnel is silent until the client speaks (TLS ClientHello or the
	// first request), so buffered bytes would be lost.
	if br.Buffered() > 0 {
		return fmt.Errorf("%w: %d unexpected bytes after the response", ErrResponse, br.Buffered())
	}
	return nil
}
