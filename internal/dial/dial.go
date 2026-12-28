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

// Package dial opens the connection of a session: TCP, an optional tunnel
// through an HTTP proxy (CONNECT, RFC 9110 §9.3.6), and TLS for https with
// ALPN http/1.1. Every step is bounded by a context, so a session can abort
// a dial in progress.
package dial

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Config holds the dial settings. The zero value dials directly with a
// net.Dialer and the system TLS roots.
type Config struct {
	// TLS is the template for https and for an https proxy. It is cloned;
	// an empty ServerName is filled from the host, MinVersion defaults to
	// TLS 1.2, and ALPN is always http/1.1.
	TLS *tls.Config

	// Proxy picks the proxy for a request to the origin, or nil for a
	// direct connection; http.ProxyFromEnvironment fits.
	Proxy func(*http.Request) (*url.URL, error)

	// Dial opens the TCP connection. Nil means a net.Dialer with Happy
	// Eyeballs and a 15 s keepalive.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Addr returns the host:port of origin, an http or https URL, with the
// default port of its scheme.
func Addr(origin *url.URL) string {
	port := origin.Port()
	if port == "" {
		port = "80"
		if origin.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(origin.Hostname(), port)
}

// Dial connects to origin, an http or https URL. ctx bounds every step:
// when it ends, the step in progress fails and Dial returns
// context.Cause(ctx). The connection it returns has no deadline.
func Dial(ctx context.Context, origin *url.URL, cfg Config) (res net.Conn, err error) {
	if err = context.Cause(ctx); err != nil {
		return nil, err
	}
	var proxyURL *url.URL
	if cfg.Proxy != nil {
		req := &http.Request{
			Method: http.MethodGet, URL: origin, Host: origin.Host, Header: http.Header{},
			Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		}
		if proxyURL, err = cfg.Proxy(req); err != nil {
			return nil, err
		}
	}
	addr := Addr(origin)
	dialAddr := addr
	if proxyURL != nil {
		if dialAddr, err = proxyAddr(proxyURL); err != nil {
			return nil, err
		}
	}

	dial := cfg.Dial
	if dial == nil {
		dial = (&net.Dialer{KeepAlive: 15 * time.Second}).DialContext
	}
	conn, err := dial(ctx, "tcp", dialAddr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		return nil, err
	}

	// From here on every blocking call is bounded by ctx: when ctx ends,
	// the deadline moves to the past. It moves only after ctx is done, so
	// an I/O timeout always comes with ctx.Err() != nil and maps to
	// context.Cause.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer func() {
		switch {
		case !stop() && err == nil:
			// ctx ended while finishing: the deadline is in the past.
			err = context.Cause(ctx)
		case err != nil && ctx.Err() != nil:
			err = context.Cause(ctx)
		}
		if err != nil {
			_ = conn.Close()
			res = nil
		}
	}()

	if proxyURL != nil {
		if proxyURL.Scheme == "https" {
			// Like net/http, the TLS template also applies to the proxy.
			pc := tlsConfig(cfg.TLS, proxyURL.Hostname())
			pc.ServerName = hostOnly(proxyURL.Hostname())
			tc := tls.Client(conn, pc)
			if err = tc.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			conn = tc
		}
		if err = tunnel(conn, addr, proxyURL); err != nil {
			return nil, err
		}
	}
	if origin.Scheme == "https" {
		tc := tls.Client(conn, tlsConfig(cfg.TLS, origin.Hostname()))
		if err = tc.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = tc
	}
	return conn, nil
}

// tlsConfig clones the template for host.
func tlsConfig(tmpl *tls.Config, host string) *tls.Config {
	c := &tls.Config{}
	if tmpl != nil {
		c = tmpl.Clone()
	}
	if c.ServerName == "" {
		c.ServerName = hostOnly(host)
	}
	if c.MinVersion == 0 {
		c.MinVersion = tls.VersionTLS12
	}
	c.NextProtos = []string{"http/1.1"}
	return c
}

// hostOnly strips an IPv6 zone, which is not part of a certificate name.
func hostOnly(host string) string {
	if i := strings.IndexByte(host, '%'); i >= 0 {
		return host[:i]
	}
	return host
}
