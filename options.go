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
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pequin/rscl/internal/http1"
)

// fatal reports a programmer error and terminates the process. Tests
// replace it.
var fatal = func(format string, args ...any) {
	log.Fatalf("rscl: "+format, args...)
}

// Defaults.
const (
	defaultHandshakeTimeout = 10 * time.Second
	defaultRequestTimeout   = 10 * time.Second
	defaultResponseLimit    = 64 << 20
	defaultRequestQueue     = 256
	defaultUserAgent        = "rscl"
)

// config is the result of applying the options.
type config struct {
	header           []http1.Field
	tls              *tls.Config
	proxy            func(*http.Request) (*url.URL, error)
	dial             func(ctx context.Context, network, addr string) (net.Conn, error)
	handshakeTimeout time.Duration
	requestTimeout   time.Duration
	responseLimit    int64
	requestQueue     int
}

func defaultConfig() config {
	return config{
		handshakeTimeout: defaultHandshakeTimeout,
		requestTimeout:   defaultRequestTimeout,
		responseLimit:    defaultResponseLimit,
		requestQueue:     defaultRequestQueue,
	}
}

// Option configures a Client. It is applied only in New. Option has an
// unexported method, so it can be implemented only inside this package.
type Option interface {
	apply(*config)
}

type optionFunc func(*config)

func (f optionFunc) apply(c *config) { f(c) }

// Headers is an ordered set of request headers. Passed to New it is an
// option: the headers of every request. As Request.Header it holds the
// headers of one request, which replace client headers with the same name.
// The zero value is an empty set.
type Headers struct {
	fields []http1.Field
	err    error // the first invalid Set
}

// Header creates a set of headers with the first header name: value:
//
//	c := rscl.New(url, rscl.Header("User-Agent", "exmd").Set("X-Mbx-Apikey", key))
//
// Names are case-insensitive and canonicalized ("x-mbx-apikey" →
// "X-Mbx-Apikey"). Without User-Agent requests carry "User-Agent: rscl".
func Header(name, value string) *Headers {
	return new(Headers).Set(name, value)
}

// Set sets a header, replacing an earlier value with the same name
// (case-insensitive) in its place, and returns h for chaining.
//
// An invalid header — the name is not an HTTP token, the value has control
// characters or leading or trailing whitespace, or the name is one the
// client manages (Host, Content-Length, Transfer-Encoding, Connection,
// Keep-Alive, Proxy-Connection, Upgrade, TE, Trailer, Accept-Encoding,
// Expect) — is not stored; it makes New fail with log.Fatal and a request
// carrying h fail with ErrInvalidRequest.
func (h *Headers) Set(name, value string) *Headers {
	if h == nil {
		fatal("Set on a nil *Headers")
		return h
	}
	f := http1.Field{Name: name, Value: value}
	if http1.IsToken(name) {
		f.Name = http1.CanonicalName(name)
	}
	if err := http1.ValidateField(f); err != nil {
		if h.err == nil {
			h.err = invalid(err)
		}
		return h
	}
	for i := range h.fields {
		if h.fields[i].Name == f.Name {
			h.fields[i].Value = value
			return h
		}
	}
	h.fields = append(h.fields, f)
	return h
}

func (h *Headers) apply(c *config) {
	switch {
	case h == nil:
		fatal("New: nil *Headers")
		return
	case h.err != nil:
		fatal("New: %v", h.err)
		return
	}
	for _, f := range h.fields {
		c.header = setField(c.header, f)
	}
}

// setField replaces the field with the same canonical name or appends f.
func setField(fields []http1.Field, f http1.Field) []http1.Field {
	for i := range fields {
		if fields[i].Name == f.Name {
			fields[i].Value = f.Value
			return fields
		}
	}
	return append(fields, f)
}

// TLSConfig sets the TLS template for https and for an https proxy. The
// configuration is cloned; an empty ServerName is filled from the host
// (for a proxy, always the proxy host); ALPN is always "http/1.1".
// Default: system roots, TLS 1.2+.
func TLSConfig(cfg *tls.Config) Option {
	if cfg != nil {
		cfg = cfg.Clone()
	}
	return optionFunc(func(c *config) { c.tls = cfg })
}

// Proxy sets an HTTP proxy (CONNECT method). The function receives a
// request for the client URL and returns the proxy URL, or nil for a
// direct connection; http.ProxyFromEnvironment fits. User and password
// from the proxy URL (http://user:pass@host:port) are sent in
// Proxy-Authorization: Basic. Default: no proxy.
func Proxy(fn func(*http.Request) (*url.URL, error)) Option {
	return optionFunc(func(c *config) { c.proxy = fn })
}

// NetDialer replaces the TCP dialer (SOCKS5, a fixed source address,
// custom keepalive). Default: net.Dialer with Happy Eyeballs and 15 s
// keepalive.
func NetDialer(fn func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return optionFunc(func(c *config) { c.dial = fn })
}

// HandshakeTimeout bounds Connect: DNS, TCP, proxy and TLS. Default 10 s.
// log.Fatal: d <= 0.
func HandshakeTimeout(d time.Duration) Option {
	if d <= 0 {
		fatal("HandshakeTimeout: %v must be positive", d)
	}
	return optionFunc(func(c *config) { c.handshakeTimeout = d })
}

// RequestTimeout is the deadline of a request without its own
// Request.Timeout, counted from queuing to the last byte of the response.
// Default 10 s. log.Fatal: d <= 0.
func RequestTimeout(d time.Duration) Option {
	if d <= 0 {
		fatal("RequestTimeout: %v must be positive", d)
	}
	return optionFunc(func(c *config) { c.requestTimeout = d })
}

// ResponseLimit bounds a response body, both as received and decoded. A
// larger response fails with ErrResponseTooLarge and ends the session. The
// response header has its own fixed limit of 64 KiB. Default 64 MiB.
// log.Fatal: bytes <= 0.
func ResponseLimit(bytes int64) Option {
	if bytes <= 0 {
		fatal("ResponseLimit: %d must be positive", bytes)
	}
	return optionFunc(func(c *config) { c.responseLimit = bytes })
}

// RequestQueue bounds the requests of a session waiting for an outcome,
// the one in flight included; a request above it fails with ErrQueueFull.
// Default 256. log.Fatal: n <= 0.
func RequestQueue(n int) Option {
	if n <= 0 {
		fatal("RequestQueue: %d must be positive", n)
	}
	return optionFunc(func(c *config) { c.requestQueue = n })
}

// invalid maps an http1 validation error to ErrInvalidRequest.
func invalid(err error) error {
	return mapError(ErrInvalidRequest, http1.ErrInvalid.Error()+": ", err)
}

// mappedError presents an internal error under a public one: errors.Is
// matches both, and the message has the public prefix only.
type mappedError struct {
	public, cause error
	msg           string
}

func (e *mappedError) Error() string   { return e.msg }
func (e *mappedError) Unwrap() []error { return []error{e.public, e.cause} }

// mapError wraps err, an error of an internal package, as public; prefix is
// the internal part of the message to drop.
func mapError(public error, prefix string, err error) error {
	return &mappedError{public: public, cause: err, msg: public.Error() + ": " + strings.TrimPrefix(err.Error(), prefix)}
}

// wrap joins a request's outcome class and the reason for it.
func wrap(class, reason error) error {
	return fmt.Errorf("%w: %w", class, reason)
}
