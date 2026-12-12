# rscl

`rscl` is a low-level, zero-dependency HTTP/1.1 REST client for Go. It implements
HTTP/1.1 (RFC 9112) from scratch on top of the standard library (`net`, `crypto/tls`,
`bufio`, `compress/gzip`, `net/url`) **without** `net/http`, and keeps one explicitly
managed, persistent ("hot") keep-alive connection per client.

It is designed for latency-sensitive API clients that talk to a single host, want full
control over when a connection is opened or dropped, and care about predictable memory
usage on hot paths.

## Features

- Single persistent keep-alive connection per `Client` over plain TCP or TLS 1.2+
  (ALPN pinned to `http/1.1`, `TCP_NODELAY`, IPv4-first dialing with IPv6 fallback).
- Strictly sequential FIFO request execution, safe for concurrent callers, with no
  pipelining.
- Immediate detection of idle connection drops (server `FIN`/`RST`/TLS `close_notify`).
- Transparent, size-bounded `gzip` response decoding (zip-bomb protection).
- Pooled `Response` objects, response and request buffers, and a reused gzip decoder keep
  per-request allocations to a small constant in steady state.
- Strict, hardened response parsing: `Content-Length` / `chunked` / close-delimited
  framing, request smuggling defenses, header and body size limits.
- Zero external dependencies, no `context.Context` plumbing, no background goroutines
  while disconnected, and no panics.

## Installation

```bash
go get github.com/pequin/rscl
```

Requires Go 1.22 or newer.

## Usage

```go
package main

import (
	"fmt"
	"log"

	"github.com/pequin/rscl"
)

func main() {
	// Client-level headers are sent with every request.
	var headers rscl.Header
	headers.Set("x-api-key", "my-key") // stored as "X-Api-Key"

	c := rscl.New("https://api.example.com", &headers)
	if err := c.Connect(); err != nil { // dials TCP + TLS, sends no HTTP bytes
		log.Fatal(err)
	}
	defer c.Close()

	var q rscl.Query
	q.Set("symbol", "BTCUSDT")
	q.Set("limit", "5")

	resp, err := c.Get("/api/v3/depth", nil, &q)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Release() // return the response and its buffers to the pool

	fmt.Println(resp.StatusCode, resp.Header("Content-Type"))
	fmt.Println(string(resp.Body)) // already gzip-decoded
}
```

### Connection lifecycle

```text
New -> Connect -> Get / Delete / Post / Put -> defer resp.Release() -> Close
```

- `New(baseURL, headers)` never fails and opens no sockets. An invalid base URL
  (`http://host[:port]` or `https://host[:port]` only) or invalid header is reported by
  `Connect`.
- `Connect()` blocks until the TCP (and TLS) connection is ready, bounded by a 5 second
  dial timeout. It returns `ErrAlreadyConnected` while a connection is active.
- `Get`, `Delete`, `Post`, and `Put` never connect or reconnect implicitly. Without an
  active connection they return `ErrNotConnected`.
- When the server closes the connection (idle drop, `Connection: close`, reset),
  `IsConnected()` becomes `false` and the same `Client` can simply `Connect()` again.
- `Close()` tears the connection down immediately; queued and in-flight requests return
  `ErrConnectionClosed`. Calling `Close()` while disconnected is a no-op.

### Headers and query parameters

- `Header` and `Query` are ready to use as zero values.
- `Header.Set(name, value)` trims surrounding spaces and tabs, converts the name to
  canonical MIME case (`content-type` becomes `Content-Type`), and replaces an existing
  entry with the same case-insensitive name.
- Per-request headers override client-level headers with the same name for that request.
- `Query.Set(key, value)` appends a parameter, or replaces the value in place if the key
  already exists, so the exact insertion order is preserved on the wire (for example, a
  trailing `signature` parameter always stays last).
- `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`,
  `Proxy-Connection`, `Upgrade`, `TE`, `Trailer`, `Accept-Encoding`, and `Expect` are
  managed by the client and rejected with `ErrInvalidRequest` if supplied.
- `rscl` never adds implicit headers such as `User-Agent`, `Accept`, or `Content-Type`.

### Responses and pooling

`Response.Body` holds the fully read, decoded body, and `Response.Header(name)` performs a
case-insensitive header lookup. Call `resp.Release()` when done: after that, neither the
response nor its `Body` may be used. `Release` is safe on `nil` and idempotent. Skipping
it does not leak memory; the buffers are simply not reused.

Non-2xx status codes (`3xx`, `4xx`, `5xx`) are returned as normal responses, not errors.

### Errors

Every error is returned directly from the call that caused it and can be matched with
`errors.Is`:

| Error | Meaning |
| :--- | :--- |
| `ErrInvalidURL` | Malformed or unsupported base URL |
| `ErrInvalidRequest` | Invalid path, query, header, or body over 16 MiB |
| `ErrAlreadyConnected` | `Connect` called while connected |
| `ErrNotConnected` | Request issued without an active connection |
| `ErrQueueFull` | More than 256 requests queued |
| `ErrConnectionClosed` | Connection closed while the request was queued or in flight |
| `ErrProtocol` | HTTP/1.1 wire violation, unsupported encoding, or ALPN mismatch |
| `ErrResponseTooLarge` | Header block over 64 KiB or body over 16 MiB |
| `ErrTimeout` | Dial (5s), write (5s), or response (10s) deadline exceeded |

## Non-goals

`rscl` intentionally does **not** provide:

- Automatic reconnection, retries, or background keep-alive requests.
- Redirect following, cookies, proxies, or `Expect: 100-continue`.
- HTTP/2, HTTP/3, or HTTP/1.1 pipelining.
- Connection pooling or multiple hosts per `Client` (create one `Client` per host).
- Streaming request or response bodies.
- JSON handling, authentication, request signing, or rate limiting.
- Caller-tunable configuration: timeouts and limits are fixed internally.

## License

Copyright 2026 Vasiliy Vdovin

Licensed under the [Apache License, Version 2.0](LICENSE).
