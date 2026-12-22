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

// Package rscl is an HTTP/1.1 client (RFC 9112) for one host over one
// keep-alive connection, built on net and crypto/tls without the net/http
// transport.
//
// Model:
//
//   - One *Client serves one host and holds at most one connection. It is
//     reusable: Connect → requests → end of session → Connect → …
//   - Requests from any number of goroutines are queued and sent one at a
//     time, in order; the next request goes out after the whole response to
//     the previous one has been read. There is no pipelining.
//   - Every request gets exactly one outcome: a response or one error. The
//     error tells whether the server can have received the request
//     (ErrNotSent: it cannot; ErrConnectionLost: unknown).
//   - The package never retries and never reconnects. Wait returns why a
//     session ended.
//   - gzip is always offered; the server decides whether to use it.
//   - Programmer errors (invalid URL, invalid options, a copied Client)
//     terminate the process through log.Fatal.
//
// All methods are safe for concurrent use by multiple goroutines.
package rscl
