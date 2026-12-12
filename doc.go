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

// Package rscl is a low-level, zero-dependency HTTP/1.1 REST client built
// directly on net, crypto/tls, bufio, and compress/gzip without net/http.
//
// A Client is bound to one base URL and keeps a single persistent
// ("hot") keep-alive connection that the caller opens with Connect and
// closes with Close. Requests are encoded on the caller's goroutine, queued
// in FIFO order, and executed strictly one at a time over that connection
// (no pipelining). Responses are fully buffered, gzip bodies are decoded
// transparently, and Response objects come from an internal pool: call
// Release once done with a Response to recycle its buffers.
//
// rscl never reconnects, retries, follows redirects, or sends background
// traffic. All timeouts and size limits are fixed internally, every error
// is returned directly to the caller, and non-2xx status codes are returned
// as regular responses rather than errors.
//
// Typical usage:
//
//	var h rscl.Header
//	h.Set("X-Api-Key", key)
//	c := rscl.New("https://api.example.com", &h)
//	if err := c.Connect(); err != nil {
//		return err
//	}
//	defer c.Close()
//
//	var q rscl.Query
//	q.Set("symbol", "BTCUSDT")
//	resp, err := c.Get("/api/v3/ticker/price", nil, &q)
//	if err != nil {
//		return err
//	}
//	defer resp.Release()
//	fmt.Println(resp.StatusCode, string(resp.Body))
package rscl
