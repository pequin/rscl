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

import "time"

// Internal tuning parameters. rscl intentionally exposes no configuration
// surface: every timeout, buffer size, and pool retention limit is fixed here.
const (
	// defaultDialTimeout bounds the TCP dial and the TLS handshake.
	defaultDialTimeout = 5 * time.Second
	// defaultWriteTimeout bounds writing and flushing a single request.
	defaultWriteTimeout = 5 * time.Second
	// defaultResponseTimeout bounds the time from request flush until the
	// last response byte is read.
	defaultResponseTimeout = 10 * time.Second

	defaultReadBufferSize  = 32 * 1024
	defaultWriteBufferSize = 32 * 1024

	// defaultQueueSize is the capacity of the per-session FIFO request queue.
	defaultQueueSize = 256

	// defaultMaxHeaderBytes limits the status line plus the header block
	// (and, separately, chunked trailers).
	defaultMaxHeaderBytes = 64 * 1024

	// defaultMaxBodySize limits request bodies, wire response bodies, and
	// decoded response bodies.
	defaultMaxBodySize int64 = 16 * 1024 * 1024

	// defaultMaxPooledBodyCap is the largest Body capacity retained by the
	// response pool; larger buffers are dropped and left to garbage collection.
	defaultMaxPooledBodyCap = 1 * 1024 * 1024

	// defaultMaxPooledHeadersCap is the largest header slice capacity
	// retained by the response pool.
	defaultMaxPooledHeadersCap = 64

	// defaultGzipEnabled advertises "Accept-Encoding: gzip" on every request.
	defaultGzipEnabled = true
)
