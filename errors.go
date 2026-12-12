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
	"errors"
	"log"
)

// Sentinel errors returned by rscl. Wrapped errors always keep the sentinel
// checkable with errors.Is.
var (
	// ErrInvalidURL reports a malformed or unsupported base URL.
	ErrInvalidURL = errors.New("rscl: invalid base url")
	// ErrInvalidRequest reports an invalid path, query, header, or body.
	ErrInvalidRequest = errors.New("rscl: invalid request")
	// ErrAlreadyConnected reports a Connect call while a session is active.
	ErrAlreadyConnected = errors.New("rscl: already connected")
	// ErrNotConnected reports a request issued without an active session.
	ErrNotConnected = errors.New("rscl: not connected")
	// ErrQueueFull reports that the session request queue is full.
	ErrQueueFull = errors.New("rscl: request queue is full")
	// ErrConnectionClosed reports that the session closed while a request
	// was queued or in flight.
	ErrConnectionClosed = errors.New("rscl: connection closed")
	// ErrProtocol reports an HTTP/1.1 wire protocol violation.
	ErrProtocol = errors.New("rscl: http protocol violation")
	// ErrResponseTooLarge reports a response header block or body that
	// exceeds the internal size limits.
	ErrResponseTooLarge = errors.New("rscl: response too large")
	// ErrTimeout reports an exceeded dial, write, or response deadline.
	ErrTimeout = errors.New("rscl: deadline exceeded")
)

// fatalFn terminates the process on unrecoverable programmer errors.
// rscl never panics; tests may replace fatalFn to observe such errors.
var fatalFn = log.Fatal
