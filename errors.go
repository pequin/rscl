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
	"os"
)

// Errors returned by rscl. Compare them with errors.Is: a request error
// usually wraps two of them, what happened to the request (ErrNotSent or
// ErrConnectionLost) and why the session ended (the value Wait returns).
var (
	// ErrInvalidRequest: the method, path, query or a header of the request
	// is invalid. The request was not queued.
	ErrInvalidRequest = errors.New("rscl: invalid request")

	// ErrNotConnected: there is no open session. Requests also get it while
	// Connect or Disconnect is in progress; Wait returns it before the first
	// successful Connect and while a Connect is in progress.
	ErrNotConnected = errors.New("rscl: not connected")

	// ErrAlreadyConnected: Connect was called while a session is open or
	// another Connect is in progress.
	ErrAlreadyConnected = errors.New("rscl: already connected")

	// ErrAborted: Connect was interrupted by Disconnect or Abort called from
	// another goroutine.
	ErrAborted = errors.New("rscl: connect aborted")

	// ErrQueueFull: the request was not accepted because the queue already
	// holds RequestQueue requests.
	ErrQueueFull = errors.New("rscl: request queue full")

	// ErrTimeout: HandshakeTimeout or the deadline of a request expired.
	// errors.Is(ErrTimeout, os.ErrDeadlineExceeded) reports true.
	ErrTimeout error = &timeoutError{}

	// ErrNotSent: the server cannot have received the request, because the
	// session ended before the request was written. Retrying is safe for
	// any method.
	ErrNotSent = errors.New("rscl: request not sent")

	// ErrConnectionLost: the connection broke after the request was written,
	// in whole or in part, and before the whole response was read. Whether
	// the server processed the request is unknown. The cause is wrapped.
	ErrConnectionLost = errors.New("rscl: connection lost")

	// ErrServerClosed: Wait reports that the server closed the connection
	// between requests, while idle or after a response with
	// "Connection: close". This is the normal end of a keep-alive session.
	ErrServerClosed = errors.New("rscl: closed by server")

	// ErrClosed: Wait reports that the session was closed by the client
	// (Disconnect or Abort).
	ErrClosed = errors.New("rscl: closed by client")

	// ErrProtocol: the server violated HTTP/1.1; the connection was closed.
	ErrProtocol = errors.New("rscl: protocol violation by server")

	// ErrResponseTooLarge: the response body exceeds ResponseLimit or its
	// header exceeds 64 KiB; the connection was closed because the rest of
	// the response was not read.
	ErrResponseTooLarge = errors.New("rscl: response too large")
)

// timeoutError is the type of ErrTimeout. It matches os.ErrDeadlineExceeded
// in errors.Is and implements net.Error.
type timeoutError struct{}

func (*timeoutError) Error() string { return "rscl: timeout" }

// Timeout reports true, like the deadline errors of package net.
func (*timeoutError) Timeout() bool { return true }

// Temporary reports true. It exists only to satisfy net.Error.
func (*timeoutError) Temporary() bool { return true }

// Is makes errors.Is(ErrTimeout, os.ErrDeadlineExceeded) report true.
func (*timeoutError) Is(target error) bool { return target == os.ErrDeadlineExceeded }
