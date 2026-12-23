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

package main

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"

	"github.com/pequin/rscl"
)

// Every error the canary sees falls into one row of the outcome tables of
// the architecture (§2.4 for a request, §2.5 and §6 for the end of a
// session); "" means none, and an unclassified error is a failure (R8).

// endClass names the reason a session ended: the value of Wait, or the
// reason a request error carries.
func endClass(err error) string {
	switch {
	case errors.Is(err, rscl.ErrClosed):
		return "closed"
	case errors.Is(err, rscl.ErrServerClosed):
		return "server_closed/" + closeHow(err)
	case errors.Is(err, rscl.ErrTimeout):
		return "timeout"
	case errors.Is(err, rscl.ErrProtocol):
		return "protocol"
	case errors.Is(err, rscl.ErrResponseTooLarge):
		return "too_large"
	case errors.Is(err, rscl.ErrConnectionLost):
		return "connection_lost/" + causeClass(err)
	}
	return ""
}

// waitClass classifies the value of Wait.
func waitClass(err error) string {
	if errors.Is(err, rscl.ErrNotConnected) {
		return "not_connected"
	}
	return endClass(err)
}

// closeHow tells how the server closed an idle connection: "fin" for a
// clean close (EOF, TLS close_notify included), "rst" for a reset.
func closeHow(err error) string {
	var ne net.Error
	switch {
	case isReset(err):
		return "rst"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "fin"
	case errors.As(err, &ne) && !errors.Is(err, rscl.ErrTimeout):
		return "other" // some other I/O error while idle
	}
	return "fin" // rscl reports a clean close as ErrServerClosed alone
}

// causeClass names the cause wrapped in ErrConnectionLost.
func causeClass(err error) string {
	var (
		ne  net.Error
		re  tls.RecordHeaderError
		ae  tls.AlertError
		cve *tls.CertificateVerificationError
	)
	switch {
	case isReset(err):
		return "rst"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	case errors.Is(err, syscall.EPIPE):
		return "epipe"
	case errors.As(err, &re), errors.As(err, &ae), errors.As(err, &cve):
		return "tls"
	case errors.As(err, &ne):
		return "net"
	}
	return "other"
}

// wsaeconnreset is WSAECONNRESET: Windows reports a reset with it.
const wsaeconnreset = syscall.Errno(10054)

func isReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, wsaeconnreset)
}

// requestClass classifies the error of a request.
func requestClass(err error) string {
	switch {
	case errors.Is(err, rscl.ErrInvalidRequest):
		return "invalid_request"
	case errors.Is(err, rscl.ErrNotConnected):
		return "not_connected"
	case errors.Is(err, rscl.ErrQueueFull):
		return "queue_full"
	case errors.Is(err, rscl.ErrNotSent):
		if c := endClass(err); c != "" {
			return "not_sent/" + c
		}
		// A write that failed before any byte went out: the cause is an
		// I/O error, and the session ends with ErrConnectionLost.
		var ne net.Error
		if isReset(err) || errors.Is(err, syscall.EPIPE) || errors.As(err, &ne) {
			return "not_sent/io"
		}
		return ""
	case errors.Is(err, rscl.ErrConnectionLost):
		switch {
		case errors.Is(err, rscl.ErrTimeout):
			return "timeout_sent"
		case errors.Is(err, rscl.ErrClosed):
			return "lost/closed"
		}
		return "lost/" + causeClass(err)
	case errors.Is(err, rscl.ErrProtocol):
		return "protocol"
	case errors.Is(err, rscl.ErrResponseTooLarge):
		return "too_large"
	}
	return ""
}

// retryable reports whether a GET that failed with class may be repeated
// on a new connection: it was not sent, or its outcome is unknown.
func retryable(class string) bool {
	return strings.HasPrefix(class, "not_sent/") || strings.HasPrefix(class, "lost/") || class == "timeout_sent"
}

// connectClass classifies an error of Connect. Connect is outside the
// tables of §6; its errors are counted, never failures.
func connectClass(err error) string {
	var (
		dns *net.DNSError
		op  *net.OpError
		cve *tls.CertificateVerificationError
		ae  tls.AlertError
		re  tls.RecordHeaderError
	)
	switch {
	case errors.Is(err, rscl.ErrTimeout):
		return "timeout"
	case errors.Is(err, rscl.ErrAborted):
		return "aborted"
	case errors.As(err, &dns):
		return "dns"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case isReset(err):
		return "rst"
	case errors.As(err, &cve), errors.As(err, &ae), errors.As(err, &re):
		return "tls"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	case errors.As(err, &op):
		return "net"
	}
	return "other"
}
