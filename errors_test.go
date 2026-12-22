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
	"fmt"
	"io"
	"net"
	"os"
	"testing"
)

func TestSentinelErrorsAreDistinct(t *testing.T) {
	all := []error{
		ErrInvalidRequest, ErrNotConnected, ErrAlreadyConnected, ErrAborted, ErrQueueFull,
		ErrTimeout, ErrNotSent, ErrConnectionLost, ErrServerClosed, ErrClosed, ErrProtocol,
		ErrResponseTooLarge,
	}
	seen := map[string]bool{}
	for i, a := range all {
		if seen[a.Error()] {
			t.Errorf("duplicate message %q", a.Error())
		}
		seen[a.Error()] = true
		for j, b := range all {
			if (i == j) != errors.Is(a, b) {
				t.Errorf("errors.Is(%v, %v) = %v", a, b, i != j)
			}
		}
	}
}

func TestErrTimeout(t *testing.T) {
	if !errors.Is(ErrTimeout, os.ErrDeadlineExceeded) {
		t.Error("errors.Is(ErrTimeout, os.ErrDeadlineExceeded) = false")
	}
	wrapped := fmt.Errorf("request: %w", ErrTimeout)
	if !errors.Is(wrapped, ErrTimeout) || !errors.Is(wrapped, os.ErrDeadlineExceeded) {
		t.Error("wrapped ErrTimeout lost its identity")
	}
	var ne net.Error
	if !errors.As(wrapped, &ne) || !ne.Timeout() || !ne.Temporary() { //nolint:staticcheck // Temporary is part of net.Error
		t.Error("ErrTimeout does not behave as a net.Error timeout")
	}
	if errors.Is(os.ErrDeadlineExceeded, ErrTimeout) {
		t.Error("os.ErrDeadlineExceeded must not match ErrTimeout")
	}
	if got := ErrTimeout.Error(); got != "rscl: timeout" {
		t.Errorf("Error() = %q", got)
	}
}

// A request error wraps both its outcome and the session's end, and keeps
// the underlying cause reachable.
func TestRequestErrorWrapsOutcomeAndCause(t *testing.T) {
	err := fmt.Errorf("%w: %w: %w", ErrConnectionLost, ErrClosed, io.ErrUnexpectedEOF)
	for _, target := range []error{ErrConnectionLost, ErrClosed, io.ErrUnexpectedEOF} {
		if !errors.Is(err, target) {
			t.Errorf("%v does not match %v", err, target)
		}
	}
	if errors.Is(err, ErrNotSent) {
		t.Errorf("%v matches ErrNotSent", err)
	}
}
