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
	"strings"
	"testing"
)

func TestSentinelErrors(t *testing.T) {
	all := []error{
		ErrInvalidURL,
		ErrInvalidRequest,
		ErrAlreadyConnected,
		ErrNotConnected,
		ErrQueueFull,
		ErrConnectionClosed,
		ErrProtocol,
		ErrResponseTooLarge,
		ErrTimeout,
	}
	seen := make(map[string]bool, len(all))
	for _, err := range all {
		msg := err.Error()
		if !strings.HasPrefix(msg, "rscl: ") {
			t.Errorf("error %q lacks the \"rscl: \" prefix", msg)
		}
		if strings.ContainsAny(msg, "\r\n") || strings.HasSuffix(msg, ".") {
			t.Errorf("error %q is not a concise single line", msg)
		}
		if msg != strings.ToLower(msg) {
			t.Errorf("error %q is not lowercase", msg)
		}
		if seen[msg] {
			t.Errorf("duplicate error message %q", msg)
		}
		seen[msg] = true
	}
}

func TestSentinelErrorsWrapRootCause(t *testing.T) {
	err := fmt.Errorf("%w: %w", ErrConnectionClosed, io.EOF)
	if !errors.Is(err, ErrConnectionClosed) || !errors.Is(err, io.EOF) {
		t.Fatalf("wrapped error %v does not match both sentinel and cause", err)
	}
}

func TestFatalFnIsWired(t *testing.T) {
	if fatalFn == nil {
		t.Fatal("fatalFn is nil")
	}
}
