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
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/pequin/rscl/internal/rstest"
)

// leakcheck fails the test if goroutines or file descriptors outlive it.
// Call it first: its cleanup then runs after every other one.
func leakcheck(t *testing.T) {
	t.Helper()
	goroutines, fds := runtime.NumGoroutine(), countFDs()
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for {
			g, f := runtime.NumGoroutine(), countFDs()
			if g <= goroutines && f <= fds {
				return
			}
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				t.Errorf("leak: %d goroutines (was %d), %d fds (was %d)\n%s",
					g, goroutines, f, fds, buf[:runtime.Stack(buf, true)])
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}

// countFDs returns the open file descriptors of the process, or 0 where
// /proc is not available.
func countFDs() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	return len(entries)
}

// server checks for leaks and starts an rstest server with handler.
func server(t *testing.T, handler func(*rstest.Conn)) string {
	t.Helper()
	leakcheck(t)
	return rstest.NewServer(t, handler).URL
}

// isReset reports a connection reset by the peer: ECONNRESET, or
// WSAECONNRESET (10054) on Windows, which errors.Is does not match with
// syscall.ECONNRESET.
func isReset(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == syscall.ECONNRESET || runtime.GOOS == "windows" && errno == 10054)
}
