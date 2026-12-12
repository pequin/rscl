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
	"testing"
	"time"
)

func TestInternalConstants(t *testing.T) {
	cases := []struct {
		name string
		got  int64
		want int64
	}{
		{"defaultDialTimeout", int64(defaultDialTimeout), int64(5 * time.Second)},
		{"defaultWriteTimeout", int64(defaultWriteTimeout), int64(5 * time.Second)},
		{"defaultResponseTimeout", int64(defaultResponseTimeout), int64(10 * time.Second)},
		{"defaultReadBufferSize", defaultReadBufferSize, 32 << 10},
		{"defaultWriteBufferSize", defaultWriteBufferSize, 32 << 10},
		{"defaultQueueSize", defaultQueueSize, 256},
		{"defaultMaxHeaderBytes", defaultMaxHeaderBytes, 64 << 10},
		{"defaultMaxBodySize", defaultMaxBodySize, 16 << 20},
		{"defaultMaxPooledBodyCap", defaultMaxPooledBodyCap, 1 << 20},
		{"defaultMaxPooledHeadersCap", defaultMaxPooledHeadersCap, 64},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
	if !defaultGzipEnabled {
		t.Error("defaultGzipEnabled = false, want true")
	}
}
