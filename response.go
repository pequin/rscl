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
	"strings"
	"sync"

	"github.com/pequin/rscl/internal/http1"
)

// maxPooledBody is the largest body buffer a released Response keeps for
// reuse; a larger one is left to the garbage collector.
const maxPooledBody = 4 << 20

var responsePool sync.Pool

// Response is a complete HTTP response. Statuses 3xx–5xx are ordinary
// responses, not errors.
type Response struct {
	Status int    // 200–599
	Body   []byte // decoded; valid until Release

	header   []http1.Field
	released bool
}

func getResponse() *Response {
	if r, _ := responsePool.Get().(*Response); r != nil {
		r.released = false
		return r
	}
	return new(Response)
}

// Header returns the value of a response header (name case-insensitive).
// A repeated header gives its first value.
func (r *Response) Header(name string) (string, bool) {
	for _, f := range r.header {
		if strings.EqualFold(f.Name, name) {
			return f.Value, true
		}
	}
	return "", false
}

// Release returns the response and its buffers for reuse. The response and
// its Body must not be used after Release. Calling it is optional: an
// unreleased response is collected as garbage. log.Fatal: a second Release.
func (r *Response) Release() {
	if r == nil {
		return
	}
	if r.released {
		fatal("Response released twice")
		return
	}
	r.released = true
	r.Status = 0
	if cap(r.Body) > maxPooledBody {
		r.Body = nil
	}
	r.Body = r.Body[:0]
	clear(r.header)
	r.header = r.header[:0]
	responsePool.Put(r)
}
