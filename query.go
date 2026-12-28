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

import "github.com/pequin/rscl/internal/http1"

// Query is the ordered query string of a request. The zero value is an
// empty query:
//
//	q := new(rscl.Query).Set("symbol", "BTCUSDT").Set("limit", "100")
//
// Parameters go on the wire in the order they were first set, escaped like
// url.QueryEscape. A request with an empty parameter name fails with
// ErrInvalidRequest.
type Query struct {
	fields []http1.Field
}

// Set sets a parameter, replacing an earlier value with the same name
// (case-sensitive) in its place, and returns q for chaining.
func (q *Query) Set(name, value string) *Query {
	if q == nil {
		fatal("Set on a nil *Query")
		return q
	}
	for i := range q.fields {
		if q.fields[i].Name == name {
			q.fields[i].Value = value
			return q
		}
	}
	q.fields = append(q.fields, http1.Field{Name: name, Value: value})
	return q
}
