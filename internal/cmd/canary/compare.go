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
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// The comparison of a response of rscl with the one of net/http (testing
// §10): for data that changes over time, the same status, the same JSON
// keys and value kinds and the same symbols; for static data, the same
// content once the listed top-level keys are removed.

// kind is a bit set of JSON value kinds seen at one path.
type kind uint8

const (
	kObject kind = 1 << iota
	kArray
	kString
	kNumber
	kBool
	kNull
)

// shape is the structure of a JSON document: the kinds seen at every path
// (array elements merged under "[]"), the paths of empty arrays and the
// values of symbol keys.
type shape struct {
	paths   map[string]kind
	empty   map[string]bool
	symbols map[string]bool
}

// symbolKeys name the instrument in the responses of the four hosts.
var symbolKeys = map[string]bool{
	"symbol": true, "pair": true, "product_id": true,
	"altname": true, "wsname": true, "base_currency": true, "quote_currency": true,
}

func decode(body []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err == nil {
		return nil, fmt.Errorf("data after the JSON value")
	}
	return v, nil
}

func shapeOf(v any) shape {
	s := shape{paths: map[string]kind{}, empty: map[string]bool{}, symbols: map[string]bool{}}
	s.walk("$", v)
	return s
}

func (s *shape) walk(path string, v any) {
	switch v := v.(type) {
	case map[string]any:
		s.paths[path] |= kObject
		for k, e := range v {
			if str, ok := e.(string); ok && symbolKeys[k] {
				s.symbols[str] = true
			}
			s.walk(path+"."+k, e)
		}
	case []any:
		s.paths[path] |= kArray
		if len(v) == 0 {
			s.empty[path] = true
		}
		for _, e := range v {
			s.walk(path+"[]", e)
		}
	case string:
		s.paths[path] |= kString
	case json.Number:
		s.paths[path] |= kNumber
	case bool:
		s.paths[path] |= kBool
	case nil:
		s.paths[path] |= kNull
	}
}

// underEmpty reports whether path lies under an empty array of s, where
// the other side may have elements that s cannot show.
func (s *shape) underEmpty(path string) bool {
	for p := range s.empty {
		if strings.HasPrefix(path, p+"[]") {
			return true
		}
	}
	return false
}

// sameShape returns "" when a and b have the same structure, or the first
// difference.
func sameShape(a, b shape) string {
	var diffs []string
	for p, ka := range a.paths {
		kb, ok := b.paths[p]
		switch {
		case !ok && !b.underEmpty(p):
			diffs = append(diffs, "only rscl has "+p)
		case ok:
			// null stands for a missing value: compare the other kinds.
			if x, y := ka&^kNull, kb&^kNull; x != 0 && y != 0 && x != y {
				diffs = append(diffs, fmt.Sprintf("%s: rscl %s, net/http %s", p, x, y))
			}
		}
	}
	for p := range b.paths {
		if _, ok := a.paths[p]; !ok && !a.underEmpty(p) {
			diffs = append(diffs, "only net/http has "+p)
		}
	}
	if !reflect.DeepEqual(a.symbols, b.symbols) {
		diffs = append(diffs, fmt.Sprintf("symbols: rscl %v, net/http %v", keys(a.symbols), keys(b.symbols)))
	}
	if len(diffs) == 0 {
		return ""
	}
	slices.Sort(diffs)
	return diffs[0]
}

func (k kind) String() string {
	var out []string
	for i, n := range []string{"object", "array", "string", "number", "bool", "null"} {
		if k&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return strings.Join(out, "|")
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// sameContent returns "" when a and b are equal once the drop keys are
// removed from the top-level object, or the first differing path.
func sameContent(a, b any, drop []string) string {
	strip := func(v any) any {
		m, ok := v.(map[string]any)
		if !ok || len(drop) == 0 {
			return v
		}
		c := make(map[string]any, len(m))
		for k, e := range m {
			if !slices.Contains(drop, k) {
				c[k] = e
			}
		}
		return c
	}
	return firstDiff("$", strip(a), strip(b))
}

func firstDiff(path string, a, b any) string {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			return path + ": object vs " + kindName(b)
		}
		for _, k := range keys(setOf(x, y)) {
			ea, oka := x[k]
			eb, okb := y[k]
			switch {
			case !okb:
				return "only rscl has " + path + "." + k
			case !oka:
				return "only net/http has " + path + "." + k
			}
			if d := firstDiff(path+"."+k, ea, eb); d != "" {
				return d
			}
		}
		return ""
	case []any:
		y, ok := b.([]any)
		if !ok {
			return path + ": array vs " + kindName(b)
		}
		if len(x) != len(y) {
			return fmt.Sprintf("%s: %d elements vs %d", path, len(x), len(y))
		}
		for i := range x {
			if d := firstDiff(path+"["+strconv.Itoa(i)+"]", x[i], y[i]); d != "" {
				return d
			}
		}
		return ""
	default:
		if a != b {
			return fmt.Sprintf("%s: rscl %v, net/http %v", path, a, b)
		}
		return ""
	}
}

func setOf(a, b map[string]any) map[string]bool {
	s := make(map[string]bool, len(a))
	for k := range a {
		s[k] = true
	}
	for k := range b {
		s[k] = true
	}
	return s
}

func kindName(v any) string {
	switch v.(type) {
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case json.Number:
		return "number"
	case bool:
		return "bool"
	case nil:
		return "null"
	}
	return fmt.Sprintf("%T", v)
}

// verdict is the result of comparing one pair of responses.
type verdict struct {
	transient string // non-empty: a rate limit or an exchange outage, not compared
	mismatch  string // non-empty: rscl and net/http disagree
}

// compare compares a response of rscl (status sa, body a) with the one of
// net/http (sb, b) for endpoint e.
func compare(e *endpoint, sa int, a []byte, sb int, b []byte) verdict {
	if t := transientStatus(sa); t != "" {
		return verdict{transient: "rscl " + t}
	}
	if t := transientStatus(sb); t != "" {
		return verdict{transient: "net/http " + t}
	}
	if sa != sb {
		return verdict{mismatch: fmt.Sprintf("status: rscl %d, net/http %d", sa, sb)}
	}
	va, errA := decode(a)
	vb, errB := decode(b)
	switch {
	case errA != nil && errB != nil:
		if !bytes.Equal(a, b) && e.static {
			return verdict{mismatch: "non-JSON bodies differ"}
		}
		return verdict{}
	case errA != nil:
		return verdict{mismatch: "rscl body is not JSON: " + errA.Error()}
	case errB != nil:
		return verdict{mismatch: "net/http body is not JSON: " + errB.Error()}
	}
	if t := krakenTransient(va); t != "" {
		return verdict{transient: "rscl " + t}
	}
	if t := krakenTransient(vb); t != "" {
		return verdict{transient: "net/http " + t}
	}
	if e.static {
		return verdict{mismatch: sameContent(va, vb, e.drop)}
	}
	return verdict{mismatch: sameShape(shapeOf(va), shapeOf(vb))}
}

// transientStatus names a status that says the exchange is limiting or
// unavailable rather than answering.
func transientStatus(s int) string {
	switch {
	case s == 418 || s == 429:
		return "rate limit " + strconv.Itoa(s)
	case s >= 500:
		return "server error " + strconv.Itoa(s)
	}
	return ""
}

// krakenTransient names a Kraken error that comes with status 200: a rate
// limit or an outage.
func krakenTransient(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	errs, ok := m["error"].([]any)
	if !ok {
		return ""
	}
	for _, e := range errs {
		if s, ok := e.(string); ok && (strings.HasPrefix(s, "EGeneral:Too many") ||
			strings.HasPrefix(s, "EService:") || strings.HasPrefix(s, "EAPI:Rate limit")) {
			return "kraken " + s
		}
	}
	return ""
}
