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

package gzipx

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
)

func zip(t testing.TB, parts ...[]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, p := range parts {
		w := gzip.NewWriter(&b)
		if _, err := w.Write(p); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

func noise(n int) []byte {
	r := rand.New(rand.NewPCG(1, uint64(n)))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func TestDecode(t *testing.T) {
	json := []byte(strings.Repeat(`{"symbol":"BTCUSDT","price":"97000.01"},`, 5000))
	tests := []struct {
		name string
		src  []byte
		want []byte
	}{
		{"empty src", nil, nil},
		{"empty body", zip(t, nil), nil},
		{"small", zip(t, []byte("hello")), []byte("hello")},
		{"json", zip(t, json), json},
		{"incompressible", zip(t, noise(300_000)), noise(300_000)},
		{"two members", zip(t, []byte("ab"), []byte("cd")), []byte("abcd")},
		{"empty members", zip(t, nil, []byte("x"), nil), []byte("x")},
	}
	var d Decoder
	for _, tt := range tests {
		for _, prefix := range []string{"", "kept:"} {
			got, err := d.Decode([]byte(prefix), tt.src, 1<<30)
			if err != nil {
				t.Fatalf("%s: %v", tt.name, err)
			}
			if string(got) != prefix+string(tt.want) {
				t.Fatalf("%s: got %d bytes, want %d", tt.name, len(got), len(prefix)+len(tt.want))
			}
		}
	}
}

func TestDecodeCorrupt(t *testing.T) {
	good := zip(t, []byte("hello, world"))
	flip := func(i int) []byte {
		b := bytes.Clone(good)
		b[i] ^= 0xff
		return b
	}
	tests := []struct {
		name string
		src  []byte
	}{
		{"not gzip", []byte("{\"a\":1}")},
		{"header only", good[:10]},
		{"truncated stream", good[:len(good)-9]},
		{"truncated trailer", good[:len(good)-1]},
		{"bad magic", flip(0)},
		{"bad crc", flip(len(good) - 8)},
		{"bad size", flip(len(good) - 4)},
		{"trailing garbage", append(bytes.Clone(good), "junk"...)},
		{"trailing zero", append(bytes.Clone(good), 0)},
	}
	var d Decoder
	for _, tt := range tests {
		_, err := d.Decode(nil, tt.src, 1<<20)
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: err = %v, want ErrCorrupt", tt.name, err)
		}
		// The decoder stays usable after any failure.
		if got, err := d.Decode(nil, good, 1<<20); err != nil || string(got) != "hello, world" {
			t.Fatalf("after %s: %q, %v", tt.name, got, err)
		}
	}
	if _, err := d.Decode(nil, good[:5], 1<<20); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short header: err = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestDecodeLimit(t *testing.T) {
	body := noise(100_000)
	src := zip(t, body)
	var d Decoder
	for _, limit := range []int64{0, 1, 4095, 4096, 99_999} {
		got, err := d.Decode(nil, src, limit)
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("limit %d: err = %v, want ErrTooLarge", limit, err)
		}
		if int64(len(got)) > limit+1 {
			t.Fatalf("limit %d: decoded %d bytes", limit, len(got))
		}
	}
	for _, limit := range []int64{100_000, 100_001} {
		if got, err := d.Decode(nil, src, limit); err != nil || !bytes.Equal(got, body) {
			t.Fatalf("limit %d: %d bytes, %v", limit, len(got), err)
		}
	}
	// The limit counts the decoded bytes, not what dst already holds.
	if _, err := d.Decode(make([]byte, 50), src, 100_000); err != nil {
		t.Fatal(err)
	}
}

// A bomb is stopped at the limit and costs memory in proportion to the
// limit, not to what it would expand to.
func TestDecodeBomb(t *testing.T) {
	var b bytes.Buffer
	w, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	zero := make([]byte, 1<<20)
	for range 64 {
		w.Write(zero)
	}
	w.Close()
	var d Decoder
	got, err := d.Decode(nil, b.Bytes(), 1<<20)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if cap(got) > 4<<20 {
		t.Fatalf("buffer grew to %d bytes", cap(got))
	}
}

// The size in the trailer sets the capacity, so a body decodes with one
// allocation (rounded up to a size class); a forged size cannot ask for more than src can expand to.
func TestDecodeHint(t *testing.T) {
	body := []byte(strings.Repeat("abcdefgh", 100_000))
	src := zip(t, body)
	var d Decoder
	got, err := d.Decode(nil, src, 1<<30)
	if err != nil || cap(got) < len(body) || cap(got) > len(body)+len(body)/32 {
		t.Fatalf("cap %d for %d bytes (%v)", cap(got), len(body), err)
	}

	forged := zip(t, []byte("x"))
	binary.LittleEndian.PutUint32(forged[len(forged)-4:], 0xffffffff)
	got, err = d.Decode(nil, forged, 1<<30)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v, want ErrCorrupt", err)
	}
	if cap(got) > len(forged)*maxRatio*17/16 {
		t.Fatalf("forged size allocated %d bytes", cap(got))
	}
	if got, _ = d.Decode(nil, forged, 1000); cap(got) > 1024 {
		t.Fatalf("hint above the limit: cap %d", cap(got))
	}
}

func TestDecodeSteadyStateAllocs(t *testing.T) {
	src := zip(t, []byte(strings.Repeat(`{"p":"1.0","q":"2.0"},`, 2000)))
	var d Decoder
	dst, err := d.Decode(nil, src, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(100, func() {
		dst, err = d.Decode(dst[:0], src, 1<<20)
	})
	if err != nil || allocs != 0 {
		t.Fatalf("%v allocs per decode (%v)", allocs, err)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(zip(f, []byte("hello")))
	f.Add(zip(f, []byte("a"), []byte("b")))
	f.Add(zip(f, nil))
	f.Add([]byte("\x1f\x8b\x08\x00"))
	f.Fuzz(func(t *testing.T, src []byte) {
		const limit = 1 << 16
		var d Decoder
		got, err := d.Decode(nil, src, limit)
		zr, rerr := gzip.NewReader(bytes.NewReader(src))
		var want []byte
		if rerr == nil {
			want, rerr = io.ReadAll(io.LimitReader(zr, limit+1))
		}
		switch {
		case len(src) == 0:
			if err != nil || len(got) != 0 {
				t.Fatalf("empty src: %q, %v", got, err)
			}
		case errors.Is(err, ErrTooLarge):
			if len(want) <= limit {
				t.Fatalf("too large, but the reference decodes %d bytes (%v)", len(want), rerr)
			}
		case err != nil:
			if rerr == nil {
				t.Fatalf("rejected (%v) what compress/gzip decodes", err)
			}
		default:
			if rerr != nil || !bytes.Equal(got, want) {
				t.Fatalf("decoded %d bytes, reference %d bytes (%v)", len(got), len(want), rerr)
			}
		}
	})
}
