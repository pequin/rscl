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
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"
)

func gzipBytes(t testing.TB, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestIsGzipEncoding(t *testing.T) {
	cases := []struct {
		in      string
		gz      bool
		wantErr bool
	}{
		{"", false, false},
		{"identity", false, false},
		{" IDENTITY ", false, false},
		{"gzip", true, false},
		{"GZip", true, false},
		{" x-gzip\t", true, false},
		{"br", false, true},
		{"deflate", false, true},
		{"gzip, br", false, true},
		{"gzip,gzip", false, true},
		{"compress", false, true},
	}
	for _, tc := range cases {
		gz, err := isGzipEncoding(tc.in)
		if gz != tc.gz || (err != nil) != tc.wantErr {
			t.Errorf("isGzipEncoding(%q) = %v, %v", tc.in, gz, err)
		}
		if err != nil && !errors.Is(err, ErrProtocol) {
			t.Errorf("isGzipEncoding(%q) err = %v, want ErrProtocol", tc.in, err)
		}
	}
}

func TestDecodeGzipIntoPreallocatedBuffer(t *testing.T) {
	plain := []byte(strings.Repeat(`{"price":"42000.00","qty":"0.5"},`, 200))
	for _, enc := range []string{"gzip", "x-gzip", "GZIP"} {
		var d bodyDecoder
		dst := make([]byte, 0, len(plain)+100)
		out, err := d.decode(dst, gzipBytes(t, plain), enc)
		if err != nil {
			t.Fatalf("%s: %v", enc, err)
		}
		if !bytes.Equal(out, plain) {
			t.Fatalf("%s: decoded body mismatch", enc)
		}
		if &out[0] != &dst[:1][0] {
			t.Fatalf("%s: destination backing slice was reallocated", enc)
		}
	}
}

func TestDecodeGzipExactCapacityNoRealloc(t *testing.T) {
	plain := bytes.Repeat([]byte("abc"), 1000)
	var d bodyDecoder
	dst := make([]byte, 0, len(plain))
	out, err := d.decode(dst, gzipBytes(t, plain), "gzip")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, plain) || cap(out) != len(plain) || &out[0] != &dst[:1][0] {
		t.Fatalf("len/cap = %d/%d, reused = %v", len(out), cap(out), &out[0] == &dst[:1][0])
	}
}

func TestDecodeGzipGrowsSmallBuffer(t *testing.T) {
	plain := bytes.Repeat([]byte("0123456789"), 10000)
	var d bodyDecoder
	out, err := d.decode(make([]byte, 0, 8), gzipBytes(t, plain), "gzip")
	if err != nil || !bytes.Equal(out, plain) {
		t.Fatalf("err = %v, equal = %v", err, bytes.Equal(out, plain))
	}
}

func TestDecodeGzipReusesReader(t *testing.T) {
	var d bodyDecoder
	var dst []byte
	for i, s := range []string{"first", "second response", strings.Repeat("third", 1000)} {
		var err error
		dst, err = d.decode(dst, gzipBytes(t, []byte(s)), "gzip")
		if err != nil || string(dst) != s {
			t.Fatalf("response %d: err = %v, body = %q", i, err, dst)
		}
		if i == 0 && d.zr == nil {
			t.Fatal("gzip reader not retained")
		}
	}
	zr := d.zr
	if _, err := d.decode(dst, gzipBytes(t, []byte("again")), "gzip"); err != nil {
		t.Fatal(err)
	}
	if d.zr != zr {
		t.Fatal("gzip reader was recreated instead of Reset")
	}
}

func TestDecodeGzipRecoversAfterCorruptStream(t *testing.T) {
	var d bodyDecoder
	if _, err := d.decode(nil, []byte("not gzip at all, really"), "gzip"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("err = %v, want ErrProtocol", err)
	}
	out, err := d.decode(nil, gzipBytes(t, []byte("ok")), "gzip")
	if err != nil || string(out) != "ok" {
		t.Fatalf("after corrupt stream: err = %v, body = %q", err, out)
	}
}

func TestDecodeEmptyBodyBypass(t *testing.T) {
	var d bodyDecoder
	dst := []byte("stale")
	for _, enc := range []string{"gzip", "x-gzip", "identity", ""} {
		out, err := d.decode(dst, nil, enc)
		if err != nil || len(out) != 0 || cap(out) != cap(dst) {
			t.Fatalf("%q: err = %v, len = %d", enc, err, len(out))
		}
	}
	for _, enc := range []string{"br", "zstd", "gzip, br"} {
		if _, err := d.decode(dst, nil, enc); !errors.Is(err, ErrProtocol) {
			t.Fatalf("%q on empty body: err = %v, want ErrProtocol", enc, err)
		}
	}
	if d.zr != nil {
		t.Fatal("gzip reader created for an empty body")
	}
}

func TestDecodeIdentityCopies(t *testing.T) {
	var d bodyDecoder
	src := []byte("raw bytes")
	out, err := d.decode(make([]byte, 0, 64), src, "identity")
	if err != nil || string(out) != "raw bytes" {
		t.Fatalf("err = %v, body = %q", err, out)
	}
	src[0] = 'X'
	if out[0] == 'X' {
		t.Fatal("identity decode aliases the wire buffer")
	}
}

func TestDecodeUnsupportedEncoding(t *testing.T) {
	var d bodyDecoder
	for _, enc := range []string{"br", "deflate", "gzip, br", "zstd"} {
		if _, err := d.decode(nil, []byte("data"), enc); !errors.Is(err, ErrProtocol) {
			t.Errorf("%q: err = %v, want ErrProtocol", enc, err)
		}
	}
}

func TestDecodeCorruptAndTruncatedGzip(t *testing.T) {
	valid := gzipBytes(t, bytes.Repeat([]byte("payload "), 512))

	badCRC := append([]byte(nil), valid...)
	badCRC[len(badCRC)-8] ^= 0xff
	badSize := append([]byte(nil), valid...)
	badSize[len(badSize)-1] ^= 0x01
	badHeader := append([]byte(nil), valid...)
	badHeader[0] = 0x00
	trailingGarbage := append(append([]byte(nil), valid...), "garbage"...)

	cases := map[string][]byte{
		"truncated header":  valid[:5],
		"truncated body":    valid[:len(valid)/2],
		"truncated trailer": valid[:len(valid)-3],
		"bad crc":           badCRC,
		"bad size":          badSize,
		"bad magic":         badHeader,
		"trailing garbage":  trailingGarbage,
	}
	for name, data := range cases {
		var d bodyDecoder
		if _, err := d.decode(nil, data, "gzip"); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: err = %v, want ErrProtocol", name, err)
		}
	}
}

func TestDecodeZipBomb(t *testing.T) {
	bomb := gzipBytes(t, make([]byte, defaultMaxBodySize+1))
	var d bodyDecoder
	if _, err := d.decode(nil, bomb, "gzip"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", err)
	}

	atLimit := gzipBytes(t, make([]byte, defaultMaxBodySize))
	out, err := d.decode(nil, atLimit, "gzip")
	if err != nil || int64(len(out)) != defaultMaxBodySize {
		t.Fatalf("body at limit: err = %v, len = %d", err, len(out))
	}
}

func TestDecodeZipBombWithForgedSizeHint(t *testing.T) {
	bomb := gzipBytes(t, make([]byte, defaultMaxBodySize+1024))
	// Forge the trailer size hint to a tiny value; the CRC check is never
	// reached because the limit trips first.
	bomb[len(bomb)-4], bomb[len(bomb)-3], bomb[len(bomb)-2], bomb[len(bomb)-1] = 1, 0, 0, 0
	var d bodyDecoder
	if _, err := d.decode(nil, bomb, "gzip"); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", err)
	}
}

func TestDecodeForgedHugeISIZEBoundsPreallocation(t *testing.T) {
	// 10-byte valid gzip header + 4 corrupt deflate bytes + 4-byte ISIZE
	// claiming 16 MiB (0x01000000 little-endian).
	forged := []byte("\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x00\x00\x00\x00\x00\x00\x00\x01")
	var d bodyDecoder
	out, err := d.decode(nil, forged, "gzip")
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("err = %v, want ErrProtocol", err)
	}
	if cap(out) > 64*1024 {
		t.Fatalf("forged 18-byte gzip preallocated cap(out) = %d, want <= 65536", cap(out))
	}

	// Legitimate multi-MiB gzip payloads larger than defaultMaxPooledBodyCap
	// must still grow on demand and decode completely.
	large := bytes.Repeat([]byte("abcd1234"), (2<<20)/8+17)
	decoded, err := d.decode(nil, gzipBytes(t, large), "gzip")
	if err != nil || !bytes.Equal(decoded, large) {
		t.Fatalf("large gzip decode: err = %v, len = %d, want %d", err, len(decoded), len(large))
	}
}

func TestDecodeGzipZeroAllocWhenWarm(t *testing.T) {
	compressed := gzipBytes(t, bytes.Repeat([]byte(`{"a":1}`), 300))
	var d bodyDecoder
	dst, err := d.decode(nil, compressed, "gzip")
	if err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(100, func() {
		dst, err = d.decode(dst, compressed, "gzip")
		if err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("allocs = %v, want 0", allocs)
	}
}

func BenchmarkDecodeGzip(b *testing.B) {
	compressed := gzipBytes(b, bytes.Repeat([]byte(`{"symbol":"BTCUSDT","price":"1.0"},`), 500))
	var d bodyDecoder
	var dst []byte
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var err error
		if dst, err = d.decode(dst, compressed, "gzip"); err != nil {
			b.Fatal(err)
		}
	}
}
