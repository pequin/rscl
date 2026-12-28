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

// Package gzipx inflates gzip response bodies (RFC 1952) with a bound on
// the decoded size.
package gzipx

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
)

var (
	// ErrCorrupt reports a body that is not a valid gzip stream: a bad
	// header, a truncated stream, a checksum or size mismatch, or bytes
	// after the last member.
	ErrCorrupt = errors.New("gzipx: corrupt gzip body")

	// ErrTooLarge reports a body that decodes to more than the limit.
	ErrTooLarge = errors.New("gzipx: decoded body exceeds the limit")
)

// maxRatio is the largest expansion deflate allows (RFC 1951: a 258-byte
// match in about 2 bits). Nothing decodes to more than maxRatio times its
// size, so a hint above that is forged.
const maxRatio = 1032

// Decoder inflates gzip bodies, reusing one gzip.Reader across them. It is
// owned by one goroutine. The zero value is ready to use.
type Decoder struct {
	zr    *gzip.Reader
	src   bytes.Reader
	probe [1]byte
}

// Decode appends the decoded src to dst. Concatenated members decode as one
// body, as in net/http. A body that decodes to more than limit bytes fails
// with ErrTooLarge without decoding past limit+1 bytes. An empty src yields
// dst unchanged.
func (d *Decoder) Decode(dst, src []byte, limit int64) ([]byte, error) {
	if len(src) == 0 {
		return dst, nil
	}
	d.src.Reset(src)
	if d.zr == nil {
		zr, err := gzip.NewReader(&d.src)
		if err != nil {
			return dst, corrupt(err)
		}
		d.zr = zr
	} else if err := d.zr.Reset(&d.src); err != nil {
		return dst, corrupt(err)
	}

	start := len(dst)
	dst = slices.Grow(dst, int(hint(src, limit)))
	for {
		if len(dst) == cap(dst) {
			// Probe for the end before growing, so an exact hint never
			// reallocates.
			n, err := d.zr.Read(d.probe[:])
			if n == 1 {
				dst = append(dst, d.probe[0])
			}
			if done, err := finish(int64(len(dst)-start), limit, err); done {
				return dst, err
			}
			continue
		}
		room := dst[len(dst):cap(dst)]
		if rest := limit + 1 - int64(len(dst)-start); int64(len(room)) > rest {
			room = room[:rest]
		}
		n, err := d.zr.Read(room)
		dst = dst[:len(dst)+n]
		if done, err := finish(int64(len(dst)-start), limit, err); done {
			return dst, err
		}
	}
}

// hint returns how many decoded bytes to make room for: the size the last
// member's trailer states (modulo 2^32, RFC 1952 §2.3.1), within what src
// can hold and limit allows.
func hint(src []byte, limit int64) int64 {
	const minMember = 20 // a 10-byte header, an empty deflate block, an 8-byte trailer
	if len(src) < minMember {
		return 0
	}
	n := int64(binary.LittleEndian.Uint32(src[len(src)-4:]))
	return min(n, int64(len(src))*maxRatio, limit)
}

// finish judges a read after decoded bytes: done reports the end, err its
// outcome.
func finish(decoded, limit int64, err error) (done bool, _ error) {
	switch {
	case decoded > limit:
		return true, fmt.Errorf("%w (%d bytes)", ErrTooLarge, limit)
	case err == nil:
		return false, nil
	case err == io.EOF:
		return true, nil
	default:
		return true, corrupt(err)
	}
}

// corrupt wraps a gzip failure. A stream that ends early reports
// io.ErrUnexpectedEOF.
func corrupt(err error) error {
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("%w: %w", ErrCorrupt, err)
}
