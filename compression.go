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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// bodyDecoder decodes response bodies according to Content-Encoding. It is
// owned by the single goroutine that reads a connection and reuses one
// gzip.Reader across responses. The zero value is ready to use.
type bodyDecoder struct {
	zr    *gzip.Reader
	src   bytes.Reader
	limit io.LimitedReader
	probe [1]byte
}

// isGzipEncoding classifies a Content-Encoding value. It reports true for
// gzip and x-gzip, false for an empty value or identity, and fails with
// ErrProtocol for any other or multiple codings.
func isGzipEncoding(contentEncoding string) (bool, error) {
	ce := trimOWS(contentEncoding)
	switch {
	case ce == "" || strings.EqualFold(ce, "identity"):
		return false, nil
	case strings.EqualFold(ce, "gzip") || strings.EqualFold(ce, "x-gzip"):
		return true, nil
	}
	return false, fmt.Errorf("%w: unsupported content-encoding %q", ErrProtocol, ce)
}

// decode decodes the wire body compressed according to contentEncoding into
// dst[:0], reusing cap(dst) and growing on demand up to defaultMaxBodySize.
// An empty wire body with a supported encoding yields dst[:0] without
// allocating or touching the gzip reader.
func (d *bodyDecoder) decode(dst, compressed []byte, contentEncoding string) ([]byte, error) {
	gz, err := isGzipEncoding(contentEncoding)
	if err != nil {
		return dst[:0], err
	}
	if len(compressed) == 0 {
		return dst[:0], nil
	}
	if !gz {
		return append(dst[:0], compressed...), nil
	}
	return d.gunzip(dst[:0], compressed)
}

// gunzip inflates compressed into buf, bounded by defaultMaxBodySize.
func (d *bodyDecoder) gunzip(buf, compressed []byte) ([]byte, error) {
	d.src.Reset(compressed)
	if d.zr == nil {
		zr, err := gzip.NewReader(&d.src)
		if err != nil {
			return buf, gzipError(err)
		}
		d.zr = zr
	} else if err := d.zr.Reset(&d.src); err != nil {
		return buf, gzipError(err)
	}
	d.limit = io.LimitedReader{R: d.zr, N: defaultMaxBodySize + 1}

	// The gzip trailer stores the uncompressed size of the last member
	// modulo 2^32; use it as a bounded capacity hint so typical single-member
	// bodies decode without regrowth while forged trailers cannot trigger
	// multi-MiB preallocations from tiny packets.
	if n := len(compressed); n >= 18 {
		hint := int64(binary.LittleEndian.Uint32(compressed[n-4:]))
		maxHint := min(int64(defaultMaxPooledBodyCap), int64(n)*32)
		if hint > maxHint {
			hint = maxHint
		}
		if int64(cap(buf)) < hint {
			buf = make([]byte, 0, hint)
		}
	}

	for {
		if len(buf) == cap(buf) {
			// Probe for EOF before growing so an exactly sized buffer is
			// not reallocated.
			n, err := d.limit.Read(d.probe[:])
			if n == 1 {
				buf = growBuf(buf, len(buf)+1)
				buf[len(buf)-1] = d.probe[0]
			}
			if done, ferr := d.finish(len(buf), err); done {
				return buf, ferr
			}
			continue
		}
		n, err := d.limit.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if done, ferr := d.finish(len(buf), err); done {
			return buf, ferr
		}
	}
}

// finish evaluates a read result after size bytes have been decoded and
// reports whether decoding is complete, along with its final error.
func (d *bodyDecoder) finish(size int, err error) (bool, error) {
	if int64(size) > defaultMaxBodySize {
		return true, fmt.Errorf("%w: decoded body exceeds %d bytes", ErrResponseTooLarge, defaultMaxBodySize)
	}
	switch {
	case err == nil:
		return false, nil
	case errors.Is(err, io.EOF):
		if cerr := d.zr.Close(); cerr != nil {
			return true, gzipError(cerr)
		}
		return true, nil
	default:
		return true, gzipError(err)
	}
}

// gzipError wraps a gzip stream failure as a protocol violation.
func gzipError(err error) error {
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("%w: corrupt gzip body: %w", ErrProtocol, err)
}
