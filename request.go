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
	"fmt"
	"time"

	"github.com/pequin/rscl/internal/http1"
)

// Request is a request for Do.
type Request struct {
	Method  string        // "GET", "POST", "PUT" or "DELETE"
	Path    string        // starts with "/"; RFC 3986 path characters, others percent-encoded; no "?" or "#"
	Query   *Query        // nil: no query
	Header  *Headers      // headers of this request; they replace client headers with the same name
	Body    []byte        // POST and PUT only; copied, so it may be reused once Do returns
	Timeout time.Duration // 0: RequestTimeout of the client
}

func http1Field(name, value string) http1.Field { return http1.Field{Name: name, Value: value} }

// Do queues the request and waits for its outcome: a response or an error.
// Requests go out in queue order, one at a time; the next goes out after
// the whole response to the previous one has been read. Do is safe for
// concurrent use.
//
// The deadline (Request.Timeout or RequestTimeout) runs from queuing to the
// last byte of the response. If it expires while the request is queued,
// the request is removed (ErrTimeout and ErrNotSent) and the session goes
// on; if it expires after the request was sent, the connection is closed
// (ErrTimeout and ErrConnectionLost), because HTTP/1.1 cannot skip a
// response.
//
// Errors: ErrInvalidRequest (the request was not queued), ErrNotConnected,
// ErrQueueFull; after queuing, ErrNotSent (the server cannot have received
// the request: retrying is safe for any method) or ErrConnectionLost (it
// may have), each wrapping why the session ended; ErrProtocol and
// ErrResponseTooLarge for a response that ended the session. log.Fatal: a
// nil request.
func (c *Client) Do(req *Request) (*Response, error) {
	c.check()
	if req == nil {
		fatal("Do: nil *Request")
		return nil, ErrInvalidRequest
	}
	timeout := req.Timeout
	switch {
	case timeout < 0:
		return nil, fmt.Errorf("%w: negative timeout %v", ErrInvalidRequest, timeout)
	case timeout == 0:
		timeout = c.cfg.requestTimeout
	}
	hr := http1.Request{
		Method: req.Method,
		Host:   c.origin.Host,
		Path:   req.Path,
		Header: c.cfg.header,
		Body:   req.Body,
	}
	if req.Query != nil {
		hr.Query = req.Query.fields
	}
	if h := req.Header; h != nil {
		if h.err != nil {
			return nil, h.err
		}
		hr.Extra = h.fields
	}
	if err := hr.Validate(); err != nil {
		return nil, invalid(err)
	}

	c.mu.Lock()
	s := c.sess
	if c.connecting != nil {
		s = nil
	}
	c.mu.Unlock()
	if s == nil {
		return nil, ErrNotConnected
	}

	wire := getWire()
	*wire = http1.AppendRequest(*wire, &hr)
	call := getCall()
	call.wire = wire
	call.deadline = time.Now().Add(timeout)
	call.refs.Store(2)
	if err := s.enqueue(call); err != nil {
		putWire(wire)
		call.refs.Store(1)
		releaseCall(call)
		return nil, err
	}

	if call.timer == nil {
		call.timer = time.NewTimer(timeout)
	} else {
		call.timer.Reset(timeout)
	}
	select {
	case <-call.ready:
	case <-call.timer.C:
		if s.q.remove(call) {
			s.unsent(call, wrap(ErrNotSent, ErrTimeout))
		}
		// Otherwise the writer has it; the socket deadlines bound it.
		<-call.ready
	}
	call.timer.Stop() // Go 1.23+: no stale tick survives Stop
	resp, err := call.resp, call.err
	releaseCall(call)
	return resp, err
}

// Get sends a GET request. query may be nil.
func (c *Client) Get(path string, query *Query) (*Response, error) {
	return c.Do(&Request{Method: "GET", Path: path, Query: query})
}

// Delete sends a DELETE request. query may be nil.
func (c *Client) Delete(path string, query *Query) (*Response, error) {
	return c.Do(&Request{Method: "DELETE", Path: path, Query: query})
}

// Post sends a POST request. query may be nil.
func (c *Client) Post(path string, query *Query, body []byte) (*Response, error) {
	return c.Do(&Request{Method: "POST", Path: path, Query: query, Body: body})
}

// Put sends a PUT request. query may be nil.
func (c *Client) Put(path string, query *Query, body []byte) (*Response, error) {
	return c.Do(&Request{Method: "PUT", Path: path, Query: query, Body: body})
}
