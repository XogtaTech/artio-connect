// SPDX-License-Identifier: Apache-2.0

package process

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/connectv2"
)

// registration2 is the v2 side of a kind an executable offers over
// protocol 2: Plan and Open run the executable, Tables and Keys are the v1
// ones (their replies are the same in both versions).
func registration2(x *executable, d describeEntry, v1 connect.Registration) connectv2.Registration {
	e := external{x: x, kind: d.Kind}
	r := connectv2.Registration{
		Kind:         d.Kind,
		Describe:     d.Describe,
		Capabilities: d.V2.Capabilities,
		Open:         e.open2,
		Tables:       v1.Tables,
		Keys:         v1.Keys,
	}
	if d.V2.Plan {
		r.Plan = e.plan2
	}

	return r
}

func (e external) plan2(ctx context.Context, cfg connect.Config, req connectv2.ReadRequest) (connectv2.Plan, error) {
	var reply struct {
		Plan *connectv2.Plan `json:"plan"`
	}
	if err := e.call(ctx, cfg, "plan", request{Protocol: Protocol2, Read: &req}, &reply); err != nil {
		return connectv2.Plan{}, err
	}
	if reply.Plan == nil {
		return connectv2.Plan{}, fmt.Errorf("connector %s: plan printed no \"plan\"", e.kind)
	}

	return *reply.Plan, nil
}

func (e external) open2(ctx context.Context, cfg connect.Config, req connectv2.OpenRequest) (connectv2.Source, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("connector %s: %w", e.kind, err)
	}
	split := req.Split
	body, scrub, err := e.request(ctx, cfg, request{Protocol: Protocol2, Read: &req.Read, Split: &split,
		Resume: req.Resume, BatchRows: defaultBatchRows})
	if err != nil {
		return nil, err
	}
	c, err := start(ctx, e.x, "open", e.kind, body, scrub)
	if err != nil {
		clear(body)
		return nil, fmt.Errorf("connector %s: starting %s: %w", e.kind, e.x.path, err)
	}
	s := &stream2{s: &source{kind: e.kind, ctx: ctx, c: c, scrub: scrub, in: bufio.NewReaderSize(c.stdout, 1<<20)}}

	typ, payload, err := s.frame()
	if err != nil {
		return nil, s.s.broken(err)
	}
	switch typ {
	case frameError:
		return nil, s.s.reported(string(payload))
	case frameSchema:
	default:
		return nil, s.malformed("its first frame is not the schema")
	}
	var head struct {
		Schema *connectv2.Schema `json:"schema"`
	}
	if err := json.Unmarshal(payload, &head); err != nil || head.Schema == nil {
		return nil, s.malformed("the schema frame is not {\"schema\": ...}")
	}
	if err := head.Schema.Check(); err != nil {
		return nil, s.malformed(err.Error())
	}
	s.dec.schema, s.dec.maxRows = *head.Schema, defaultBatchRows

	return s, nil
}

// stream2 is the platform's side of a protocol 2 open stream. Its lifecycle
// — how a stream ends, fails, is cancelled and is closed — is protocol 1's,
// shared through source: only an end frame followed by a clean exit is an
// end, and everything else is a failed read.
type stream2 struct {
	s      *source
	dec    decoder
	buf    []byte
	frames int

	pending *connectv2.Batch // a frame larger than the caller's max, handed out in slices
	at      int
	sel     []int
}

func (s *stream2) Schema() connectv2.Schema { return s.dec.schema }

// frame reads the next frame. The payload is valid until the next call.
func (s *stream2) frame() (byte, []byte, error) {
	var hdr [frameHeader]byte
	if _, err := io.ReadFull(s.s.in, hdr[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, errPartialFrame
		}
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > maxLine {
		return 0, nil, fmt.Errorf("a frame of %d bytes is over the %d-byte limit", n, maxLine)
	}
	if cap(s.buf) < int(n) {
		s.buf = make([]byte, n)
	}
	s.buf = s.buf[:n]
	if _, err := io.ReadFull(s.s.in, s.buf); err != nil {
		return 0, nil, errPartialFrame
	}
	s.frames++

	return hdr[0], s.buf, nil
}

var errPartialFrame = errors.New("its output ended part way through a frame")

func (s *stream2) malformed(why string) error {
	return s.s.fail(fmt.Errorf("frame %d is not protocol 2 (%s)", s.frames, why))
}

func (s *stream2) NextBatch(max int) (*connectv2.Batch, error) {
	switch {
	case s.s.closed:
		return nil, fmt.Errorf("connector %s: NextBatch after Close", s.s.kind)
	case s.s.err != nil:
		return nil, s.s.err
	case s.s.ctx.Err() != nil:
		return nil, s.s.cancelled()
	case s.s.c.logs.leaked.Load():
		return nil, s.s.fail(errLeak)
	}
	if max < 1 {
		max = 1
	}
	if s.pending != nil {
		return s.slice(max), nil
	}
	typ, payload, err := s.frame()
	if err != nil {
		return nil, s.s.broken(err)
	}
	switch typ {
	case frameBatch:
		b, err := s.dec.decode(payload)
		if err != nil {
			return nil, s.malformed(err.Error())
		}
		if b.Rows <= max {
			return b, nil
		}
		s.pending, s.at = b, 0
		return s.slice(max), nil
	case frameEnd:
		if len(payload) != 0 {
			return nil, s.malformed("the end frame has a payload")
		}
		return nil, s.s.end()
	case frameError:
		return nil, s.s.reported(string(payload))
	case frameSchema:
		return nil, s.malformed("a second schema")
	}

	return nil, s.malformed(fmt.Sprintf("frame type %q is not one protocol 2 defines", typ))
}

// slice hands out the next max rows of a frame the caller asked for less
// of. Only the last slice carries the frame's resume token, since the token
// is the position after the whole frame.
func (s *stream2) slice(max int) *connectv2.Batch {
	end := min(s.at+max, s.pending.Rows)
	s.sel = s.sel[:0]
	for i := s.at; i < end; i++ {
		s.sel = append(s.sel, i)
	}
	out := s.pending.Select(s.sel, nil)
	s.at = end
	if end == s.pending.Rows {
		out.Resume = s.pending.Resume
		s.pending = nil
	}

	return out
}

func (s *stream2) Close() error {
	s.pending = nil
	return s.s.Close()
}
