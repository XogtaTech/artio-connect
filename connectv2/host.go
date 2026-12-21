// SPDX-License-Identifier: Apache-2.0

package connectv2

import (
	"context"
	"errors"
	"fmt"
	"io"

	connect "github.com/xogtatech/artio-connect"
)

// Read is a planned read, from the platform's side. Prepare makes one; its
// Open reads one split with whatever the connector did not do done for it,
// so the rows are exactly what the ReadRequest asked for, whatever the
// connector's capabilities.
type Read struct {
	reg Registration
	cfg connect.Config

	// Request is what the platform asked for.
	Request ReadRequest

	// Sent is what the connector was asked: Request, with the columns the
	// filter reads added when Request names columns, so that the platform
	// can evaluate what the connector does not.
	Sent ReadRequest

	// Plan is the connector's answer to Sent, checked against its declared
	// capabilities.
	Plan Plan
}

// Prepare plans a read through reg. A request that requires a snapshot
// (ReadRequest.Consistency) from a connector that does not declare one is
// refused here, before the connector is asked; a plan is held to CheckPlan,
// so a plan that is not the snapshot asked for is refused too. The Read's
// Plan.Consistency is always filled in; with Plan.Snapshot it is what a
// platform records as the read's consistency, and Plan.ReportedTransport is
// what it records as the read's transport.
func Prepare(ctx context.Context, reg Registration, cfg connect.Config, req ReadRequest) (*Read, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, c := range req.Columns {
		if c == "" || seen[c] {
			return nil, fmt.Errorf("the request names column %q twice, or names an empty one", c)
		}
		seen[c] = true
	}
	if req.Columns != nil && len(req.Columns) == 0 {
		return nil, errors.New("the request asks for no columns; nil asks for all of them")
	}
	sent := req
	if req.Columns != nil {
		sent.Columns = append([]string(nil), req.Columns...)
		for _, f := range req.Filter {
			for _, c := range f.Columns() {
				if !seen[c] {
					seen[c] = true
					sent.Columns = append(sent.Columns, c)
				}
			}
		}
	}
	plan, err := planOf(ctx, reg, cfg, sent)
	if err != nil {
		return nil, err
	}
	r := &Read{reg: reg, cfg: cfg, Request: req, Sent: sent, Plan: plan}
	if plan.Schema.Known() {
		if _, err := r.shape(plan.Schema); err != nil {
			return nil, err
		}
	}

	return r, nil
}

// Schema is the schema the Read's Sources will produce, when the Plan says
// so; otherwise ok is false and each Source's Schema is the answer.
func (r *Read) Schema() (s Schema, ok bool) {
	if !r.Plan.Schema.Known() {
		return Schema{}, false
	}
	sh, err := r.shape(r.Plan.Schema)
	if err != nil {
		return Schema{}, false
	}

	return sh.out, true
}

// shape is how one split's batches become the requested ones.
type shape struct {
	out      Schema
	cols     []int // indexes into the connector's columns, nil for all of them in order
	residual []Predicate
}

func (r *Read) shape(in Schema) (shape, error) {
	var sh shape
	for i, f := range r.Sent.Filter {
		if r.Plan.Applied[i] {
			if err := f.Check(in); err != nil {
				return sh, fmt.Errorf("connector %s applied a filter its schema cannot hold: %w", r.reg.Kind, err)
			}
			continue
		}
		p, err := Compile(f, in)
		if err != nil {
			return sh, err
		}
		sh.residual = append(sh.residual, p)
	}
	if r.Request.Columns == nil {
		sh.out = in
		return sh, nil
	}
	sh.cols = make([]int, len(r.Request.Columns))
	sh.out.Columns = make([]Column, len(r.Request.Columns))
	identity := len(r.Request.Columns) == len(in.Columns)
	for i, name := range r.Request.Columns {
		j := in.Index(name)
		if j < 0 {
			return sh, fmt.Errorf("the source has no column %q", name)
		}
		sh.cols[i], sh.out.Columns[i] = j, in.Columns[j]
		identity = identity && i == j
	}
	if identity {
		sh.cols = nil
	}

	return sh, nil
}

// Open reads split i of the plan, resuming after resume when it is not nil
// (a Batch.Resume an earlier read of the same split produced). The Source
// it returns produces exactly the requested columns and only rows that
// satisfy the whole filter, holds every batch the connector produces to its
// schema (CheckBatch), and passes each batch's resume token through.
func (r *Read) Open(ctx context.Context, i int, resume []byte) (Source, error) {
	if i < 0 || i >= len(r.Plan.Splits) {
		return nil, fmt.Errorf("the plan has %d splits; there is no split %d", len(r.Plan.Splits), i)
	}
	if resume != nil && !r.reg.Capabilities.Resume {
		return nil, fmt.Errorf("connector %s does not declare resume", r.reg.Kind)
	}
	read := r.Sent.clone()
	read.Snapshot = r.Plan.Snapshot // the state every split of this plan reads
	src, err := r.reg.Open(ctx, r.cfg, OpenRequest{Read: read, Split: r.Plan.Splits[i], Resume: resume})
	if err != nil {
		return nil, err
	}
	if src == nil {
		return nil, fmt.Errorf("connector %s: Open returned neither a Source nor an error", r.reg.Kind)
	}
	fail := func(err error) (Source, error) {
		_ = src.Close()
		return nil, fmt.Errorf("connector %s: split %s: %w", r.reg.Kind, r.Plan.Splits[i].ID, err)
	}
	in := src.Schema()
	if err := in.Check(); err != nil {
		return fail(err)
	}
	if r.Plan.Schema.Known() && !in.Equal(r.Plan.Schema) {
		return fail(errors.New("the source's schema is not the one its plan gave"))
	}
	if err := checkProjection(r.reg.Capabilities, r.Sent, in.Names()); err != nil {
		return fail(err)
	}
	sh, err := r.shape(in)
	if err != nil {
		return fail(err)
	}

	return &shaped{src: src, in: in, sh: sh}, nil
}

type shaped struct {
	src    Source
	in     Schema
	sh     shape
	rows   []int
	err    error
	closed bool
}

func (s *shaped) Schema() Schema { return s.sh.out }

func (s *shaped) NextBatch(max int) (*Batch, error) {
	switch {
	case s.closed:
		return nil, errors.New("NextBatch after Close")
	case s.err != nil:
		return nil, s.err
	}
	if max < 1 {
		max = 1
	}
	for {
		b, err := s.src.NextBatch(max)
		if err == nil {
			err = CheckBatch(s.in, b)
			if err == nil && b.Rows > max {
				err = fmt.Errorf("a batch of %d rows when at most %d were asked for", b.Rows, max)
			}
		}
		if err != nil {
			if err != io.EOF && errors.Is(err, io.EOF) {
				err = fmt.Errorf("an error wrapping io.EOF is not the end: %w", err)
			}
			s.err = err
			return nil, err
		}
		if s.sh.residual == nil && s.sh.cols == nil {
			return b, nil
		}
		s.rows = s.rows[:0]
		for i := 0; i < b.Rows; i++ {
			keep := true
			for _, p := range s.sh.residual {
				if !p(b, i) {
					keep = false
					break
				}
			}
			if keep {
				s.rows = append(s.rows, i)
			}
		}
		if len(s.rows) == 0 {
			continue // a batch is never empty: read on
		}
		out := b.Select(s.rows, s.sh.cols)
		out.Resume = b.Resume

		return out, nil
	}
}

func (s *shaped) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true

	return s.src.Close()
}
