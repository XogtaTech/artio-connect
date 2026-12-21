// SPDX-License-Identifier: Apache-2.0

package connectv2

import (
	"context"
	"errors"
	"fmt"
	"io"

	connect "github.com/xogtatech/artio-connect"
)

// FromV1 presents a v1 connector as a v2 one, so that a v2 platform reads
// every connector a build has. It declares no capabilities and has no Plan:
// the platform projects and filters (Prepare does it). Every column is
// KindString and nullable, its values exactly the v1 text — an absent field
// a null, an empty one "" — because a v1 connector says nothing about types
// and a guess would be the inference the v1 contract refuses to make.
//
// Batches are filled by calling the v1 Next up to max times, so a v1 source
// that waits between rows holds a batch back until it is full; a platform
// reading a slow v1 source asks for small batches.
func FromV1(r connect.Registration) Registration {
	return Registration{
		Kind:     r.Kind,
		Describe: r.Describe,
		Open: func(ctx context.Context, cfg connect.Config, req OpenRequest) (Source, error) {
			if req.Resume != nil {
				return nil, fmt.Errorf("connector %s is a v1 connector and cannot resume", r.Kind)
			}
			src, err := r.Open(ctx, cfg)
			if err != nil {
				return nil, err
			}
			if src == nil {
				return nil, fmt.Errorf("connector %s: Open returned neither a Source nor an error", r.Kind)
			}
			cols := src.Columns()
			s := Schema{Columns: make([]Column, len(cols))}
			for i, c := range cols {
				s.Columns[i] = Column{Name: c, Type: String}
			}
			return &fromV1{src: src, schema: s, batch: NewBatch(s, 0)}, nil
		},
		Tables: r.Tables,
		Keys:   r.Keys,
	}
}

type fromV1 struct {
	src    connect.Source
	schema Schema
	batch  *Batch
	eof    bool // the v1 source has said io.EOF after rows this adapter has returned
	closed bool
}

func (a *fromV1) Schema() Schema { return a.schema }

func (a *fromV1) NextBatch(max int) (*Batch, error) {
	if a.closed {
		return nil, errors.New("NextBatch after Close")
	}
	if a.eof {
		return nil, io.EOF
	}
	if max < 1 {
		max = 1
	}
	b := a.batch
	b.Reset()
	for b.Rows < max {
		values, present, err := a.src.Next()
		if err == io.EOF && b.Rows > 0 {
			a.eof = true
			return b, nil
		}
		if err != nil {
			return nil, err // the v1 source keeps it: its errors and its end are final
		}
		if len(values) != len(a.schema.Columns) || len(present) != len(a.schema.Columns) {
			return nil, fmt.Errorf("a row of %d values and %d present flags for %d columns",
				len(values), len(present), len(a.schema.Columns))
		}
		for i := range values {
			v := &b.Columns[i]
			if !present[i] {
				if v.Valid == nil {
					v.Valid = make([]bool, b.Rows, b.Rows+16)
					for j := range v.Valid {
						v.Valid[j] = true
					}
				}
				v.Valid = append(v.Valid, false)
				v.Strs = append(v.Strs, "")
				continue
			}
			if v.Valid != nil {
				v.Valid = append(v.Valid, true)
			}
			v.Strs = append(v.Strs, values[i])
		}
		b.Rows++
	}

	return b, nil
}

func (a *fromV1) Close() error {
	if a.closed {
		return nil
	}
	a.closed = true

	return a.src.Close()
}

// ToV1 presents a v2 connector as a v1 one: every split, in the order the
// Plan gives them, as one stream of text rows in the v1 canonical forms
// (FormatText). Register uses it, so a v1 platform reads a v2 connector
// without knowing it is one.
func ToV1(r Registration) connect.Registration {
	return connect.Registration{
		Kind:     r.Kind,
		Describe: r.Describe,
		Open: func(ctx context.Context, cfg connect.Config) (connect.Source, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			plan, err := planOf(ctx, r, cfg, ReadRequest{})
			if err != nil {
				return nil, err
			}
			a := &toV1{ctx: ctx, reg: r, cfg: cfg, splits: plan.Splits}
			if err := a.openNext(); err != nil {
				return nil, err
			}
			a.schema = a.src.Schema()
			if err := a.schema.Check(); err != nil {
				_ = a.src.Close()
				return nil, fmt.Errorf("connector %s: %w", r.Kind, err)
			}
			a.cols = a.schema.Names()
			a.values = make([]string, len(a.cols))
			a.present = make([]bool, len(a.cols))
			return a, nil
		},
		Tables: r.Tables,
		Keys:   r.Keys,
	}
}

type toV1 struct {
	ctx    context.Context
	reg    Registration
	cfg    connect.Config
	splits []Split
	next   int // the next split to open
	src    Source

	schema  Schema
	cols    []string
	batch   *Batch
	at      int
	values  []string
	present []bool
	err     error
	closed  bool
}

func (a *toV1) openNext() error {
	split := a.splits[a.next]
	a.next++
	src, err := a.reg.Open(a.ctx, a.cfg, OpenRequest{Split: split})
	if err != nil {
		return err
	}
	if src == nil {
		return fmt.Errorf("connector %s: Open returned neither a Source nor an error", a.reg.Kind)
	}
	a.src = src

	return nil
}

func (a *toV1) Columns() []string { return a.cols }

func (a *toV1) Next() ([]string, []bool, error) {
	if a.closed {
		return nil, nil, errors.New("Next after Close")
	}
	if a.err != nil {
		return nil, nil, a.err
	}
	if err := a.ctx.Err(); err != nil {
		// Checked before every row, not only before reading a batch: the
		// rest of a batch read before the cancellation is still buffered
		// here, and handing it out would be a cancelled read carrying on.
		a.err = err
		return nil, nil, err
	}
	for a.batch == nil || a.at >= a.batch.Rows {
		b, err := a.src.NextBatch(1024)
		if err == io.EOF && a.next < len(a.splits) {
			err = a.src.Close()
			a.src = nil
			if err == nil {
				err = a.ctx.Err()
			}
			if err == nil {
				err = a.openNext()
			}
			if err == nil && !a.src.Schema().Equal(a.schema) {
				err = fmt.Errorf("connector %s: split %s has a different schema from the first",
					a.reg.Kind, a.splits[a.next-1].ID)
			}
			if err != nil {
				a.err = err
				return nil, nil, err
			}
			continue
		}
		if err != nil {
			if err != io.EOF && errors.Is(err, io.EOF) {
				err = fmt.Errorf("an error wrapping io.EOF is not the end: %w", err)
			}
			a.err = err
			return nil, nil, err
		}
		if err := CheckBatch(a.schema, b); err != nil {
			a.err = fmt.Errorf("connector %s: %w", a.reg.Kind, err)
			return nil, nil, a.err
		}
		a.batch, a.at = b, 0
	}
	for c, col := range a.schema.Columns {
		v := a.batch.Value(col.Type, c, a.at)
		if v.IsNull() {
			a.values[c], a.present[c] = "", false
			continue
		}
		s, err := FormatText(v, col.Type)
		if err != nil {
			a.err = fmt.Errorf("connector %s: column %q: %w", a.reg.Kind, col.Name, err)
			return nil, nil, a.err
		}
		a.values[c], a.present[c] = s, true
	}
	a.at++

	return a.values, a.present, nil
}

func (a *toV1) Close() error {
	if a.closed {
		return nil
	}
	a.closed = true
	if a.src == nil {
		return nil
	}

	return a.src.Close()
}

// planOf is r.Plan, or the plan a connector without one has: one split,
// nothing applied, the schema learned by reading. The answer is checked
// against the capabilities r declares.
func planOf(ctx context.Context, r Registration, cfg connect.Config, req ReadRequest) (Plan, error) {
	if err := checkRequest(r.Capabilities, r.Kind, req); err != nil {
		return Plan{}, err
	}
	if r.Plan == nil {
		return Plan{Splits: []Split{{ID: "all"}}, Applied: make([]bool, len(req.Filter)),
			Consistency: ConsistencyBestEffort}, nil
	}
	p, err := r.Plan(ctx, cfg, req.clone())
	if err != nil {
		return Plan{}, err
	}
	if err := CheckPlan(r.Capabilities, req, p); err != nil {
		return Plan{}, fmt.Errorf("connector %s: %w", r.Kind, err)
	}
	if p.Consistency == "" {
		p.Consistency = ConsistencyBestEffort
	}

	return p, nil
}

// CheckPlan holds a Plan to the request it answers and the capabilities its
// connector declared. Prepare runs it on every plan; the conformance suite
// runs it too, and goes further.
func CheckPlan(c Capabilities, req ReadRequest, p Plan) error {
	if len(p.Splits) == 0 {
		return errors.New("the plan has no splits; an empty read is one split that ends at once")
	}
	if len(p.Splits) > 1 && !c.Partitions {
		return fmt.Errorf("the plan has %d splits and the connector does not declare partitions", len(p.Splits))
	}
	if req.MaxSplits > 0 && len(p.Splits) > req.MaxSplits {
		return fmt.Errorf("the plan has %d splits; the request allowed %d", len(p.Splits), req.MaxSplits)
	}
	ids := make(map[string]bool, len(p.Splits))
	for _, s := range p.Splits {
		if s.ID == "" || ids[s.ID] {
			return fmt.Errorf("split ID %q is empty or repeated", s.ID)
		}
		ids[s.ID] = true
	}
	if len(p.Applied) != len(req.Filter) {
		return fmt.Errorf("Applied has %d entries for a filter of %d", len(p.Applied), len(req.Filter))
	}
	for i, a := range p.Applied {
		if a && !c.Filter {
			return fmt.Errorf("the plan applies %s and the connector does not declare filter", req.Filter[i])
		}
	}
	if p.Watermark != "" && !c.Watermark {
		return errors.New("the plan names a watermark and the connector does not declare watermark")
	}
	if err := checkConsistency(c, req, p); err != nil {
		return err
	}
	if err := checkTransport(p.Transport); err != nil {
		return err
	}
	if !p.Schema.Known() {
		return nil
	}
	if err := p.Schema.Check(); err != nil {
		return err
	}
	if p.Watermark != "" && p.Schema.Index(p.Watermark) < 0 {
		return fmt.Errorf("the watermark %q is not a column of the plan's schema", p.Watermark)
	}

	return checkProjection(c, req, p.Schema.Names())
}

// checkRequest refuses a request no connector could answer as asked, and a
// snapshot from a connector that does not declare it — before the connector
// is asked, so that a read that must be coherent is never started as one
// that is not.
func checkRequest(c Capabilities, kind string, req ReadRequest) error {
	switch req.Consistency {
	case "", ConsistencyBestEffort:
		if req.Snapshot != "" {
			return errors.New("the request pins a snapshot and does not ask for a snapshot read")
		}
	case ConsistencySnapshot:
		if !c.Snapshot {
			return fmt.Errorf("the read requires a snapshot (one point-in-time state across every "+
				"split and resume) and connector %s does not declare snapshot reads", kind)
		}
	default:
		return fmt.Errorf("the request asks for consistency %q; it is %q or %q", req.Consistency,
			ConsistencySnapshot, ConsistencyBestEffort)
	}

	return nil
}

// checkConsistency holds a plan's consistency to the request and the
// declaration: a snapshot exactly when one was asked for, named, and the
// pinned one when one was pinned.
func checkConsistency(c Capabilities, req ReadRequest, p Plan) error {
	switch p.Consistency {
	case "", ConsistencyBestEffort:
		if req.Consistency == ConsistencySnapshot {
			return errors.New("the request requires a snapshot read and the plan is best_effort; " +
				"a connector that cannot give one fails Plan")
		}
		if p.Snapshot != "" {
			return errors.New("the plan names a snapshot and is not a snapshot read")
		}
	case ConsistencySnapshot:
		switch {
		case !c.Snapshot:
			return errors.New("the plan is a snapshot read and the connector does not declare snapshot")
		case req.Consistency != ConsistencySnapshot:
			return errors.New("the plan is a snapshot read the request did not ask for; a connector " +
				"gives one only when asked")
		case p.Snapshot == "":
			return errors.New("the plan is a snapshot read and does not name its snapshot")
		case req.Snapshot != "" && p.Snapshot != req.Snapshot:
			return fmt.Errorf("the request pinned snapshot %q and the plan reads %q", req.Snapshot, p.Snapshot)
		}
	default:
		return fmt.Errorf("the plan's consistency %q is neither %q nor %q", p.Consistency,
			ConsistencySnapshot, ConsistencyBestEffort)
	}

	return nil
}

// checkProjection holds the columns a connector returned to its Projection
// claim: exactly those requested when it projects and some were requested.
// A connector that does not declare it is not checked here — Prepare cannot
// know every column — but the conformance suite checks it returned them all.
func checkProjection(c Capabilities, req ReadRequest, got []string) error {
	if !c.Projection || req.Columns == nil {
		return nil
	}
	if !equalStrings(got, req.Columns) {
		return fmt.Errorf("the connector projects, was asked for %q and returned %q", req.Columns, got)
	}

	return nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}
