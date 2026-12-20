// SPDX-License-Identifier: Apache-2.0

package connectv2

import (
	"context"
	"errors"
	"fmt"
	"io"

	connect "github.com/xogtatech/artio-connect"
)

// Change is the consistency case of a Fixture: inserts and updates made to
// the source while every split of a read is open and part-read.
type Change struct {
	// Apply inserts rows into the fixture's source and updates rows already
	// in it — at least one of each, concurrently where the source allows —
	// and returns once they are committed. The suite calls it exactly once.
	Apply func(ctx context.Context) error

	// After is every row of a full read once Apply has returned, as
	// Fixture.Want is before it. It must differ from Want: a change a read
	// cannot see tests nothing.
	After []connect.Row

	// Config, when its Kind is set, opens the source for this case instead
	// of Fixture.Config — for example with a small server-side batch, so
	// that a split is mid-read at the source and not only in the platform.
	Config connect.Config
}

// change is the consistency case: a read whose splits are all open and
// part-read when the source changes.
//
//   - A connector that declares Snapshot is asked for one. Its plan names a
//     snapshot; the splits, finished after the change, give exactly the
//     fixture's Want; each split reopened after the change at the same
//     snapshot — from the start and from a resume token — gives what it gave
//     before; a plan pinned to that snapshot reads Want again; and a new
//     snapshot plan reads After.
//   - A connector that does not declare it is refused a snapshot by Prepare
//     before its Plan is called, and its plan identifies itself as
//     best_effort, with no snapshot named. Its rows during the change are
//     held only to the contract (valid batches, io.EOF), since best effort
//     promises nothing more.
//   - Either way, a full read after the change gives After, so the change
//     was one a read can see.
func (v *verifier) change(f Fixture) {
	v.t.Helper()
	c := f.Change
	label := f.Name + ": consistency under change"
	cfg := f.Config
	if c.Config.Kind != "" {
		cfg = c.Config
	}
	if c.Apply == nil {
		v.t.Errorf("%s: the fixture's Change has no Apply", label)
		return
	}
	want, after := rowKeys(f.Want), rowKeys(c.After)
	if sameMultiset(want, after) {
		v.t.Errorf("%s: Change.After is the same rows as Want; a change a read cannot see tests nothing", label)
		return
	}
	ctx := context.Background()
	req := ReadRequest{}
	if v.caps.Snapshot {
		req.Consistency = ConsistencySnapshot
	} else {
		v.refusesSnapshot(label, cfg)
	}
	p, ok := v.plan(ctx, label, cfg, req)
	if !ok {
		return
	}
	switch {
	case v.caps.Snapshot && (p.Consistency != ConsistencySnapshot || p.Snapshot == ""):
		v.t.Errorf("%s: asked for a snapshot, the plan is %q with snapshot %q", label, p.Consistency, p.Snapshot)
		return
	case !v.caps.Snapshot && (p.Consistency != "" && p.Consistency != ConsistencyBestEffort || p.Snapshot != ""):
		v.t.Errorf("%s: a connector without snapshot reads must plan best_effort, not %q with snapshot %q",
			label, p.Consistency, p.Snapshot)
		return
	}
	read := req
	read.Snapshot = p.Snapshot
	during, ok := v.readAcross(label, cfg, read, p, func() bool {
		if err := c.Apply(ctx); err != nil {
			v.t.Errorf("%s: Change.Apply: %v", label, err)
			return false
		}
		return true
	})
	if !ok {
		return
	}
	if v.caps.Snapshot {
		v.snapshotHeld(label, cfg, read, p, during, want)
	}
	// After the change, a new read sees it: the change was real.
	l := label + ": a new read after the change"
	if v.caps.Snapshot {
		np, ok := v.plan(ctx, l, cfg, ReadRequest{Consistency: ConsistencySnapshot})
		if !ok {
			return
		}
		if np.Snapshot == p.Snapshot {
			v.t.Errorf("%s: a new snapshot plan after the change names the old snapshot %q", l, p.Snapshot)
			return
		}
	}
	_, splits, ok := v.readRaw(l, cfg, ReadRequest{}, 4096)
	if !ok {
		return
	}
	got, ok := v.text(l, splits[0].schema, union(splits))
	if ok {
		v.sameRows(l, got, after)
	}
}

// refusesSnapshot checks that Prepare refuses a snapshot from a connector
// that does not declare one, without calling its Plan.
func (v *verifier) refusesSnapshot(label string, cfg connect.Config) {
	v.t.Helper()
	asked := false
	reg := v.reg
	if reg.Plan != nil {
		plan := reg.Plan
		reg.Plan = func(ctx context.Context, cfg connect.Config, req ReadRequest) (Plan, error) {
			asked = true
			return plan(ctx, cfg, req)
		}
	}
	_, err := Prepare(context.Background(), reg, cfg, ReadRequest{Consistency: ConsistencySnapshot})
	switch {
	case err == nil:
		v.t.Errorf("%s: Prepare gave a snapshot read from a connector that does not declare snapshot", label)
	case asked:
		v.t.Errorf("%s: Prepare asked the connector to plan a snapshot it does not declare", label)
	}
}

// snapshotHeld checks that a snapshot read gave the state before the change
// and gives it again, after the change, to a retry, a resume and a pinned
// plan.
func (v *verifier) snapshotHeld(label string, cfg connect.Config, read ReadRequest, p Plan, during []split, want []string) {
	v.t.Helper()
	got, ok := v.text(label, during[0].schema, union(during))
	if !ok {
		return
	}
	if len(p.Splits) == 1 {
		ok = v.sameOrdered(label+": the snapshot read, the source changing as it was read", got, want)
	} else {
		ok = v.sameRows(label+": the snapshot read, the source changing as it was read", got, want)
	}
	if !ok {
		return
	}
	for i, s := range p.Splits {
		l := fmt.Sprintf("%s: split %s read again at snapshot %q after the change", label, s.ID, p.Snapshot)
		again, ok := v.readSplit(l, cfg, OpenRequest{Read: read, Split: s}, 4096, p.Schema)
		if !ok {
			return
		}
		before, _ := v.text(l, during[i].schema, during[i].rows)
		now, _ := v.text(l, again.schema, again.rows)
		if !v.sameOrdered(l, now, before) {
			return
		}
		if len(during[i].tokens) == 0 {
			continue
		}
		tok := during[i].tokens[0]
		l = fmt.Sprintf("%s: split %s resumed after row %d at snapshot %q after the change",
			label, s.ID, tok.after, p.Snapshot)
		rest, ok := v.readSplit(l, cfg, OpenRequest{Read: read, Split: s, Resume: tok.value}, 4096, p.Schema)
		if !ok {
			return
		}
		now, _ = v.text(l, rest.schema, rest.rows)
		if !v.sameOrdered(l, now, before[tok.after:]) {
			return
		}
	}
	l := fmt.Sprintf("%s: a plan pinned to snapshot %q after the change", label, p.Snapshot)
	_, splits, ok := v.readRaw(l, cfg, ReadRequest{Consistency: ConsistencySnapshot, Snapshot: p.Snapshot}, 4096)
	if !ok {
		return
	}
	if got, ok := v.text(l, splits[0].schema, union(splits)); ok {
		v.sameRows(l, got, want)
	}
}

// readAcross opens every split of p, reads one row from each, runs between
// — with every split open and part-read — and then reads every split to
// the end. Each split's rows and resume tokens are returned.
func (v *verifier) readAcross(label string, cfg connect.Config, read ReadRequest, p Plan, between func() bool) ([]split, bool) {
	v.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make([]split, len(p.Splits))
	srcs := make([]Source, len(p.Splits))
	defer func() {
		for _, s := range srcs {
			if s != nil {
				_ = s.Close()
			}
		}
	}()
	next := func(i int, max int) (bool, bool) {
		l := fmt.Sprintf("%s, split %s", label, p.Splits[i].ID)
		b, err := srcs[i].NextBatch(max)
		if err == io.EOF {
			return true, true
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				v.t.Errorf("%s: NextBatch returned an error wrapping io.EOF (%v); return io.EOF itself", l, err)
			} else {
				v.t.Errorf("%s: NextBatch: %v", l, err)
			}
			return false, false
		}
		if err := CheckBatch(out[i].schema, b); err != nil {
			v.t.Errorf("%s: %v", l, err)
			return false, false
		}
		if b.Rows > max {
			v.t.Errorf("%s: NextBatch(%d) returned %d rows", l, max, b.Rows)
			return false, false
		}
		for r := 0; r < b.Rows; r++ {
			out[i].rows = append(out[i].rows, copyRow(b.Row(out[i].schema, r)))
		}
		if b.Resume != nil {
			out[i].tokens = append(out[i].tokens, token{after: len(out[i].rows), value: append([]byte(nil), b.Resume...)})
		}
		return false, true
	}
	ended := make([]bool, len(p.Splits))
	for i, s := range p.Splits {
		src, err := v.reg.Open(ctx, cfg, OpenRequest{Read: read.clone(), Split: s})
		if err != nil || src == nil {
			v.t.Errorf("%s, split %s: Open: %v", label, s.ID, err)
			return nil, false
		}
		srcs[i] = src
		out[i].schema = src.Schema()
		if err := out[i].schema.Check(); err != nil {
			v.t.Errorf("%s, split %s: %v", label, s.ID, err)
			return nil, false
		}
		var ok bool
		if ended[i], ok = next(i, 1); !ok {
			return nil, false
		}
	}
	if !between() {
		return nil, false
	}
	for i := range p.Splits {
		for !ended[i] && len(out[i].rows) <= drainLimit {
			var ok bool
			if ended[i], ok = next(i, 1); !ok {
				return nil, false
			}
		}
		if !ended[i] {
			v.t.Errorf("%s, split %s: more than %d rows without reaching io.EOF", label, p.Splits[i].ID, drainLimit)
			return nil, false
		}
	}

	return out, true
}

func rowKeys(rows []connect.Row) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = rowKey(r.Values, presentOrAll(r.Present, len(r.Values)))
	}

	return out
}

func sameMultiset(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	n := map[string]int{}
	for _, s := range a {
		n[s]++
	}
	for _, s := range b {
		n[s]--
		if n[s] < 0 {
			return false
		}
	}

	return true
}
