// SPDX-License-Identifier: Apache-2.0

package connectv2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	connect "github.com/xogtatech/artio-connect"
)

// Fixture is one case the v2 suite runs: a source the connector can open,
// and every row a full read of it produces.
type Fixture struct {
	// Name appears in failure messages.
	Name string

	// Config opens the fixture, as for connect.Fixture.
	Config connect.Config

	// Schema, when it has columns, is the schema a full read must report,
	// types and nullability included. Empty skips the check — but a fixture
	// without it says nothing about whether the types are right.
	Schema Schema

	// Want is every row of a full read, each value in its v1 canonical text
	// form (FormatText) and in the order of the full schema's columns;
	// Present as connect.Row has it, false for a null. When the plan has one
	// split the order is checked too. At most 100,000 rows.
	Want []connect.Row

	// Filters are filters to check pushdown with, beyond the ones the suite
	// derives from the data itself. Each is one ReadRequest.Filter.
	Filters [][]Expr

	// Change, when set, is the consistency case: the source is changed
	// while a read of it is under way (see Change). It changes the source,
	// so it runs once, after every other case.
	Change *Change
}

const drainLimit = 100_000

// patience is how long the suite waits for a connector to notice a
// cancelled context, as in package connect.
var patience = 5 * time.Second

// Verify runs the v2 conformance suite against a connector, through its
// registration. It holds every capability the connector declares to its
// rules and every capability it does not declare to staying unused, by
// comparing what the connector does with what the platform would do on its
// own. For each fixture:
//
//   - A full read — every split, read at the same time — produces the
//     fixture's rows (in order, when there is one split) and its Schema when
//     given. Every batch is valid for the schema (CheckBatch), no larger than
//     asked for, and carries no resume token unless Resume is declared.
//     Every Plan passes CheckPlan: one split unless Partitions is declared,
//     at most MaxSplits, unique IDs, nothing applied unless Filter is.
//   - Reading in batches of one row and of three gives the same rows.
//   - Projection: asked for a subset of columns, a connector that declares
//     it returns exactly those, in that order; one that does not returns all
//     of them. Either way, through Prepare the rows are the full read's,
//     projected.
//   - Filter: for each filter the suite derives from the data (comparisons,
//     IN, null tests, AND and OR, over the first columns) and each fixture
//     Filter, every element the Plan reports applied holds for every row the
//     connector returns, and through Prepare the rows are exactly the full
//     read's rows that satisfy the whole filter — so a filter applied too
//     loosely and one applied too strictly both fail.
//   - Partitions: the splits' rows together are the full read's, none twice;
//     asked for MaxSplits 1, one split.
//   - Resume: a connector that declares it gives tokens, and reopening a
//     split at any token produces exactly the rows after it, in order — no
//     gap, no repeat.
//   - Watermark: the column exists, is never null and is not a bool, and
//     an incremental read above a middle value gives exactly the rows above
//     it.
//   - Consistency: every plan is best_effort unless a snapshot was asked
//     for, a snapshot only from a connector that declares it, named, and
//     the pinned one when one was pinned (CheckPlan). With a fixture's
//     Change, the source is changed while every split is open and
//     part-read: a snapshot read gives the state before the change, and
//     gives it again to a retry, a resume and a pinned plan after it; a
//     connector without snapshot reads is refused one before it is asked,
//     and plans best_effort. See Change.
//   - The lifecycle connect.Verify checks, for batches: io.EOF unwrapped and
//     final, Close safe twice and after the end, NextBatch after Close an
//     error other than io.EOF, no sentinel secret in any error from Plan,
//     Open, NextBatch or Close, and no panic with a nil Credential.
//
// And with the first fixture: two full reads at once (run with -race), Plan
// and Open on a cancelled context return within five seconds, and
// cancelling a read makes NextBatch fail within five seconds and keep
// failing.
func Verify(t connect.TB, reg Registration, fixtures []Fixture) {
	t.Helper()
	if err := check(reg); err != nil {
		t.Fatal("connectv2: " + err.Error())
	}
	if len(fixtures) == 0 {
		t.Fatal("connectv2: Verify needs at least one fixture; a suite with nothing to run passes and proves nothing")
	}
	v := &verifier{t: t, reg: reg, caps: reg.Capabilities}
	for _, f := range fixtures {
		if len(f.Want) > drainLimit {
			t.Fatalf("%s: a fixture may hold at most %d rows", f.Name, drainLimit)
		}
		v.fixture(f)
	}
	f := fixtures[0]
	v.concurrentReads(f)
	v.cancelledBeforeOpen(f)
	v.cancelledWhileReading(f)
	for _, f := range fixtures {
		if f.Change != nil {
			v.change(f)
		}
	}
}

// VerifyRegistration looks kind up through Lookup — so a v1 connector,
// adapted, is checked too — and runs Verify against it.
func VerifyRegistration(t connect.TB, kind string, fixtures ...Fixture) {
	t.Helper()
	r, err := Lookup(kind)
	if err != nil {
		t.Fatalf("%v; is the connector's package imported by this test?", err)
	}
	Verify(t, r, fixtures)
}

type verifier struct {
	t    connect.TB
	reg  Registration
	caps Capabilities
}

// full is a fixture's full read, the reference everything else is compared
// with.
type full struct {
	name   string
	cfg    connect.Config
	schema Schema
	rows   [][]Value
	splits int
}

func (v *verifier) fixture(f Fixture) {
	v.t.Helper()
	ref, ok := v.fullRead(f)
	if !ok {
		return
	}
	v.batchSizes(ref)
	v.projections(ref)
	v.filters(ref, f.Filters)
	v.partitions(ref)
	v.resume(ref)
	v.watermark(ref)
	v.eofIsSticky(ref)
	v.closeTwice(ref)
	v.nextAfterClose(ref)
	v.secretStaysSecret(ref)
	v.nilCredential(ref)
}

// plan is the connector's plan, held to CheckPlan.
func (v *verifier) plan(ctx context.Context, label string, cfg connect.Config, req ReadRequest) (Plan, bool) {
	v.t.Helper()
	if v.reg.Plan == nil {
		p, _ := planOf(ctx, v.reg, cfg, req)
		return p, true
	}
	p, err := v.reg.Plan(ctx, cfg, req.clone())
	if err != nil {
		v.t.Errorf("%s: Plan: %v", label, err)
		return p, false
	}
	if err := CheckPlan(v.caps, req, p); err != nil {
		v.t.Errorf("%s: %v", label, err)
		return p, false
	}

	return p, true
}

// split is what one split's raw read produced.
type split struct {
	schema Schema
	rows   [][]Value
	tokens []token
}

type token struct {
	after int // rows read before this token's position
	value []byte
}

// readSplit opens one split directly — no Prepare — and drains it, holding
// every batch to the contract. Safe to call from several goroutines.
func (v *verifier) readSplit(label string, cfg connect.Config, req OpenRequest, max int, want Schema) (split, bool) {
	var out split
	req.Read = req.Read.clone()
	src, err := v.reg.Open(context.Background(), cfg, req)
	if err != nil {
		v.t.Errorf("%s: Open: %v", label, err)
		return out, false
	}
	if src == nil {
		v.t.Errorf("%s: Open returned neither a Source nor an error", label)
		return out, false
	}
	defer func() {
		if err := src.Close(); err != nil {
			v.t.Errorf("%s: Close: %v", label, err)
		}
	}()
	out.schema = src.Schema()
	if err := out.schema.Check(); err != nil {
		v.t.Errorf("%s: %v", label, err)
		return out, false
	}
	if want.Known() && !out.schema.Equal(want) {
		v.t.Errorf("%s: the source's schema %s is not the plan's %s", label, show(out.schema), show(want))
		return out, false
	}
	for len(out.rows) <= drainLimit {
		b, err := src.NextBatch(max)
		if err == io.EOF {
			return out, true
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				v.t.Errorf("%s: NextBatch returned an error wrapping io.EOF (%v); return io.EOF itself", label, err)
			} else {
				v.t.Errorf("%s: NextBatch: %v", label, err)
			}
			return out, false
		}
		if err := CheckBatch(out.schema, b); err != nil {
			v.t.Errorf("%s: batch after row %d: %v", label, len(out.rows), err)
			return out, false
		}
		if b.Rows > max {
			v.t.Errorf("%s: NextBatch(%d) returned %d rows; a batch is at most what was asked for", label, max, b.Rows)
			return out, false
		}
		for i := 0; i < b.Rows; i++ {
			out.rows = append(out.rows, copyRow(b.Row(out.schema, i)))
		}
		if b.Resume != nil {
			if !v.caps.Resume {
				v.t.Errorf("%s: a batch carries a resume token and the connector does not declare resume", label)
				return out, false
			}
			out.tokens = append(out.tokens, token{after: len(out.rows), value: append([]byte(nil), b.Resume...)})
		}
	}
	v.t.Errorf("%s: more than %d rows without reaching io.EOF", label, drainLimit)

	return out, false
}

func copyRow(r []Value) []Value {
	for i := range r {
		if r[i].Bytes != nil {
			r[i].Bytes = append([]byte(nil), r[i].Bytes...)
		}
	}

	return r
}

// readRaw plans req and reads every split directly, at the same time.
func (v *verifier) readRaw(label string, cfg connect.Config, req ReadRequest, max int) (Plan, []split, bool) {
	p, ok := v.plan(context.Background(), label, cfg, req)
	if !ok {
		return p, nil, false
	}
	out := make([]split, len(p.Splits))
	oks := make([]bool, len(p.Splits))
	var wg sync.WaitGroup
	for i, s := range p.Splits {
		wg.Add(1)
		go func(i int, s Split) {
			defer wg.Done()
			out[i], oks[i] = v.readSplit(fmt.Sprintf("%s, split %s", label, s.ID), cfg,
				OpenRequest{Read: req, Split: s}, max, p.Schema)
		}(i, s)
	}
	wg.Wait()
	for i, ok := range oks {
		if !ok {
			return p, nil, false
		}
		if !out[i].schema.Equal(out[0].schema) {
			v.t.Errorf("%s: split %s has schema %s and split %s has %s; every split has the same",
				label, p.Splits[i].ID, show(out[i].schema), p.Splits[0].ID, show(out[0].schema))
			return p, nil, false
		}
	}

	return p, out, true
}

func union(splits []split) [][]Value {
	var out [][]Value
	for _, s := range splits {
		out = append(out, s.rows...)
	}

	return out
}

// readPrepared reads req through Prepare, as a platform does, split by split.
func (v *verifier) readPrepared(label string, cfg connect.Config, req ReadRequest) (Schema, [][]Value, bool) {
	ctx := context.Background()
	r, err := Prepare(ctx, v.reg, cfg, req)
	if err != nil {
		v.t.Errorf("%s: %v", label, err)
		return Schema{}, nil, false
	}
	var schema Schema
	var rows [][]Value
	for i := range r.Plan.Splits {
		src, err := r.Open(ctx, i, nil)
		if err != nil {
			v.t.Errorf("%s: %v", label, err)
			return schema, nil, false
		}
		schema = src.Schema()
		for len(rows) <= drainLimit {
			b, err := src.NextBatch(256)
			if err == io.EOF {
				break
			}
			if err != nil {
				_ = src.Close()
				v.t.Errorf("%s: %v", label, err)
				return schema, nil, false
			}
			for j := 0; j < b.Rows; j++ {
				rows = append(rows, copyRow(b.Row(schema, j)))
			}
		}
		_ = src.Close()
	}

	return schema, rows, true
}

func (v *verifier) fullRead(f Fixture) (full, bool) {
	v.t.Helper()
	p, splits, ok := v.readRaw(f.Name+": full read", f.Config, ReadRequest{}, 4096)
	if !ok {
		return full{}, false
	}
	ref := full{name: f.Name, cfg: f.Config, schema: splits[0].schema, rows: union(splits), splits: len(p.Splits)}
	if f.Schema.Known() && !ref.schema.Equal(f.Schema) {
		v.t.Errorf("%s: the schema is %s, the fixture expects %s", f.Name, show(ref.schema), show(f.Schema))
	}
	got, ok := v.text(f.Name, ref.schema, ref.rows)
	if !ok {
		return ref, false
	}
	want := make([]string, len(f.Want))
	for i, r := range f.Want {
		want[i] = rowKey(r.Values, presentOrAll(r.Present, len(r.Values)))
	}
	if ref.splits == 1 {
		v.sameOrdered(f.Name+": full read", got, want)
	} else {
		v.sameRows(f.Name+": full read", got, want)
	}

	return ref, true
}

func presentOrAll(p []bool, n int) []bool {
	if len(p) > 0 {
		return p
	}
	all := make([]bool, n)
	for i := range all {
		all[i] = true
	}

	return all
}

// text renders rows in their v1 forms, one key a row, for comparing with
// a fixture and with each other.
func (v *verifier) text(label string, s Schema, rows [][]Value) ([]string, bool) {
	out := make([]string, len(rows))
	values := make([]string, len(s.Columns))
	present := make([]bool, len(s.Columns))
	for i, r := range rows {
		for c, col := range s.Columns {
			if r[c].IsNull() {
				values[c], present[c] = "", false
				continue
			}
			txt, err := FormatText(r[c], col.Type)
			if err != nil {
				v.t.Errorf("%s: row %d column %q: %v", label, i, col.Name, err)
				return nil, false
			}
			values[c], present[c] = txt, true
		}
		out[i] = rowKey(values, present)
	}

	return out, true
}

func rowKey(values []string, present []bool) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, val := range values {
		if i > 0 {
			b.WriteByte(',')
		}
		if i < len(present) && !present[i] {
			b.WriteString("null")
			continue
		}
		fmt.Fprintf(&b, "%q", val)
	}
	b.WriteByte(']')

	return b.String()
}

func (v *verifier) sameOrdered(label string, got, want []string) bool {
	v.t.Helper()
	for i := 0; i < len(got) && i < len(want); i++ {
		if got[i] != want[i] {
			v.t.Errorf("%s: row %d is %s, want %s", label, i, got[i], want[i])
			return false
		}
	}
	if len(got) != len(want) {
		v.t.Errorf("%s: %d rows, want %d", label, len(got), len(want))
		return false
	}

	return true
}

// sameRows compares as multisets, naming a row that is missing or extra.
func (v *verifier) sameRows(label string, got, want []string) bool {
	v.t.Helper()
	count := map[string]int{}
	for _, w := range want {
		count[w]++
	}
	for _, g := range got {
		count[g]--
	}
	keys := make([]string, 0, len(count))
	for k := range count {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch n := count[k]; {
		case n > 0:
			v.t.Errorf("%s: %d rows, want %d; missing %s", label, len(got), len(want), k)
			return false
		case n < 0:
			v.t.Errorf("%s: %d rows, want %d; %s appears %d more time(s) than it should", label, len(got), len(want), k, -n)
			return false
		}
	}

	return true
}

func (v *verifier) batchSizes(ref full) {
	v.t.Helper()
	want, _ := v.text(ref.name, ref.schema, ref.rows)
	for _, max := range []int{1, 3} {
		label := fmt.Sprintf("%s: reading in batches of at most %d", ref.name, max)
		_, splits, ok := v.readRaw(label, ref.cfg, ReadRequest{}, max)
		if !ok {
			continue
		}
		got, ok := v.text(label, ref.schema, union(splits))
		if !ok {
			continue
		}
		if ref.splits == 1 {
			v.sameOrdered(label, got, want)
		} else {
			v.sameRows(label, got, want)
		}
	}
}

// project is what the platform makes of the full read for a request.
func project(ref full, cols []string, filter []Expr) (Schema, [][]Value) {
	idx := make([]int, 0, len(ref.schema.Columns))
	if cols == nil {
		for i := range ref.schema.Columns {
			idx = append(idx, i)
		}
	} else {
		for _, c := range cols {
			idx = append(idx, ref.schema.Index(c))
		}
	}
	s := Schema{Columns: make([]Column, len(idx))}
	for i, j := range idx {
		s.Columns[i] = ref.schema.Columns[j]
	}
	var preds []Predicate
	for _, f := range filter {
		p, err := Compile(f, ref.schema)
		if err != nil {
			panic(err) // the suite built it from this schema
		}
		preds = append(preds, p)
	}
	all := NewBatch(ref.schema, len(ref.rows))
	for _, r := range ref.rows {
		if err := all.AppendRow(ref.schema, r); err != nil {
			panic(err) // it came out of a checked batch
		}
	}
	var rows [][]Value
	for i, r := range ref.rows {
		keep := true
		for _, p := range preds {
			keep = keep && p(all, i)
		}
		if !keep {
			continue
		}
		out := make([]Value, len(idx))
		for o, j := range idx {
			out[o] = r[j]
		}
		rows = append(rows, out)
	}

	return s, rows
}

func (v *verifier) projections(ref full) {
	v.t.Helper()
	names := ref.schema.Names()
	sets := [][]string{{names[len(names)-1]}}
	if len(names) > 1 {
		rev := make([]string, len(names))
		for i, n := range names {
			rev[len(names)-1-i] = n
		}
		sets = append(sets, rev)
	}
	if len(names) > 2 {
		sets = append(sets, []string{names[0], names[len(names)-1]})
	}
	for _, cols := range sets {
		label := fmt.Sprintf("%s: projecting %q", ref.name, cols)
		req := ReadRequest{Columns: cols}
		_, splits, ok := v.readRaw(label, ref.cfg, req, 4096)
		if !ok {
			continue
		}
		got := splits[0].schema.Names()
		switch {
		case v.caps.Projection && !equalStrings(got, cols):
			v.t.Errorf("%s: the connector declares projection and returned columns %q", label, got)
			continue
		case !v.caps.Projection && !equalStrings(got, names):
			v.t.Errorf("%s: the connector does not declare projection and returned columns %q, not all of %q",
				label, got, names)
			continue
		}
		wantSchema, wantRows := project(ref, cols, nil)
		v.compareShaped(label, ref, wantSchema, wantRows, req)
	}
}

// compareShaped reads req through Prepare and compares with what the
// platform computed from the full read.
func (v *verifier) compareShaped(label string, ref full, wantSchema Schema, wantRows [][]Value, req ReadRequest) {
	v.t.Helper()
	schema, rows, ok := v.readPrepared(label+", through Prepare", ref.cfg, req)
	if !ok {
		return
	}
	if !schema.Equal(wantSchema) && len(rows) > 0 {
		v.t.Errorf("%s: through Prepare the schema is %s, want %s", label, show(schema), show(wantSchema))
		return
	}
	got, ok1 := v.text(label, wantSchema, rows)
	want, ok2 := v.text(label, wantSchema, wantRows)
	if ok1 && ok2 {
		v.sameRows(label, got, want)
	}
}

func (v *verifier) filters(ref full, extra [][]Expr) {
	v.t.Helper()
	for _, filter := range append(deriveFilters(ref), extra...) {
		label := fmt.Sprintf("%s: filter %s", ref.name, showFilter(filter))
		bad := false
		for _, f := range filter {
			if err := f.Check(ref.schema); err != nil {
				v.t.Errorf("%s: the fixture's filter does not fit the schema: %v", label, err)
				bad = true
			}
		}
		if bad {
			continue
		}
		req := ReadRequest{Filter: filter}
		p, splits, ok := v.readRaw(label, ref.cfg, req, 4096)
		if !ok {
			continue
		}
		raw := union(splits)
		schema := splits[0].schema
		for i, f := range filter {
			if !p.Applied[i] {
				continue
			}
			pred, err := Compile(f, schema)
			if err != nil {
				v.t.Errorf("%s: the connector applied %s but returned columns it cannot be evaluated on: %v", label, f, err)
				continue
			}
			b := NewBatch(schema, len(raw))
			for _, r := range raw {
				_ = b.AppendRow(schema, r)
			}
			for j := 0; j < b.Rows; j++ {
				if !pred(b, j) {
					keys, _ := v.text(label, schema, raw[j:j+1])
					v.t.Errorf("%s: the plan reports %s applied and the connector returned %s, which "+
						"does not satisfy it", label, f, strings.Join(keys, ""))
					break
				}
			}
		}
		wantSchema, wantRows := project(ref, nil, filter)
		v.compareShaped(label, ref, wantSchema, wantRows, req)
	}
}

// deriveFilters builds filters from the data, so that a connector is tested
// on predicates that select something.
func deriveFilters(ref full) [][]Expr {
	type pick struct {
		col    string
		v1, v2 Value
	}
	var picks []pick
	for c, col := range ref.schema.Columns {
		if len(picks) == 4 {
			break
		}
		var p pick
		p.col = col.Name
		for _, r := range ref.rows {
			val := literal(r[c])
			if val.IsNull() {
				continue
			}
			if p.v1.IsNull() {
				p.v1 = val
			} else if c2, ok := compareValues(val, p.v1); ok && c2 != 0 {
				p.v2 = val
				break
			}
		}
		if !p.v1.IsNull() {
			picks = append(picks, p)
		}
	}
	var out [][]Expr
	for _, p := range picks {
		in := []Value{p.v1}
		if !p.v2.IsNull() {
			in = append(in, p.v2)
		}
		out = append(out,
			[]Expr{Eq(p.col, p.v1)}, []Expr{Ne(p.col, p.v1)},
			[]Expr{Lt(p.col, p.v1)}, []Expr{Ge(p.col, p.v1)},
			[]Expr{In(p.col, in...)},
			[]Expr{IsNull(p.col)}, []Expr{IsNotNull(p.col)})
	}
	if len(picks) >= 2 {
		a, b := picks[0], picks[1]
		out = append(out,
			[]Expr{Gt(a.col, a.v1), IsNotNull(b.col)},
			[]Expr{Or(Eq(a.col, a.v1), IsNull(b.col))},
			[]Expr{And(Le(a.col, a.v1), Or(Eq(b.col, b.v1), IsNull(b.col)))})
	}

	return out
}

// literal turns a value read from a batch into one usable as a literal: a
// decimal with the fewest digits. A NaN is no use as a literal and is null.
func literal(v Value) Value {
	switch {
	case v.Kind == KindDecimal && strings.Contains(v.Str, "."):
		v.Str = strings.TrimRight(strings.TrimRight(v.Str, "0"), ".")
		if v.Str == "-0" {
			v.Str = "0"
		}
	case v.Kind == KindFloat64 && math.IsNaN(v.Float):
		return Value{}
	}

	return v
}

func showFilter(f []Expr) string {
	parts := make([]string, len(f))
	for i, e := range f {
		parts[i] = e.String()
	}

	return "[" + strings.Join(parts, "; ") + "]"
}

func show(s Schema) string {
	parts := make([]string, len(s.Columns))
	for i, c := range s.Columns {
		parts[i] = c.Name + " " + c.Type.String()
		if c.NotNull {
			parts[i] += " not null"
		}
	}

	return "(" + strings.Join(parts, ", ") + ")"
}

func (v *verifier) partitions(ref full) {
	v.t.Helper()
	label := ref.name + ": asked for at most one split"
	p, ok := v.plan(context.Background(), label, ref.cfg, ReadRequest{MaxSplits: 1})
	if ok && len(p.Splits) != 1 {
		v.t.Errorf("%s: the plan has %d splits", label, len(p.Splits))
	}
	// The union of the splits being the read is the full read's own check:
	// it read every split and compared with the fixture as a multiset.
}

func (v *verifier) resume(ref full) {
	v.t.Helper()
	if !v.caps.Resume {
		return
	}
	p, ok := v.plan(context.Background(), ref.name+": resume", ref.cfg, ReadRequest{})
	if !ok {
		return
	}
	tokens := 0
	for i, s := range p.Splits {
		if i == 4 {
			break
		}
		label := fmt.Sprintf("%s: resume, split %s", ref.name, s.ID)
		whole, ok := v.readSplit(label, ref.cfg, OpenRequest{Split: s}, 1, p.Schema)
		if !ok {
			return
		}
		tokens += len(whole.tokens)
		all, _ := v.text(label, whole.schema, whole.rows)
		for k, tok := range sample(whole.tokens, 8) {
			l := fmt.Sprintf("%s, from token %d (after row %d)", label, k, tok.after)
			rest, ok := v.readSplit(l, ref.cfg, OpenRequest{Split: s, Resume: tok.value}, 4096, p.Schema)
			if !ok {
				return
			}
			got, _ := v.text(l, rest.schema, rest.rows)
			if !v.sameOrdered(l+": the rows after the token", got, all[tok.after:]) {
				return
			}
		}
	}
	if tokens == 0 && len(ref.rows) > 0 {
		v.t.Errorf("%s: the connector declares resume and gave no resume token in a read of %d rows",
			ref.name, len(ref.rows))
	}
}

func sample(ts []token, n int) []token {
	if len(ts) <= n {
		return ts
	}
	out := make([]token, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, ts[i*(len(ts)-1)/(n-1)])
	}

	return out
}

func (v *verifier) watermark(ref full) {
	v.t.Helper()
	p, ok := v.plan(context.Background(), ref.name+": watermark", ref.cfg, ReadRequest{})
	if !ok || p.Watermark == "" {
		return
	}
	label := fmt.Sprintf("%s: watermark %q", ref.name, p.Watermark)
	c := ref.schema.Index(p.Watermark)
	if c < 0 {
		v.t.Errorf("%s: not a column", label)
		return
	}
	if k := ref.schema.Columns[c].Type.Kind; k == KindBool {
		v.t.Errorf("%s: a bool column cannot be a watermark", label)
		return
	}
	var vals []Value
	for i, r := range ref.rows {
		if r[c].IsNull() {
			v.t.Errorf("%s: row %d is null; a row with no watermark is never read incrementally", label, i)
			return
		}
		vals = append(vals, literal(r[c]))
	}
	if len(vals) == 0 {
		return
	}
	sort.SliceStable(vals, func(i, j int) bool { c, _ := compareValues(vals[i], vals[j]); return c < 0 })
	mid := vals[len(vals)/2]
	if mid.IsNull() {
		return
	}
	filter := []Expr{Gt(p.Watermark, mid)}
	wantSchema, wantRows := project(ref, nil, filter)
	v.compareShaped(label+" above "+mid.String(), ref, wantSchema, wantRows, ReadRequest{Filter: filter})
}

// firstSplit opens the first split of a plain read, for the lifecycle checks.
func (v *verifier) firstSplit(ctx context.Context, label string, cfg connect.Config) (Source, bool) {
	v.t.Helper()
	p, ok := v.plan(ctx, label, cfg, ReadRequest{})
	if !ok {
		return nil, false
	}
	src, err := v.reg.Open(ctx, cfg, OpenRequest{Split: p.Splits[0]})
	if err != nil || src == nil {
		v.t.Errorf("%s: Open: %v", label, err)
		return nil, false
	}

	return src, true
}

func drain(src Source) (ended bool, err error) {
	for i := 0; i < drainLimit+1; i++ {
		if _, err := src.NextBatch(4096); err != nil {
			return true, err
		}
	}

	return false, nil
}

func (v *verifier) eofIsSticky(ref full) {
	v.t.Helper()
	src, ok := v.firstSplit(context.Background(), ref.name, ref.cfg)
	if !ok {
		return
	}
	defer src.Close()
	if _, err := drain(src); err != io.EOF {
		v.t.Errorf("%s: draining the first split ended with %v rather than io.EOF itself", ref.name, err)
		return
	}
	for i := 0; i < 3; i++ {
		if _, err := src.NextBatch(1); err != io.EOF {
			v.t.Errorf("%s: NextBatch returned %v after io.EOF; the end is final", ref.name, err)
			return
		}
	}
	if err := src.Close(); err != nil {
		v.t.Errorf("%s: Close after io.EOF: %v", ref.name, err)
	}
}

func (v *verifier) closeTwice(ref full) {
	v.t.Helper()
	src, ok := v.firstSplit(context.Background(), ref.name, ref.cfg)
	if !ok {
		return
	}
	if err := src.Close(); err != nil {
		v.t.Errorf("%s: first Close: %v", ref.name, err)
	}
	if err := src.Close(); err != nil {
		v.t.Errorf("%s: second Close returned %v; Close must be safe to call twice", ref.name, err)
	}
}

func (v *verifier) nextAfterClose(ref full) {
	v.t.Helper()
	src, ok := v.firstSplit(context.Background(), ref.name, ref.cfg)
	if !ok {
		return
	}
	_ = src.Close()
	err, panicked := guardedNext(src)
	switch {
	case panicked != nil:
		v.t.Errorf("%s: NextBatch after Close panicked: %v; return an error", ref.name, panicked)
	case err == nil:
		v.t.Errorf("%s: NextBatch after Close returned a batch; it must return an error", ref.name)
	case errors.Is(err, io.EOF):
		v.t.Errorf("%s: NextBatch after Close returned %v; return an error other than io.EOF", ref.name, err)
	}
}

func guardedNext(src Source) (err error, panicked any) {
	defer func() { panicked = recover() }()
	_, err = src.NextBatch(1)

	return err, nil
}

// sentinel is package connect's: a secret with the characters URL escaping
// changes.
const sentinel = "Sentinel p@ss/w+rd%:9f3a"

func sentinelCredential(context.Context) (string, error) { return sentinel, nil }

func leaksSentinel(err error) bool {
	userinfo := strings.TrimPrefix(url.UserPassword("", sentinel).String(), ":")
	userinfo = strings.TrimSuffix(userinfo, "@")
	for _, form := range []string{sentinel, url.QueryEscape(sentinel), url.PathEscape(sentinel), userinfo} {
		if strings.Contains(err.Error(), form) {
			return true
		}
	}

	return false
}

func (v *verifier) secretStaysSecret(ref full) {
	v.t.Helper()
	cfg := ref.cfg
	cfg.Credential = sentinelCredential
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var errs []error
	var splits []Split
	if v.reg.Plan != nil {
		p, err := v.reg.Plan(ctx, cfg, ReadRequest{})
		if err != nil {
			errs = append(errs, err)
		}
		splits = p.Splits
	} else {
		splits = []Split{{ID: "all"}}
	}
	if len(splits) == 0 {
		// Planning failed, as it should with the wrong secret; open with the
		// real plan's first split, so Open's errors are checked too.
		if p, err := v.reg.Plan(ctx, ref.cfg, ReadRequest{}); err == nil {
			splits = p.Splits
		}
	}
	if len(splits) > 0 {
		src, err := v.reg.Open(ctx, cfg, OpenRequest{Split: splits[0]})
		if err != nil {
			errs = append(errs, err)
		}
		if src != nil {
			if _, err := drain(src); err != nil && err != io.EOF {
				errs = append(errs, err)
			}
			if err := src.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for _, err := range errs {
		if leaksSentinel(err) {
			v.t.Errorf("%s: the credential came back in an error: %v. Scrub it, in its URL-escaped forms too",
				ref.name, err)
		}
	}
}

func (v *verifier) nilCredential(ref full) {
	v.t.Helper()
	cfg := ref.cfg
	cfg.Credential = nil
	panicked := func(f func()) (p any) {
		defer func() { p = recover() }()
		f()
		return nil
	}
	split := Split{ID: "all"}
	if v.reg.Plan != nil {
		if p := panicked(func() {
			if pl, err := v.reg.Plan(context.Background(), cfg, ReadRequest{}); err == nil && len(pl.Splits) > 0 {
				split = pl.Splits[0]
			}
		}); p != nil {
			v.t.Errorf("%s: Plan panicked with a nil Credential: %v", ref.name, p)
			return
		}
		if pl, err := v.reg.Plan(context.Background(), ref.cfg, ReadRequest{}); err == nil && len(pl.Splits) > 0 {
			split = pl.Splits[0]
		}
	}
	var src Source
	if p := panicked(func() { src, _ = v.reg.Open(context.Background(), cfg, OpenRequest{Split: split}) }); p != nil {
		v.t.Errorf("%s: Open panicked with a nil Credential: %v; a nil Credential means ErrNoCredential", ref.name, p)
		return
	}
	if src != nil {
		if _, p := guardedNext(src); p != nil {
			v.t.Errorf("%s: NextBatch panicked with a nil Credential: %v", ref.name, p)
		}
		_ = src.Close()
	}
}

func (v *verifier) concurrentReads(f Fixture) {
	v.t.Helper()
	var wg sync.WaitGroup
	got := make([][]string, 2)
	for i := range got {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, splits, ok := v.readRaw(f.Name+": two reads at once", f.Config, ReadRequest{}, 7)
			if ok {
				got[i], _ = v.text(f.Name, splits[0].schema, union(splits))
			}
		}(i)
	}
	wg.Wait()
	want := make([]string, len(f.Want))
	for i, r := range f.Want {
		want[i] = rowKey(r.Values, presentOrAll(r.Present, len(r.Values)))
	}
	for _, g := range got {
		if g != nil && !v.sameRows(f.Name+": one of two reads at once (do they share a buffer?)", g, want) {
			return
		}
	}
}

func cancelled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	return ctx
}

func returnsWithin(f func()) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
		return true
	case <-time.After(patience):
		return false
	}
}

func (v *verifier) cancelledBeforeOpen(f Fixture) {
	v.t.Helper()
	split := Split{ID: "all"}
	if v.reg.Plan != nil {
		if !returnsWithin(func() { _, _ = v.reg.Plan(cancelled(), f.Config, ReadRequest{}) }) {
			v.t.Errorf("%s: Plan did not return within %v on a cancelled context", f.Name, patience)
			return
		}
		p, ok := v.plan(context.Background(), f.Name, f.Config, ReadRequest{})
		if !ok {
			return
		}
		split = p.Splits[0]
	}
	var src Source
	if !returnsWithin(func() { src, _ = v.reg.Open(cancelled(), f.Config, OpenRequest{Split: split}) }) {
		v.t.Errorf("%s: Open did not return within %v on a cancelled context", f.Name, patience)
		return
	}
	if src == nil {
		return
	}
	var err error
	if !returnsWithin(func() { _, err = src.NextBatch(1) }) {
		v.t.Errorf("%s: NextBatch did not return within %v on a cancelled context", f.Name, patience)
		return
	}
	defer src.Close()
	if err == nil || errors.Is(err, io.EOF) {
		v.t.Errorf("%s: opened on a cancelled context, NextBatch returned %v; it must return an error "+
			"other than io.EOF", f.Name, err)
	}
}

func (v *verifier) cancelledWhileReading(f Fixture) {
	v.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src, ok := v.firstSplit(ctx, f.Name, f.Config)
	if !ok {
		return
	}
	cancel()
	for i := 0; i < 3; i++ {
		var err error
		if !returnsWithin(func() { _, err = src.NextBatch(1) }) {
			v.t.Errorf("%s: NextBatch did not return within %v of the context being cancelled", f.Name, patience)
			return
		}
		if err == nil || errors.Is(err, io.EOF) {
			v.t.Errorf("%s: after the context was cancelled, NextBatch call %d returned %v; it must return "+
				"an error other than io.EOF, and keep returning one", f.Name, i+1, err)
			break
		}
	}
	if !returnsWithin(func() { _ = src.Close() }) {
		v.t.Errorf("%s: Close did not return within %v after a cancelled read", f.Name, patience)
	}
}
