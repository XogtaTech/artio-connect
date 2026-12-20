// SPDX-License-Identifier: Apache-2.0

package connectv2_test

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	connect "github.com/xogtatech/artio-connect"
	v2 "github.com/xogtatech/artio-connect/connectv2"
	"github.com/xogtatech/artio-connect/connectv2/memory"
)

// changing is a memory store holding people, and the fixture whose Change
// updates row 2 and inserts row 8 from two goroutines at once.
func changing(t testing.TB, opts map[string]string) (*memory.Store, v2.Fixture) {
	t.Helper()
	st := memory.NewStore("memory", map[string]memory.Table{"people": {Schema: peopleSchema, Rows: peopleRows(t)}})
	before := peopleRows(t)
	updated, _ := v2.ParseText("updated", v2.String)
	inserted := append([]v2.Value(nil), before[0]...)
	inserted[0] = v2.Int64Value(8)
	after := wantRows()
	row2 := after[1]
	row2.Values = append([]string(nil), row2.Values...)
	row2.Present = append([]bool(nil), row2.Present...)
	row2.Values[1], row2.Present[1] = "updated", true
	after[1] = row2
	row8 := after[0]
	row8.Values = append([]string{"8"}, row8.Values[1:]...)
	after = append(after, row8)

	var mu sync.Mutex
	rows := append([][]v2.Value(nil), before...)
	apply := func(ctx context.Context) error {
		var wg sync.WaitGroup
		for _, change := range []func(){
			func() { r := append([]v2.Value(nil), rows[1]...); r[1] = updated; rows[1] = r },
			func() { rows = append(rows, inserted) },
		} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				mu.Lock()
				defer mu.Unlock()
				change()
				st.Put("people", memory.Table{Schema: peopleSchema, Rows: append([][]v2.Value(nil), rows...)})
			}()
		}
		wg.Wait()
		return nil
	}

	return st, v2.Fixture{
		Name:   "people, changing",
		Config: connect.Config{Kind: "memory", Location: "people", Options: opts},
		Schema: peopleSchema,
		Want:   wantRows(),
		Change: &v2.Change{Apply: apply, After: after},
	}
}

// A snapshot connector passes the consistency case: the read under change
// gives the state before it, and so does every retry, resume and pinned
// plan after it.
func TestSnapshotConnectorPassesConsistencyCase(t *testing.T) {
	for _, opts := range []map[string]string{nil, {"splits": "3"}} {
		t.Run(fmt.Sprint(opts), func(t *testing.T) {
			st, f := changing(t, opts)
			v2.Verify(t, st.Registration(), []v2.Fixture{f})
		})
	}
}

// A connector without snapshot reads passes too, by saying what it is.
func TestBestEffortConnectorPassesByIdentifyingItself(t *testing.T) {
	st, f := changing(t, map[string]string{"splits": "3"})
	reg := st.Registration()
	reg.Capabilities.Snapshot = false
	plan := reg.Plan
	reg.Plan = func(ctx context.Context, cfg connect.Config, req v2.ReadRequest) (v2.Plan, error) {
		if req.Consistency == v2.ConsistencySnapshot {
			t.Error("Plan was asked for a snapshot the connector does not declare")
		}
		return plan(ctx, cfg, req)
	}
	v2.Verify(t, reg, []v2.Fixture{f})
}

// TestSuiteCatchesInconsistentReads: a connector broken in one way about
// consistency fails the suite, for that reason.
func TestSuiteCatchesInconsistentReads(t *testing.T) {
	cases := []struct {
		name  string
		caps  func(*v2.Capabilities)
		plan  func(req v2.ReadRequest, p *v2.Plan)
		open  func(req *v2.OpenRequest)
		fix   func(f *v2.Fixture)
		want  string
		split string
	}{
		{
			name: "names a snapshot and reads the current state",
			open: func(req *v2.OpenRequest) { req.Read.Consistency, req.Read.Snapshot = "", "" },
			want: "read again at snapshot",
		},
		{
			name: "names a snapshot and reads the current state, several splits",
			open: func(req *v2.OpenRequest) { req.Read.Consistency, req.Read.Snapshot = "", "" },
			want: "read again at snapshot", split: "3",
		},
		{
			name: "ignores the pinned snapshot",
			plan: func(req v2.ReadRequest, p *v2.Plan) {
				if req.Snapshot != "" {
					p.Snapshot = "v99"
				}
			},
			want: "the request pinned snapshot",
		},
		{
			name: "declares snapshot and plans best effort when asked for one",
			plan: func(req v2.ReadRequest, p *v2.Plan) {
				p.Consistency, p.Snapshot = v2.ConsistencyBestEffort, ""
			},
			want: "requires a snapshot read and the plan is best_effort",
		},
		{
			name: "a snapshot plan that names no snapshot",
			plan: func(req v2.ReadRequest, p *v2.Plan) {
				if p.Consistency == v2.ConsistencySnapshot {
					p.Snapshot = ""
				}
			},
			want: "does not name its snapshot",
		},
		{
			name: "a snapshot nobody asked for",
			plan: func(req v2.ReadRequest, p *v2.Plan) {
				p.Consistency, p.Snapshot = v2.ConsistencySnapshot, "v0"
			},
			want: "the request did not ask for",
		},
		{
			name: "a best effort connector that calls its plans snapshots",
			caps: func(c *v2.Capabilities) { c.Snapshot = false },
			plan: func(req v2.ReadRequest, p *v2.Plan) {
				p.Consistency, p.Snapshot = v2.ConsistencySnapshot, "v0"
			},
			want: "does not declare snapshot",
		},
		{
			name: "a best effort plan that names a snapshot",
			caps: func(c *v2.Capabilities) { c.Snapshot = false },
			plan: func(req v2.ReadRequest, p *v2.Plan) { p.Snapshot = "v0" },
			want: "names a snapshot and is not a snapshot read",
		},
		{
			name: "a change a read cannot see",
			fix:  func(f *v2.Fixture) { f.Change.After = f.Want },
			want: "tests nothing",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var opts map[string]string
			if c.split != "" {
				opts = map[string]string{"splits": c.split}
			}
			st, f := changing(t, opts)
			if c.fix != nil {
				c.fix(&f)
			}
			reg := st.Registration()
			if c.caps != nil {
				c.caps(&reg.Capabilities)
			}
			plan, open := reg.Plan, reg.Open
			reg.Plan = func(ctx context.Context, cfg connect.Config, req v2.ReadRequest) (v2.Plan, error) {
				if req.Consistency == v2.ConsistencySnapshot && !reg.Capabilities.Snapshot {
					req.Consistency = "" // the store underneath would give one
				}
				p, err := plan(ctx, cfg, req)
				if err == nil && c.plan != nil {
					c.plan(req, &p)
				}
				return p, err
			}
			reg.Open = func(ctx context.Context, cfg connect.Config, req v2.OpenRequest) (v2.Source, error) {
				if c.open != nil {
					c.open(&req)
				}
				return open(ctx, cfg, req)
			}
			r := &recorder{}
			r.run(func() { v2.Verify(r, reg, []v2.Fixture{f}) })
			if !strings.Contains(r.all(), c.want) {
				t.Errorf("the suite did not say %q; it said:\n%s", c.want, r.all())
			}
		})
	}
}

// Prepare refuses a snapshot from a connector that does not declare one
// without asking it, and fills in the consistency a platform records.
func TestPrepareAndConsistency(t *testing.T) {
	ctx := context.Background()
	st := memory.NewStore("memory", map[string]memory.Table{"people": {Schema: peopleSchema, Rows: peopleRows(t)}})
	cfg := connect.Config{Kind: "memory", Location: "people"}

	reg := st.Registration()
	reg.Capabilities.Snapshot = false
	planned := false
	plan := reg.Plan
	reg.Plan = func(ctx context.Context, cfg connect.Config, req v2.ReadRequest) (v2.Plan, error) {
		planned = true
		return plan(ctx, cfg, req)
	}
	if _, err := v2.Prepare(ctx, reg, cfg, v2.ReadRequest{Consistency: v2.ConsistencySnapshot}); err == nil ||
		!strings.Contains(err.Error(), "does not declare snapshot reads") || planned {
		t.Fatalf("a snapshot from a best effort connector: err %v, planned %v", err, planned)
	}
	for _, req := range []v2.ReadRequest{
		{Consistency: "serializable"},
		{Snapshot: "v0"},
	} {
		if _, err := v2.Prepare(ctx, st.Registration(), cfg, req); err == nil {
			t.Errorf("Prepare accepted %+v", req)
		}
	}

	r, err := v2.Prepare(ctx, st.Registration(), cfg, v2.ReadRequest{})
	if err != nil || r.Plan.Consistency != v2.ConsistencyBestEffort || r.Plan.Snapshot != "" {
		t.Fatalf("a read that asks nothing: %v, %q %q", err, r.Plan.Consistency, r.Plan.Snapshot)
	}
	r, err = v2.Prepare(ctx, st.Registration(), cfg, v2.ReadRequest{Consistency: v2.ConsistencySnapshot})
	if err != nil || r.Plan.Consistency != v2.ConsistencySnapshot || r.Plan.Snapshot != "v0" {
		t.Fatalf("a snapshot read: %v, %q %q", err, r.Plan.Consistency, r.Plan.Snapshot)
	}
	// Changed after planning, the read still sees the planned state:
	// Read.Open gives the plan's snapshot to every split.
	st.Put("people", memory.Table{Schema: peopleSchema})
	src, err := r.Open(ctx, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	n := 0
	for {
		b, err := src.NextBatch(100)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		n += b.Rows
	}
	if n != len(peopleText) {
		t.Errorf("the snapshot read gave %d rows after the table was emptied, want %d", n, len(peopleText))
	}
	// A v1 connector, adapted, is best effort and refuses a snapshot.
	v1 := v2.FromV1(connect.Registration{Kind: "lines", Describe: "lines", Open: openLines})
	if _, err := v2.Prepare(ctx, v1, connect.Config{Kind: "lines", Location: "a\nb"},
		v2.ReadRequest{Consistency: v2.ConsistencySnapshot}); err == nil {
		t.Error("an adapted v1 connector gave a snapshot")
	}
	if r, err := v2.Prepare(ctx, v1, connect.Config{Kind: "lines", Location: "a\nb"}, v2.ReadRequest{}); err != nil ||
		r.Plan.Consistency != v2.ConsistencyBestEffort {
		t.Errorf("an adapted v1 connector: %v", err)
	}
}
