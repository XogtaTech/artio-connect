// SPDX-License-Identifier: Apache-2.0

// Package memory is the reference v2 connector: tables held in memory,
// read with every capability the contract has — projection, filter
// pushdown, partitions, resume tokens and a watermark — so that each can be
// seen working, and so the conformance suite has a connector to pass that
// exercises all of it.
//
// It is written only against the published contract, as a third party's
// connector would be. It does not register itself: New returns a
// Registration, and a program registers it under the kind it chooses.
//
//	connectv2.Register(memory.New("memory", map[string]memory.Table{"people": people}))
//
// Config.Location names the table. Options:
//
//	splits     how many splits a plan has at most (default 1); each is a
//	           contiguous run of rows
//	watermark  a column to report as the plan's watermark
//	password   when set, the credential must equal it — the shape of a
//	           database login, for testing what happens to a secret
//
// It applies every element of a filter except those containing an OR,
// which it reports unapplied for the platform to evaluate: a connector that
// pushes down part of a filter is the case worth demonstrating.
//
// A Store's tables can be replaced while they are read (Store.Put), and it
// declares snapshot reads: every Put makes a new version and keeps the old
// ones, a snapshot plan names the version it read ("v3"), and every split
// and resume of it reads that version whatever was put since. A read that
// does not ask for a snapshot opens each split at the version current then.
package memory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/connectv2"
)

// Table is one table: its schema and its rows, each a Value per column.
type Table struct {
	Schema connectv2.Schema
	Rows   [][]connectv2.Value
}

type table struct {
	schema connectv2.Schema
	all    *connectv2.Batch // every row, for compiled predicates to read
	rows   [][]connectv2.Value
}

// New returns a Registration of kind that reads tables by name. It panics
// on a table whose rows do not fit its schema, since that is a bug in the
// program calling it.
func New(kind string, tables map[string]Table) connectv2.Registration {
	return NewStore(kind, tables).Registration()
}

// Store is tables that can be replaced while they are read, each version
// kept so that a snapshot read of it can finish.
type Store struct {
	kind     string
	mu       sync.RWMutex
	versions []map[string]*table // versions[n] is every table as of version n
}

// NewStore holds tables as version 0. It panics as New does.
func NewStore(kind string, tables map[string]Table) *Store {
	ts := make(map[string]*table, len(tables))
	for name, t := range tables {
		ts[name] = build(name, t)
	}

	return &Store{kind: kind, versions: []map[string]*table{ts}}
}

func build(name string, t Table) *table {
	if err := t.Schema.Check(); err != nil {
		panic(fmt.Sprintf("memory: table %s: %v", name, err))
	}
	all := connectv2.NewBatch(t.Schema, len(t.Rows))
	for i, r := range t.Rows {
		if err := all.AppendRow(t.Schema, r); err != nil {
			panic(fmt.Sprintf("memory: table %s row %d: %v", name, i, err))
		}
	}

	return &table{schema: t.Schema, all: all, rows: t.Rows}
}

// Put replaces (or adds) the table name with t, as a new version; reads
// already planned at a snapshot go on reading the version they named. The
// Store keeps t's rows: the caller does not change them afterwards.
func (st *Store) Put(name string, t Table) {
	built := build(name, t)
	st.mu.Lock()
	defer st.mu.Unlock()
	cur := st.versions[len(st.versions)-1]
	next := make(map[string]*table, len(cur)+1)
	for k, v := range cur {
		next[k] = v
	}
	next[name] = built
	st.versions = append(st.versions, next)
}

// version is the tables as of version n, or the current ones for n < 0.
func (st *Store) version(n int) (map[string]*table, int, bool) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	if n < 0 {
		n = len(st.versions) - 1
	}
	if n >= len(st.versions) {
		return nil, 0, false
	}

	return st.versions[n], n, true
}

// Registration is the Store's connector.
func (st *Store) Registration() connectv2.Registration {
	c := &connector{kind: st.kind, store: st}

	return connectv2.Registration{
		Kind:     st.kind,
		Describe: "tables held in memory, with every v2 capability",
		Capabilities: connectv2.Capabilities{
			Projection: true, Filter: true, Partitions: true, Resume: true, Watermark: true, Snapshot: true,
		},
		Plan:   c.plan,
		Open:   c.open,
		Tables: c.listTables,
	}
}

type connector struct {
	kind  string
	store *Store
}

// snapshotID names version n; parseSnapshot reads it back.
func snapshotID(n int) string { return "v" + strconv.Itoa(n) }

func parseSnapshot(id string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimPrefix(id, "v"))
	if err != nil || n < 0 || id != snapshotID(n) {
		return 0, false
	}

	return n, true
}

// at is the version a request reads: its snapshot, or the current one.
func (c *connector) at(req connectv2.ReadRequest) (map[string]*table, int, error) {
	switch req.Consistency {
	case connectv2.ConsistencySnapshot:
		if req.Snapshot == "" {
			ts, n, _ := c.store.version(-1)
			return ts, n, nil
		}
		n, ok := parseSnapshot(req.Snapshot)
		if ok {
			if ts, n, ok := c.store.version(n); ok {
				return ts, n, nil
			}
		}
		return nil, 0, fmt.Errorf("memory: no snapshot %q", req.Snapshot)
	case "", connectv2.ConsistencyBestEffort:
		if req.Snapshot != "" {
			return nil, 0, errors.New("memory: a snapshot is named and no snapshot read asked for")
		}
		ts, n, _ := c.store.version(-1)
		return ts, n, nil
	}

	return nil, 0, fmt.Errorf("memory: consistency %q is not one this connector knows", req.Consistency)
}

type settings struct {
	t         *table
	splits    int
	watermark string
}

func (c *connector) settings(ctx context.Context, cfg connect.Config, tables map[string]*table) (settings, error) {
	if err := ctx.Err(); err != nil {
		return settings{}, err
	}
	s := settings{splits: 1}
	for k, v := range cfg.Options {
		switch k {
		case "splits":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return s, fmt.Errorf("memory: option splits must be a positive integer, not %q", v)
			}
			s.splits = n
		case "watermark":
			s.watermark = v
		case "password":
			got, err := cfg.ResolveCredential(ctx)
			if err != nil {
				return s, fmt.Errorf("memory: this table needs a credential: %w", err)
			}
			if got != v {
				return s, errors.New("memory: login failed for user tester")
			}
		default:
			return s, fmt.Errorf("memory: unknown option %q", k)
		}
	}
	t, ok := tables[cfg.Location]
	if !ok {
		return s, fmt.Errorf("memory: no table %q", cfg.Location)
	}
	s.t = t
	if s.watermark != "" && t.schema.Index(s.watermark) < 0 {
		return s, fmt.Errorf("memory: the watermark %q is not a column", s.watermark)
	}

	return s, nil
}

func (c *connector) listTables(ctx context.Context, cfg connect.Config, req connect.TablesRequest) ([]connect.Table, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tables, _, _ := c.store.version(-1)
	out := make([]connect.Table, 0, len(tables))
	for name := range tables {
		out = append(out, connect.Table{Name: name, Kind: connect.KindTable})
	}

	return out, nil
}

// applied is which filter elements this connector evaluates itself: those
// without an OR.
func applied(filter []connectv2.Expr) []bool {
	out := make([]bool, len(filter))
	for i, f := range filter {
		out[i] = !hasOr(f)
	}

	return out
}

func hasOr(e connectv2.Expr) bool {
	if e.Op == connectv2.OpOr {
		return true
	}
	for _, a := range e.Args {
		if hasOr(a) {
			return true
		}
	}

	return false
}

func (s settings) projected(cols []string) (connectv2.Schema, []int, error) {
	if cols == nil {
		idx := make([]int, len(s.t.schema.Columns))
		for i := range idx {
			idx[i] = i
		}
		return s.t.schema, idx, nil
	}
	out := connectv2.Schema{Columns: make([]connectv2.Column, len(cols))}
	idx := make([]int, len(cols))
	for i, name := range cols {
		j := s.t.schema.Index(name)
		if j < 0 {
			return out, nil, fmt.Errorf("memory: no column %q", name)
		}
		out.Columns[i], idx[i] = s.t.schema.Columns[j], j
	}

	return out, idx, nil
}

func (c *connector) plan(ctx context.Context, cfg connect.Config, req connectv2.ReadRequest) (connectv2.Plan, error) {
	tables, version, err := c.at(req)
	if err != nil {
		return connectv2.Plan{}, err
	}
	s, err := c.settings(ctx, cfg, tables)
	if err != nil {
		return connectv2.Plan{}, err
	}
	schema, _, err := s.projected(req.Columns)
	if err != nil {
		return connectv2.Plan{}, err
	}
	for _, f := range req.Filter {
		if err := f.Check(s.t.schema); err != nil {
			return connectv2.Plan{}, fmt.Errorf("memory: %w", err)
		}
	}
	n := s.splits
	if req.MaxSplits > 0 && n > req.MaxSplits {
		n = req.MaxSplits
	}
	if rows := len(s.t.rows); n > rows {
		n = max(rows, 1)
	}
	p := connectv2.Plan{Schema: schema, Applied: applied(req.Filter)}
	for k := 0; k < n; k++ {
		start, end := k*len(s.t.rows)/n, (k+1)*len(s.t.rows)/n
		p.Splits = append(p.Splits, connectv2.Split{
			ID:    fmt.Sprintf("rows-%d-%d", start, end),
			Token: []byte(fmt.Sprintf("%d:%d", start, end)),
		})
	}
	if s.watermark != "" && schema.Index(s.watermark) >= 0 {
		p.Watermark = s.watermark
	}
	p.Consistency = connectv2.ConsistencyBestEffort
	if req.Consistency == connectv2.ConsistencySnapshot {
		p.Consistency, p.Snapshot = connectv2.ConsistencySnapshot, snapshotID(version)
	}

	return p, nil
}

func (c *connector) open(ctx context.Context, cfg connect.Config, req connectv2.OpenRequest) (connectv2.Source, error) {
	if req.Read.Consistency == connectv2.ConsistencySnapshot && req.Read.Snapshot == "" {
		return nil, errors.New("memory: a snapshot read opened without the plan's snapshot")
	}
	tables, _, err := c.at(req.Read)
	if err != nil {
		return nil, err
	}
	s, err := c.settings(ctx, cfg, tables)
	if err != nil {
		return nil, err
	}
	schema, idx, err := s.projected(req.Read.Columns)
	if err != nil {
		return nil, err
	}
	var start, end int
	if _, err := fmt.Sscanf(string(req.Split.Token), "%d:%d", &start, &end); err != nil ||
		start < 0 || end < start ||
		!bytes.Equal(req.Split.Token, []byte(fmt.Sprintf("%d:%d", start, end))) {
		return nil, fmt.Errorf("memory: split token %q is not one this table's plan gave", req.Split.Token)
	}
	if end > len(s.t.rows) {
		if req.Read.Consistency == connectv2.ConsistencySnapshot {
			return nil, fmt.Errorf("memory: split token %q is not one this snapshot's plan gave", req.Split.Token)
		}
		// Best effort: the table has shrunk since the plan, and the split
		// reads what is there now.
		end = len(s.t.rows)
		start = min(start, end)
	}
	pos := start
	if req.Resume != nil {
		n, err := strconv.Atoi(string(req.Resume))
		if err != nil || n < start || n > end {
			return nil, fmt.Errorf("memory: resume token %q is not within split %s", req.Resume, req.Split.ID)
		}
		pos = n
	}
	src := &source{ctx: ctx, t: s.t, schema: schema, idx: idx, pos: pos, end: end,
		row: make([]connectv2.Value, len(idx))}
	for i, f := range req.Read.Filter {
		if !applied(req.Read.Filter)[i] {
			continue
		}
		p, err := connectv2.Compile(f, s.t.schema)
		if err != nil {
			return nil, fmt.Errorf("memory: %w", err)
		}
		src.preds = append(src.preds, p)
	}

	return src, nil
}

type source struct {
	ctx      context.Context
	t        *table
	schema   connectv2.Schema
	idx      []int
	preds    []connectv2.Predicate
	pos, end int
	batch    *connectv2.Batch
	row      []connectv2.Value
	err      error
	closed   bool
}

func (s *source) Schema() connectv2.Schema { return s.schema }

func (s *source) NextBatch(max int) (*connectv2.Batch, error) {
	switch {
	case s.closed:
		return nil, errors.New("memory: NextBatch after Close")
	case s.err != nil:
		return nil, s.err
	case s.ctx.Err() != nil:
		s.err = fmt.Errorf("memory: %w", s.ctx.Err())
		return nil, s.err
	}
	if s.batch == nil {
		s.batch = connectv2.NewBatch(s.schema, min(max, 1024))
	}
	b := s.batch
	b.Reset()
	for b.Rows < max && s.pos < s.end {
		i := s.pos
		s.pos++
		keep := true
		for _, p := range s.preds {
			if !p(s.t.all, i) {
				keep = false
				break
			}
		}
		if !keep {
			continue
		}
		for o, j := range s.idx {
			s.row[o] = s.t.rows[i][j]
		}
		if err := b.AppendRow(s.schema, s.row); err != nil {
			s.err = fmt.Errorf("memory: %w", err)
			return nil, s.err
		}
	}
	if b.Rows == 0 {
		return nil, io.EOF
	}
	b.Resume = strconv.AppendInt(b.Resume[:0], int64(s.pos), 10)

	return b, nil
}

func (s *source) Close() error {
	s.closed = true
	return nil
}
