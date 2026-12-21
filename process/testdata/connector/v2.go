// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/connectv2"
	"github.com/xogtatech/artio-connect/connectv2/memory"
)

// The v2 kinds: the reference connector over a small typed table, the same
// broken in the ways only an executable can break, and a synthetic source
// for measuring protocol 2 against protocol 1.

var tableSchema = connectv2.Schema{Columns: []connectv2.Column{
	{Name: "id", Type: connectv2.Int64, NotNull: true},
	{Name: "name", Type: connectv2.String},
	{Name: "amount", Type: connectv2.Decimal(10, 2)},
	{Name: "big", Type: connectv2.Decimal(30, 3)},
	{Name: "score", Type: connectv2.Float64},
	{Name: "born", Type: connectv2.Date},
	{Name: "seen", Type: connectv2.TimestampTZ},
	{Name: "wall", Type: connectv2.Timestamp},
	{Name: "at", Type: connectv2.Time},
	{Name: "raw", Type: connectv2.Bytes},
	{Name: "ok", Type: connectv2.Bool},
}}

// TableText is the table as v1 text; the process tests hold the same copy.
var tableText = [][]*string{
	{ptr("1"), ptr("Ann"), ptr("1234.50"), ptr("12345678901234567890.123"), ptr("0.1"), ptr("1980-02-29"), ptr("2026-09-11T14:30:05+01:00"), ptr("2026-09-11T14:30:05.1234567"), ptr("14:30:05"), ptr("deadbeef"), ptr("true")},
	{ptr("2"), ptr(""), ptr("-0.99"), nil, ptr("NaN"), nil, ptr("2026-09-11T13:30:05Z"), nil, ptr("00:00:00"), ptr(""), ptr("false")},
	{ptr("3"), nil, nil, ptr("-0.001"), nil, ptr("1969-12-31"), nil, ptr("1900-01-01T00:00:00"), nil, nil, nil},
	{ptr("4"), ptr("line\nbreak \"quoted\""), ptr("0.00"), ptr("0.000"), ptr("-Infinity"), ptr("0001-01-01"), ptr("2025-01-01T00:00:00-05:30"), ptr("9999-12-31T23:59:59.999999999"), ptr("23:59:59.999999999"), ptr("00ff"), ptr("true")},
	{ptr("5"), ptr("Zoë"), ptr("99999999.99"), ptr("1.500"), ptr("1000000000000000000000"), ptr("9999-12-31"), ptr("2026-09-12T00:00:00.5+14:00"), ptr("2026-09-11T14:30:05"), ptr("12:00:00.5"), ptr("01"), ptr("false")},
}

func registerV2() {
	rows := make([][]connectv2.Value, len(tableText))
	for i, r := range tableText {
		rows[i] = make([]connectv2.Value, len(r))
		for c, txt := range r {
			if txt == nil {
				continue
			}
			v, err := connectv2.ParseText(*txt, tableSchema.Columns[c].Type)
			if err != nil {
				panic(fmt.Sprintf("row %d column %d: %v", i, c, err))
			}
			rows[i][c] = v
		}
	}
	tables := map[string]memory.Table{"t": {Schema: tableSchema, Rows: rows}, "empty": {Schema: tableSchema}}

	connectv2.Register(memory.New("test-v2-memory", tables))

	b := memory.New("test-v2-broken", tables)
	b.Describe = "the reference connector, broken as options.how says"
	plan, open := b.Plan, b.Open
	b.Plan = func(ctx context.Context, cfg connect.Config, req connectv2.ReadRequest) (connectv2.Plan, error) {
		cfg, _ = withoutHow(cfg)
		return plan(ctx, cfg, req)
	}
	b.Open = func(ctx context.Context, cfg connect.Config, req connectv2.OpenRequest) (connectv2.Source, error) {
		cfg, how := withoutHow(cfg)
		if how == "leak" {
			secret, _ := cfg.ResolveCredential(ctx)
			fmt.Fprintf(os.Stderr, "connecting with password %s\n", secret)
		}
		src, err := open(ctx, cfg, req)
		if err != nil {
			return nil, err
		}
		return &brokenV2{Source: src, how: how}, nil
	}
	connectv2.Register(b)

	// test-v2-tls reports its transport on every plan, as a connector to a
	// networked source does: verified unless options.tls_skip_verify.
	tls := memory.New("test-v2-tls", tables)
	tls.Describe = "the reference connector, reporting a transport as options.tls_skip_verify says"
	tlsPlan, tlsOpen := tls.Plan, tls.Open
	tls.Plan = func(ctx context.Context, cfg connect.Config, req connectv2.ReadRequest) (connectv2.Plan, error) {
		cfg, skip := without(cfg, "tls_skip_verify")
		p, err := tlsPlan(ctx, cfg, req)
		p.Transport = &connectv2.Transport{Value: connectv2.TransportTLSVerified}
		if skip == "true" {
			p.Transport = &connectv2.Transport{Value: connectv2.TransportTLSUnverified,
				Settings: []string{"options.tls_skip_verify"}, Note: "TLS without verifying the server's certificate"}
		}
		return p, err
	}
	tls.Open = func(ctx context.Context, cfg connect.Config, req connectv2.OpenRequest) (connectv2.Source, error) {
		cfg, _ = without(cfg, "tls_skip_verify")
		return tlsOpen(ctx, cfg, req)
	}
	connectv2.Register(tls)

	connectv2.Register(connectv2.Registration{
		Kind:     "test-v2-synthetic",
		Describe: "options.rows synthetic typed rows, for throughput",
		Open: func(ctx context.Context, cfg connect.Config, req connectv2.OpenRequest) (connectv2.Source, error) {
			n, err := strconv.Atoi(cfg.Options["rows"])
			if err != nil {
				return nil, fmt.Errorf("options.rows: %w", err)
			}
			return NewSynthetic2(ctx, n), nil
		},
	})
}

func withoutHow(cfg connect.Config) (connect.Config, string) { return without(cfg, "how") }

// without is cfg less option key, and that option's value.
func without(cfg connect.Config, key string) (connect.Config, string) {
	opts := map[string]string{}
	for k, v := range cfg.Options {
		opts[k] = v
	}
	val := opts[key]
	delete(opts, key)
	cfg.Options = opts

	return cfg, val
}

type brokenV2 struct {
	connectv2.Source
	how   string
	calls int
}

func (b *brokenV2) NextBatch(max int) (*connectv2.Batch, error) {
	b.calls++
	if b.calls == 2 {
		switch b.how {
		case "truncate":
			time.Sleep(150 * time.Millisecond)
			os.Exit(0) // a clean exit, and still not an end
		case "corrupt":
			_, _ = os.Stdout.Write([]byte{'B', 0, 0, 0, 3, 0xff, 0xff, 0xff})
		}
	}
	return b.Source.NextBatch(1) // a frame a row, so there is a second call
}

// Synthetic2 is the synthetic source of protocol 1's throughput test, typed:
// the same five columns, the same values and the same nulls.
type Synthetic2 struct {
	ctx    context.Context
	n, i   int
	batch  *connectv2.Batch
	schema connectv2.Schema
}

var syntheticSchema = connectv2.Schema{Columns: []connectv2.Column{
	{Name: "id", Type: connectv2.Int64, NotNull: true},
	{Name: "name", Type: connectv2.String, NotNull: true},
	{Name: "amount", Type: connectv2.Decimal(10, 2), NotNull: true},
	{Name: "created", Type: connectv2.TimestampTZ, NotNull: true},
	{Name: "note", Type: connectv2.String},
}}

// NewSynthetic2 returns a source of n rows.
func NewSynthetic2(ctx context.Context, n int) *Synthetic2 {
	return &Synthetic2{ctx: ctx, n: n, schema: syntheticSchema, batch: connectv2.NewBatch(syntheticSchema, 0)}
}

func (s *Synthetic2) Schema() connectv2.Schema { return s.schema }

var created = time.Date(2026, 9, 11, 14, 30, 5, 0, time.UTC)

func (s *Synthetic2) NextBatch(max int) (*connectv2.Batch, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if s.i >= s.n {
		return nil, io.EOF
	}
	b := s.batch
	b.Reset()
	id, name, amount, at, note := &b.Columns[0], &b.Columns[1], &b.Columns[2], &b.Columns[3], &b.Columns[4]
	if note.Valid == nil {
		note.Valid = []bool{}
	}
	for ; b.Rows < max && s.i < s.n; s.i++ {
		i := s.i
		id.Ints = append(id.Ints, int64(i))
		name.Strs = append(name.Strs, "customer "+strconv.Itoa(i%9973))
		amount.Ints = append(amount.Ints, int64(i%100000)*100+int64(10+i%90))
		at.Times = append(at.Times, created)
		if i%7 == 0 {
			note.Strs, note.Valid = append(note.Strs, ""), append(note.Valid, false)
		} else {
			note.Strs, note.Valid = append(note.Strs, "a note with \"quotes\" and a tab\there"), append(note.Valid, true)
		}
		b.Rows++
	}

	return b, nil
}

func (s *Synthetic2) Close() error { return nil }
