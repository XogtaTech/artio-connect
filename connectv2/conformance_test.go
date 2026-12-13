// SPDX-License-Identifier: Apache-2.0

package connectv2_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	connect "github.com/xogtatech/artio-connect"
	v2 "github.com/xogtatech/artio-connect/connectv2"
	"github.com/xogtatech/artio-connect/connectv2/memory"
)

// recorder stands in for *testing.T so the suite's own strength can be
// measured, as in package connect's tests.
type recorder struct {
	mu   sync.Mutex
	msgs []string
}

type abort struct{}

func (r *recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}
func (r *recorder) Fatalf(format string, args ...any) { r.Errorf(format, args...); panic(abort{}) }
func (r *recorder) Fatal(args ...any)                 { r.Errorf("%s", fmt.Sprint(args...)); panic(abort{}) }

func (r *recorder) run(f func()) {
	defer func() {
		if p := recover(); p != nil {
			if _, ok := p.(abort); !ok {
				panic(p)
			}
		}
	}()
	f()
}

func (r *recorder) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.msgs, "\n")
}

var peopleSchema = v2.Schema{Columns: []v2.Column{
	{Name: "id", Type: v2.Int64, NotNull: true},
	{Name: "name", Type: v2.String},
	{Name: "amount", Type: v2.Decimal(10, 2)},
	{Name: "score", Type: v2.Float64},
	{Name: "born", Type: v2.Date},
	{Name: "seen", Type: v2.TimestampTZ, NotNull: true},
	{Name: "wall", Type: v2.Timestamp},
	{Name: "raw", Type: v2.Bytes},
	{Name: "ok", Type: v2.Bool},
	{Name: "at", Type: v2.Time},
	{Name: "big", Type: v2.Decimal(30, 4)},
}}

// peopleText is the table as v1 text, nil for null: the fixture's Want and
// the source of the table's typed rows.
var peopleText = [][]*string{
	{s("1"), s("Ann"), s("1234.50"), s("0.1"), s("1980-02-29"), s("2026-09-11T14:30:05+01:00"), s("2026-09-11T14:30:05.1234567"), s("deadbeef"), s("true"), s("14:30:05"), s("12345678901234567890.1234")},
	{s("2"), s(""), s("-0.99"), s("NaN"), nil, s("2026-09-11T13:30:05Z"), nil, s(""), s("false"), s("00:00:00"), s("-0.0001")},
	{s("3"), nil, nil, nil, s("1969-12-31"), s("2025-01-01T00:00:00-05:30"), s("1900-01-01T00:00:00"), nil, nil, nil, nil},
	{s("4"), s("Ann"), s("0.00"), s("-Infinity"), s("2000-01-01"), s("2026-09-11T14:30:05.5Z"), s("2026-09-11T14:30:05"), s("00"), s("true"), s("23:59:59.999999999"), s("0.0000")},
	{s("5"), s("Zoë"), s("99999999.99"), s("1000000000000000000000"), s("0001-01-01"), s("2026-09-12T00:00:00Z"), s("9999-12-31T23:59:59.999999999"), s("ff"), s("false"), s("12:00:00.5"), s("1.0000")},
	{s("6"), s("bob"), s("-1234.50"), s("2.5"), s("9999-12-31"), s("2026-09-10T23:59:59+14:00"), nil, s("0102"), nil, s("01:02:03"), s("2.5000")},
	{s("7"), s("a\tb\nc"), s("1234.50"), s("0"), s("2026-09-11"), s("2026-09-11T14:30:05+01:00"), s("2026-09-11T14:30:05.1234567"), s("deadbeef"), s("true"), s("14:30:05"), s("12345678901234567890.1234")},
}

func s(v string) *string { return &v }

func peopleRows(t testing.TB) [][]v2.Value {
	t.Helper()
	out := make([][]v2.Value, len(peopleText))
	for i, r := range peopleText {
		out[i] = make([]v2.Value, len(r))
		for c, txt := range r {
			if txt == nil {
				continue
			}
			v, err := v2.ParseText(*txt, peopleSchema.Columns[c].Type)
			if err != nil {
				t.Fatalf("row %d column %d: %v", i, c, err)
			}
			out[i][c] = v
		}
	}
	return out
}

func wantRows() []connect.Row {
	out := make([]connect.Row, len(peopleText))
	for i, r := range peopleText {
		out[i].Values = make([]string, len(r))
		out[i].Present = make([]bool, len(r))
		for c, txt := range r {
			if txt != nil {
				out[i].Values[c], out[i].Present[c] = *txt, true
			}
		}
	}
	return out
}

func newMemory(t testing.TB, kind string) v2.Registration {
	t.Helper()
	return memory.New(kind, map[string]memory.Table{
		"people": {Schema: peopleSchema, Rows: peopleRows(t)},
		"empty":  {Schema: peopleSchema},
	})
}

func fixtures(opts map[string]string) []v2.Fixture {
	return []v2.Fixture{
		{
			Name:   "people",
			Config: connect.Config{Kind: "memory", Location: "people", Options: opts},
			Schema: peopleSchema,
			Want:   wantRows(),
			Filters: [][]v2.Expr{
				{v2.Gt("big", v2.DecimalValue("1.5")), v2.Le("seen", v2.TimestampTZValue(time.Date(2026, 9, 11, 13, 30, 5, 0, time.UTC)))},
				{v2.In("born", v2.DateValue(1980, 2, 29), v2.DateValue(9999, 12, 31))},
				{v2.Lt("raw", v2.BytesValue([]byte{0xde}))},
			},
		},
		{
			Name:   "empty",
			Config: connect.Config{Kind: "memory", Location: "empty", Options: opts},
			Schema: peopleSchema,
		},
	}
}

func TestReferenceConnectorPasses(t *testing.T) {
	for _, opts := range []map[string]string{
		nil,
		{"splits": "3"},
		{"splits": "100", "watermark": "id"},
		{"watermark": "seen", "password": "hunter2"},
	} {
		t.Run(fmt.Sprint(opts), func(t *testing.T) {
			fs := fixtures(opts)
			for i := range fs {
				fs[i].Config.Credential = func(context.Context) (string, error) { return "hunter2", nil }
			}
			v2.Verify(t, newMemory(t, "memory"), fs)
		})
	}
}

// twist breaks the reference connector in exactly one way.
type twist struct {
	caps  func(*v2.Capabilities)
	plan  func(req v2.ReadRequest, p *v2.Plan, cfg connect.Config) error
	open  func(ctx *context.Context, req *v2.OpenRequest)
	batch func(b *v2.Batch, call, max int) (*v2.Batch, error)
}

func broken(t testing.TB, tw twist) v2.Registration {
	r := newMemory(t, "memory")
	if tw.caps != nil {
		tw.caps(&r.Capabilities)
	}
	plan, open := r.Plan, r.Open
	r.Plan = func(ctx context.Context, cfg connect.Config, req v2.ReadRequest) (v2.Plan, error) {
		p, err := plan(ctx, cfg, req)
		if err == nil && tw.plan != nil {
			err = tw.plan(req, &p, cfg)
		}
		return p, err
	}
	r.Open = func(ctx context.Context, cfg connect.Config, req v2.OpenRequest) (v2.Source, error) {
		if tw.open != nil {
			tw.open(&ctx, &req)
		}
		src, err := open(ctx, cfg, req)
		if err != nil || tw.batch == nil {
			return src, err
		}
		return &twisted{Source: src, f: tw.batch}, nil
	}
	return r
}

type twisted struct {
	v2.Source
	f     func(b *v2.Batch, call, max int) (*v2.Batch, error)
	calls int
}

func (t *twisted) NextBatch(max int) (*v2.Batch, error) {
	b, err := t.Source.NextBatch(max)
	t.calls++
	if err != nil {
		if err == io.EOF {
			return t.f(nil, t.calls, max)
		}
		return nil, err
	}
	return t.f(b, t.calls, max)
}

func passEOF(b *v2.Batch) (*v2.Batch, error) {
	if b == nil {
		return nil, io.EOF
	}
	return b, nil
}

// TestSuiteCatchesBrokenConnectors is the suite's own test: each connector
// here is the reference connector broken in one realistic way, and the
// suite must say so, for the stated reason.
func TestSuiteCatchesBrokenConnectors(t *testing.T) {
	cases := []struct {
		name string
		opts map[string]string
		tw   twist
		want string
	}{
		{
			name: "claims every filter applied, including the ORs it ignores",
			tw: twist{plan: func(req v2.ReadRequest, p *v2.Plan, _ connect.Config) error {
				for i := range p.Applied {
					p.Applied[i] = true
				}
				return nil
			}},
			want: "does not satisfy it",
		},
		{
			name: "applies a filter too strictly, dropping a row that satisfies it",
			tw: twist{
				open: func(_ *context.Context, req *v2.OpenRequest) {
					filter := append([]v2.Expr(nil), req.Read.Filter...)
					for i, f := range filter {
						if f.Op == v2.OpGe {
							filter[i].Op = v2.OpGt // >= pushed down as >
						}
					}
					req.Read.Filter = filter
				},
			},
			want: "missing",
		},
		{
			name: "splits that overlap",
			opts: map[string]string{"splits": "2"},
			tw: twist{plan: func(_ v2.ReadRequest, p *v2.Plan, _ connect.Config) error {
				if len(p.Splits) == 2 {
					p.Splits[1].Token = []byte("0:" + strings.Split(string(p.Splits[1].Token), ":")[1])
				}
				return nil
			}},
			want: "more time(s) than it should",
		},
		{
			name: "splits that leave rows out",
			opts: map[string]string{"splits": "2"},
			tw: twist{plan: func(_ v2.ReadRequest, p *v2.Plan, _ connect.Config) error {
				if len(p.Splits) == 2 {
					p.Splits = p.Splits[:1]
				}
				return nil
			}},
			want: "missing",
		},
		{
			name: "several splits without declaring partitions",
			opts: map[string]string{"splits": "2"},
			tw:   twist{caps: func(c *v2.Capabilities) { c.Partitions = false }},
			want: "does not declare partitions",
		},
		{
			name: "more splits than MaxSplits allowed",
			opts: map[string]string{"splits": "3"},
			tw: twist{plan: func(req v2.ReadRequest, p *v2.Plan, _ connect.Config) error {
				if req.MaxSplits == 1 {
					p.Splits = append(p.Splits, v2.Split{ID: "extra", Token: []byte("0:0")})
				}
				return nil
			}},
			want: "the request allowed 1",
		},
		{
			name: "projects without declaring projection",
			tw:   twist{caps: func(c *v2.Capabilities) { c.Projection = false }},
			want: "does not declare projection and returned columns",
		},
		{
			name: "declares projection and returns every column",
			tw: twist{
				plan: func(_ v2.ReadRequest, p *v2.Plan, _ connect.Config) error {
					p.Schema = peopleSchema
					return nil
				},
				open: func(_ *context.Context, req *v2.OpenRequest) { req.Read.Columns = nil },
			},
			want: "the connector projects, was asked for",
		},
		{
			name: "applies a filter without declaring filter",
			tw:   twist{caps: func(c *v2.Capabilities) { c.Filter = false }},
			want: "does not declare filter",
		},
		{
			name: "resumes one row early",
			tw: twist{open: func(_ *context.Context, req *v2.OpenRequest) {
				if req.Resume != nil {
					n, _ := strconv.Atoi(string(req.Resume))
					if n > 0 {
						req.Resume = []byte(strconv.Itoa(n - 1))
					}
				}
			}},
			want: "the rows after the token",
		},
		{
			name: "declares resume and gives no tokens",
			tw: twist{batch: func(b *v2.Batch, _, _ int) (*v2.Batch, error) {
				if b != nil {
					b.Resume = nil
				}
				return passEOF(b)
			}},
			want: "gave no resume token",
		},
		{
			name: "gives tokens without declaring resume",
			tw:   twist{caps: func(c *v2.Capabilities) { c.Resume = false }},
			want: "does not declare resume",
		},
		{
			name: "a batch larger than asked for",
			tw: twist{batch: func(b *v2.Batch, _, _ int) (*v2.Batch, error) {
				if b != nil && b.Rows == 1 {
					b = b.Select([]int{0, 0}, nil)
				}
				return passEOF(b)
			}},
			want: "a batch is at most",
		},
		{
			name: "an int64 column carried as floats",
			tw: twist{batch: func(b *v2.Batch, _, _ int) (*v2.Batch, error) {
				if b != nil {
					c := &b.Columns[0]
					for _, n := range c.Ints {
						c.Floats = append(c.Floats, float64(n))
					}
					c.Ints = nil
				}
				return passEOF(b)
			}},
			want: "a int64 column holds 0 values",
		},
		{
			name: "an empty batch before the end",
			tw: twist{batch: func(b *v2.Batch, call, _ int) (*v2.Batch, error) {
				if call == 1 {
					return &v2.Batch{Columns: make([]v2.Vector, len(peopleSchema.Columns))}, nil
				}
				return passEOF(b)
			}},
			want: "at least one",
		},
		{
			name: "a decimal not at its scale",
			tw: twist{batch: func(b *v2.Batch, _, _ int) (*v2.Batch, error) {
				if b != nil {
					for i, v := range b.Columns[10].Strs {
						if strings.HasSuffix(v, "0") {
							b.Columns[10].Strs[i] = v[:len(v)-1]
						}
					}
				}
				return passEOF(b)
			}},
			want: "fractional digits, want exactly 4",
		},
		{
			name: "starts again after the end",
			tw: twist{batch: func(b *v2.Batch, _, max int) (*v2.Batch, error) {
				if b == nil {
					one := v2.NewBatch(peopleSchema, 1)
					_ = one.AppendRow(peopleSchema, peopleRows(t)[0])
					return one.Select(make([]int, max), nil), nil // full batches, so the test is quick
				}
				return b, nil
			}},
			want: "without reaching io.EOF",
		},
		{
			name: "wraps io.EOF",
			tw: twist{batch: func(b *v2.Batch, _, _ int) (*v2.Batch, error) {
				if b == nil {
					return nil, fmt.Errorf("done: %w", io.EOF)
				}
				return b, nil
			}},
			want: "wrapping io.EOF",
		},
		{
			name: "puts the credential in an error",
			opts: map[string]string{"password": "right"},
			tw: twist{plan: func(_ v2.ReadRequest, _ *v2.Plan, cfg connect.Config) error {
				return nil
			}},
			want: "the credential came back",
		},
		{
			name: "ignores cancellation",
			tw:   twist{open: func(ctx *context.Context, _ *v2.OpenRequest) { *ctx = context.Background() }},
			want: "it must return an error other than io.EOF",
		},
		{
			name: "names a nullable watermark that has nulls",
			opts: map[string]string{"watermark": "born"},
			want: "is null; a row with no watermark",
		},
		{
			name: "a schema that is not the plan's",
			tw: twist{plan: func(_ v2.ReadRequest, p *v2.Plan, _ connect.Config) error {
				if p.Schema.Known() {
					cols := append([]v2.Column(nil), p.Schema.Columns...)
					cols[0].Type = v2.Float64
					p.Schema = v2.Schema{Columns: cols}
				}
				return nil
			}},
			want: "is not the plan's",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reg := broken(t, c.tw)
			if c.want == "the credential came back" {
				plan := reg.Plan
				reg.Plan = func(ctx context.Context, cfg connect.Config, req v2.ReadRequest) (v2.Plan, error) {
					secret, _ := cfg.ResolveCredential(ctx)
					if secret != "right" {
						return v2.Plan{}, errors.New("login failed for " + url.QueryEscape(secret))
					}
					return plan(ctx, cfg, req)
				}
			}
			fs := fixtures(c.opts)
			for i := range fs {
				fs[i].Config.Credential = func(context.Context) (string, error) { return "right", nil }
			}
			r := &recorder{}
			r.run(func() { v2.Verify(r, reg, fs) })
			if !strings.Contains(r.all(), c.want) {
				t.Errorf("the suite did not say %q; it said:\n%s", c.want, r.all())
			}
		})
	}
}

// A v1 connector, adapted, passes the v2 suite: a v2 platform can read
// every connector a build has.
func TestV1ConnectorPassesV2SuiteThroughAdapter(t *testing.T) {
	reg := v2.FromV1(connect.Registration{Kind: "lines", Describe: "lines", Open: openLines})
	v2.Verify(t, reg, []v2.Fixture{{
		Name:   "three lines",
		Config: connect.Config{Kind: "lines", Location: "a\n\nc"},
		Schema: v2.Schema{Columns: []v2.Column{{Name: "line", Type: v2.String}}},
		Want:   []connect.Row{{Values: []string{"a"}}, {Values: []string{""}}, {Values: []string{"c"}}},
	}})
}

// A v2 connector, adapted, passes the v1 suite: a v1 platform reads a v2
// connector without knowing it is one.
func TestV2ConnectorPassesV1SuiteThroughAdapter(t *testing.T) {
	for _, splits := range []string{"1", "3"} {
		reg := v2.ToV1(newMemory(t, "memory"))
		connect.Verify(t, reg.Open, []connect.Fixture{
			{Name: "people", Config: connect.Config{Kind: "memory", Location: "people",
				Options: map[string]string{"splits": splits}}, Want: wantRows()},
			{Name: "empty", Config: connect.Config{Kind: "memory", Location: "empty"}},
		})
	}
}

func TestRegisterBridgesBothRegistries(t *testing.T) {
	v2.Register(newMemory(t, "test-bridge"))
	if !v2.Native("test-bridge") {
		t.Error("a v2 registration is not native")
	}
	r1, err := connect.Lookup("test-bridge")
	if err != nil {
		t.Fatal("a v2 connector is invisible to a v1 platform:", err)
	}
	connect.VerifyRegistration(t, "test-bridge", connect.Fixture{
		Name: "people", Config: connect.Config{Kind: "test-bridge", Location: "people"}, Want: wantRows()})
	if r1.Tables == nil {
		t.Error("Tables did not cross the bridge")
	}

	connect.Register(connect.Registration{Kind: "test-v1-only", Describe: "lines", Open: openLines})
	r2, err := v2.Lookup("test-v1-only")
	if err != nil {
		t.Fatal("a v1 connector is invisible to a v2 platform:", err)
	}
	if v2.Native("test-v1-only") || r2.Capabilities != (v2.Capabilities{}) {
		t.Error("an adapted v1 connector claims to be more than it is")
	}
	if err := v2.Upgrade(newMemory(t, "test-v1-only")); err != nil {
		t.Errorf("Upgrade of a registered v1 kind: %v", err)
	}
	if !v2.Native("test-v1-only") {
		t.Error("Upgrade did not give the kind a v2 side")
	}
	if err := v2.Upgrade(newMemory(t, "test-v1-only")); err == nil {
		t.Error("Upgrade twice was accepted")
	}
	if err := v2.Upgrade(newMemory(t, "test-nowhere")); err == nil {
		t.Error("Upgrade of a kind package connect does not have was accepted")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("registering a v2 kind v1 already has did not panic")
			}
		}()
		v2.Register(newMemory(t, "test-v1-only"))
	}()
}

func TestPrepareHandsBackExactlyTheRequest(t *testing.T) {
	ctx := context.Background()
	for _, reg := range []v2.Registration{
		newMemory(t, "memory"),
		v2.FromV1(v2.ToV1(newMemory(t, "memory"))), // no capabilities at all, and all text
	} {
		cfg := connect.Config{Kind: "memory", Location: "people", Options: map[string]string{}}
		read, err := v2.Prepare(ctx, reg, cfg, v2.ReadRequest{
			Columns: []string{"name"},
			Filter:  []v2.Expr{v2.IsNotNull("name"), v2.Or(v2.Eq("name", v2.StringValue("Ann")), v2.Eq("name", v2.StringValue("bob")))},
		})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for i := range read.Plan.Splits {
			src, err := read.Open(ctx, i, nil)
			if err != nil {
				t.Fatal(err)
			}
			if names := src.Schema().Names(); len(names) != 1 || names[0] != "name" {
				t.Fatalf("schema %v", names)
			}
			for {
				b, err := src.NextBatch(2)
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, b.Columns[0].Strs...)
			}
			_ = src.Close()
		}
		if strings.Join(got, ",") != "Ann,Ann,bob" {
			t.Errorf("got %q", got)
		}
	}
}

// openLines is the v1 connector from the README.
func openLines(ctx context.Context, cfg connect.Config) (connect.Source, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l := &lines{ctx: ctx, present: []bool{true}}
	if cfg.Location != "" {
		l.rest = strings.Split(cfg.Location, "\n")
	}
	return l, nil
}

type lines struct {
	ctx     context.Context
	rest    []string
	err     error
	closed  bool
	present []bool
}

func (l *lines) Columns() []string { return []string{"line"} }

func (l *lines) Next() ([]string, []bool, error) {
	switch {
	case l.closed:
		return nil, nil, errors.New("lines: Next after Close")
	case l.err != nil:
		return nil, nil, l.err
	case l.ctx.Err() != nil:
		l.err = fmt.Errorf("lines: %w", l.ctx.Err())
		return nil, nil, l.err
	case len(l.rest) == 0:
		return nil, nil, io.EOF
	}
	line := l.rest[0]
	l.rest = l.rest[1:]
	return []string{line}, l.present, nil
}

func (l *lines) Close() error { l.closed = true; return nil }
