// SPDX-License-Identifier: Apache-2.0

package connect_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	connect "github.com/xogtatech/artio-connect"
)

// recorder stands in for *testing.T so the suite's own strength can be
// measured. Fatalf panics with a sentinel, matching testing.T's abort.
type recorder struct {
	mu     sync.Mutex
	failed bool
	msgs   []string
}

type abort struct{}

func (r *recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failed = true
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}
func (r *recorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	panic(abort{})
}
func (r *recorder) Fatal(args ...any) {
	r.Errorf("%s", fmt.Sprint(args...))
	panic(abort{})
}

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

func (r *recorder) said(s string) bool { return strings.Contains(strings.Join(r.msgs, "\n"), s) }

// A connector broken in exactly one realistic way. The zero flags make a
// correct one, which is what the passing test runs.
type broken struct {
	cols []string
	rows [][]string

	widenAt        int  // Columns grows once this many rows are read (0: never)
	afterEOF       bool // starts again after the end, and so never ends
	short          bool // the second row is a field short
	noAbsent       bool // an empty field is reported present
	failTwo        bool // the second Close is an error
	wrappedEOF     bool // the end is an error wrapping io.EOF
	ignoresCancel  bool // Next never looks at the context
	eofOnCancel    bool // a cancelled read reports a clean end
	notSticky      bool // a cancelled read errors once, then carries on
	blocksOnCancel bool // a cancelled Next waits forever
	eofAfterClose  bool // Next after Close is a clean end
	echoSecret     bool // Open puts the credential, URL-escaped, in its error
	panicsNoCred   bool // Open calls a nil Credential
	absentCarries  bool // an absent field carries a value

	ctx     context.Context
	at      int
	failed  bool
	closed  bool
	closes  int
	stuck   chan struct{}
	cancels int
}

func (b *broken) Columns() []string {
	if b.widenAt > 0 && b.at >= b.widenAt {
		return append(append([]string(nil), b.cols...), "surprise")
	}

	return b.cols
}

func (b *broken) Next() ([]string, []bool, error) {
	if b.closed {
		if b.eofAfterClose {
			return nil, nil, io.EOF
		}
		return nil, nil, errors.New("closed")
	}
	if b.ctx.Err() != nil && !b.ignoresCancel {
		b.cancels++
		switch {
		case b.blocksOnCancel:
			<-b.stuck
		case b.eofOnCancel:
			return nil, nil, io.EOF
		case b.notSticky && b.cancels > 1:
			// carries on as though nothing happened
		default:
			return nil, nil, b.ctx.Err()
		}
	}
	if b.at >= len(b.rows) {
		if !b.afterEOF {
			if b.wrappedEOF {
				return nil, nil, fmt.Errorf("broken: done: %w", io.EOF)
			}
			return nil, nil, io.EOF
		}
		b.at = 0
	}
	row := b.rows[b.at]
	b.at++
	values := append([]string(nil), row...)
	present := make([]bool, len(values))
	for i := range present {
		present[i] = b.noAbsent || values[i] != ""
		if !present[i] && b.absentCarries {
			values[i] = "ghost"
		}
	}
	if b.short && b.at == 2 {
		values, present = values[:len(values)-1], present[:len(present)-1]
	}

	return values, present, nil
}

func (b *broken) Close() error {
	b.closes++
	b.closed = true
	if b.failTwo && b.closes > 1 {
		return errors.New("already closed")
	}

	return nil
}

var stuck = make(chan struct{})

func opener(proto broken) connect.Opener {
	return func(ctx context.Context, cfg connect.Config) (connect.Source, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if proto.echoSecret || proto.panicsNoCred {
			var secret string
			if proto.panicsNoCred {
				secret, _ = cfg.Credential(ctx) // the bug: never checked for nil
			} else if s, err := cfg.ResolveCredential(ctx); err == nil {
				secret = s
			}
			if secret == connect.Sentinel {
				u := url.URL{Scheme: "db", User: url.UserPassword("u", secret), Host: "h"}
				return nil, errors.New("broken: cannot connect to " + u.String())
			}
		}
		cp := proto
		cp.ctx, cp.stuck = ctx, stuck

		return &cp, nil
	}
}

var rows = [][]string{{"1", "London"}, {"2", ""}}

func twoRows() []connect.Fixture {
	return []connect.Fixture{{
		Name:   "two rows",
		Config: connect.Config{Kind: "broken", Credential: func(context.Context) (string, error) { return "good", nil }},
		Want: []connect.Row{
			{Values: []string{"1", "London"}, Present: []bool{true, true}},
			{Values: []string{"2", ""}, Present: []bool{true, false}},
		},
	}}
}

// The suite has to catch a connector broken the way a competent person breaks
// one. None of these are strawmen: collapsing absence into emptiness is what
// any reasonable reader does until somebody explains why not; rows after EOF
// are what a naive retry produces; a short row is the first malformed line;
// an error that wraps io.EOF is what fmt.Errorf("...: %w", err) does to the
// end of a file; a context looked at only in Open is the usual reading of
// "honours cancellation".
//
// Without this test the suite could pass everything and still look like
// review, which is worse than having no suite at all.
func TestTheSuiteCatchesABrokenConnector(t *testing.T) {
	defer connect.SetPatience(200 * time.Millisecond)()
	cols := []string{"id", "city"}
	for _, tc := range []struct {
		name     string
		src      broken
		fixtures []connect.Fixture
		want     string
	}{
		{"columns widen after the first row",
			broken{cols: cols, rows: rows, widenAt: 1}, nil, "Columns changed after row 0"},
		{"columns widen after a later row",
			broken{cols: cols, rows: rows, widenAt: 2}, nil, "Columns changed after row 1"},
		{"no columns", broken{cols: nil, rows: [][]string{}}, []connect.Fixture{{Name: "none"}}, "Columns is empty"},
		{"an unnamed column",
			broken{cols: []string{"id", ""}, rows: rows}, nil, "has no name"},
		{"a column named twice",
			broken{cols: []string{"id", "id"}, rows: rows}, nil, "appears twice"},
		{"rows keep coming after EOF",
			broken{cols: cols, rows: rows, afterEOF: true}, nil, "never ends"},
		{"a short row",
			broken{cols: cols, rows: rows, short: true}, nil, "must match"},
		{"absence collapsed into emptiness",
			broken{cols: cols, rows: rows, noAbsent: true}, nil, "absence and"},
		{"an absent field that carries a value",
			broken{cols: cols, rows: rows, absentCarries: true}, nil, "is absent but carries"},
		{"absent where the fixture says all present",
			broken{cols: cols, rows: rows},
			[]connect.Fixture{{Name: "no Present given", Want: []connect.Row{
				{Values: []string{"1", "London"}}, {Values: []string{"2", ""}}}}},
			"present=false, want true"},
		{"the end is a wrapped io.EOF",
			broken{cols: cols, rows: rows, wrappedEOF: true}, nil, "wrapping io.EOF"},
		{"Close fails the second time",
			broken{cols: cols, rows: rows, failTwo: true}, nil, "twice"},
		{"Next after Close is a clean end",
			broken{cols: cols, rows: rows, eofAfterClose: true}, nil, "Next after Close"},
		{"the context is ignored while reading",
			broken{cols: cols, rows: rows, ignoresCancel: true}, nil, "the first Next returned <nil>"},
		{"a cancelled read reports a clean end",
			broken{cols: cols, rows: rows, eofOnCancel: true}, nil, "the first Next returned EOF"},
		{"a cancelled read carries on after its error",
			broken{cols: cols, rows: rows, notSticky: true}, nil, "a later Next returned <nil>"},
		{"a cancelled read hangs",
			broken{cols: cols, rows: rows, blocksOnCancel: true}, nil, "did not return within"},
		{"the credential comes back URL-escaped in an error",
			broken{cols: cols, rows: rows, echoSecret: true}, nil, "credential came back"},
		{"a nil Credential is called",
			broken{cols: cols, rows: rows, panicsNoCred: true}, nil, "panicked with a nil Credential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.src.panicsNoCred && runtime.GOOS == "windows" {
				// Calling the nil Credential is a hardware access violation
				// that Verify recovers. On windows/amd64 hosts with AMX tile
				// state enabled (part of the windows-latest pool), the Go
				// runtime dispatches that exception below the goroutine
				// stack and corrupts the heap or aborts with "exception
				// dispatched below goroutine stack bottom", in every Go
				// release to date: golang/go#81238, fix CL 828724, backport
				// golang/go#82978 (Go 1.27.6). The Linux job runs this case.
				// Remove this skip once the Windows job's Go has the fix.
				t.Skip("a recovered hardware fault hits golang/go#81238 on windows/amd64 AMX hosts")
			}
			fixtures := twoRows()
			if tc.fixtures != nil {
				fixtures = tc.fixtures
			}
			r := &recorder{}
			r.run(func() { connect.Verify(r, opener(tc.src), fixtures) })

			if !r.failed {
				t.Fatalf("the suite passed a connector whose %s", tc.name)
			}
			if !r.said(tc.want) {
				t.Errorf("caught it, but not for the stated reason: wanted %q in %q", tc.want, r.msgs)
			}
		})
	}
}

// And the other half: a correct connector passes, or the suite is just a way
// of refusing everything.
func TestTheSuitePassesACorrectConnector(t *testing.T) {
	r := &recorder{}
	r.run(func() { connect.Verify(r, opener(broken{cols: []string{"id", "city"}, rows: rows}), twoRows()) })

	if r.failed {
		t.Errorf("a conforming connector was refused: %q", r.msgs)
	}
}

func TestAnEmptySuiteIsRefused(t *testing.T) {
	r := &recorder{}
	r.run(func() { connect.Verify(r, opener(broken{}), nil) })

	if !r.failed {
		t.Error("Verify accepted no fixtures; a suite with nothing to run passes " +
			"and proves nothing")
	}
}

// Registrations for VerifyRegistration's own test. Each kind is broken in
// one way; "reg-good" is not.
func init() {
	good := opener(broken{cols: []string{"id", "city"}, rows: rows})
	tables := func(_ context.Context, _ connect.Config, _ connect.TablesRequest) ([]connect.Table, error) {
		return []connect.Table{{Schema: "S", Name: "A", Kind: connect.KindTable}, {Schema: "S", Name: "V", Kind: connect.KindView}}, nil
	}
	keysFor := func(_ context.Context, _ connect.Config, req connect.KeysRequest) ([]connect.TableKeys, error) {
		var out []connect.TableKeys
		for _, t := range req.Tables {
			out = append(out, connect.TableKeys{Schema: req.Schema, Name: t, PrimaryKey: []string{"id"}})
		}
		return out, nil
	}
	connect.Register(connect.Registration{Kind: "reg-good", Describe: "good", Open: good, Tables: tables, Keys: keysFor})
	connect.Register(connect.Registration{Kind: "reg-badkind", Describe: "a table of no kind", Open: good,
		Tables: func(context.Context, connect.Config, connect.TablesRequest) ([]connect.Table, error) {
			return []connect.Table{{Schema: "S", Name: "A", Kind: "TABLE"}}, nil
		}})
	connect.Register(connect.Registration{Kind: "reg-allkeys", Describe: "answers for every table", Open: good, Tables: tables,
		Keys: func(context.Context, connect.Config, connect.KeysRequest) ([]connect.TableKeys, error) {
			return []connect.TableKeys{{Schema: "S", Name: "A"}, {Schema: "S", Name: "B"}}, nil
		}})
	connect.Register(connect.Registration{Kind: "reg-slowtables", Describe: "ignores cancellation", Open: good,
		Tables: func(ctx context.Context, cfg connect.Config, req connect.TablesRequest) ([]connect.Table, error) {
			if ctx.Err() != nil {
				<-stuck // the bug: a cancelled listing waits anyway
			}
			return tables(ctx, cfg, req)
		}})
	connect.Register(connect.Registration{Kind: "reg-tableserror", Describe: "cannot list", Open: good,
		Tables: func(context.Context, connect.Config, connect.TablesRequest) ([]connect.Table, error) {
			return nil, errors.New("permission denied")
		}})
}

func TestVerifyRegistration(t *testing.T) {
	defer connect.SetPatience(200 * time.Millisecond)()
	for _, tc := range []struct {
		kind string
		want string // "" means it passes
	}{
		{"reg-good", ""},
		{"reg-missing", "no connector for"},
		{"reg-badkind", `as kind "TABLE"`},
		{"reg-allkeys", "answered for S.B as well"},
		{"reg-slowtables", "Tables did not return"},
		{"reg-tableserror", "Tables: permission denied"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			r := &recorder{}
			r.run(func() { connect.VerifyRegistration(r, tc.kind, twoRows()...) })
			switch {
			case tc.want == "" && r.failed:
				t.Errorf("a correct registration was refused: %q", r.msgs)
			case tc.want != "" && !r.failed:
				t.Errorf("the suite passed %s", tc.kind)
			case tc.want != "" && !r.said(tc.want):
				t.Errorf("caught it, but not for the stated reason: wanted %q in %q", tc.want, r.msgs)
			}
		})
	}
}

// Without fixtures, only the registration itself is checked; nothing is
// opened.
func TestVerifyRegistrationWithoutFixturesOpensNothing(t *testing.T) {
	r := &recorder{}
	r.run(func() { connect.VerifyRegistration(r, "reg-good") })
	if r.failed {
		t.Errorf("%q", r.msgs)
	}
}
