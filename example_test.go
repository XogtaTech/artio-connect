// SPDX-License-Identifier: Apache-2.0

package connect_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	connect "github.com/xogtatech/artio-connect"
)

// lines is a complete connector: each line of Location is a row with one
// column, "line". An empty line is present and empty, never absent.
type lines struct {
	ctx    context.Context
	rest   []string
	err    error
	closed bool
	values [1]string
	all    [1]bool
}

func openLines(ctx context.Context, cfg connect.Config) (connect.Source, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(cfg.Options) > 0 {
		return nil, errors.New("lines: takes no options")
	}
	l := &lines{ctx: ctx, all: [1]bool{true}}
	if cfg.Location != "" {
		l.rest = strings.Split(cfg.Location, "\n")
	}

	return l, nil
}

func (l *lines) Columns() []string { return []string{"line"} }

func (l *lines) Next() ([]string, []bool, error) {
	switch {
	case l.closed:
		return nil, nil, errors.New("lines: Next after Close")
	case l.err != nil:
		return nil, nil, l.err // an error is final
	case l.ctx.Err() != nil:
		l.err = fmt.Errorf("lines: %w", l.ctx.Err())
		return nil, nil, l.err
	case len(l.rest) == 0:
		return nil, nil, io.EOF // itself, never wrapped, and again on every call
	}
	l.values[0], l.rest = l.rest[0], l.rest[1:]

	return l.values[:], l.all[:], nil
}

func (l *lines) Close() error {
	l.closed = true
	return nil
}

// This is what the connector's own package does, in its init function.
func init() {
	connect.Register(connect.Registration{
		Kind:     "lines",
		Describe: "one row per line of the location itself",
		Open:     openLines,
	})
}

// A connector registers itself from its package's init function; a platform
// imports the package for that side effect and finds the connector by kind.
// Here the registration is made in the example body so it can be shown.
func ExampleRegister() {
	connect.Register(connect.Registration{
		Kind:     "lines-example",
		Describe: "one row per line of the location itself",
		Open:     openLines,
	})

	r, err := connect.Lookup("lines-example")
	if err != nil {
		panic(err)
	}
	fmt.Println(r.Kind, "-", r.Describe)
	// Output: lines-example - one row per line of the location itself
}

// How a platform reads any connector: Lookup, Open, Next until io.EOF, Close.
// The context given to Open stays alive until Close; cancelling it is how a
// read is stopped.
func ExampleLookup() {
	if _, err := connect.Lookup("parquet"); err != nil {
		// An unknown kind is an error naming what the build does have.
		fmt.Println("parquet is not in this build")
	}
	r, err := connect.Lookup("lines")
	if err != nil {
		panic(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src, err := r.Open(ctx, connect.Config{Kind: r.Kind, Location: "alpha\n\nomega"})
	if err != nil {
		panic(err)
	}
	defer src.Close()
	cols := src.Columns()
	for {
		values, present, err := src.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s=%q present=%v\n", cols[0], values[0], present[0])
	}
	// Output:
	// parquet is not in this build
	// line="alpha" present=true
	// line="" present=true
	// line="omega" present=true
}

// printTB is a stand-in for *testing.T, so this example can run the suite
// where a test is not available. In a connector's own test, pass t.
type printTB struct{ failures int }

func (p *printTB) Helper() {}
func (p *printTB) Errorf(format string, args ...any) {
	p.failures++
	fmt.Printf(format+"\n", args...)
}
func (p *printTB) Fatalf(format string, args ...any) { p.Errorf(format, args...); panic(p) }
func (p *printTB) Fatal(args ...any)                 { p.Errorf("%s", fmt.Sprint(args...)); panic(p) }

// A connector's test runs the conformance suite over fixtures it knows the
// rows of:
//
//	func TestConformance(t *testing.T) {
//		connect.Verify(t, openLines, fixtures)
//	}
func ExampleVerify() {
	t := &printTB{}
	func() {
		defer func() {
			if p := recover(); p != nil && p != t {
				panic(p)
			}
		}()
		connect.Verify(t, openLines, []connect.Fixture{
			{
				Name:   "three lines",
				Config: connect.Config{Kind: "lines", Location: "a\n\nc"},
				Want: []connect.Row{
					{Values: []string{"a"}},
					{Values: []string{""}}, // present and empty: no Present needed
					{Values: []string{"c"}},
				},
			},
			{Name: "nothing", Config: connect.Config{Kind: "lines"}},
		})
	}()
	fmt.Println("failures:", t.failures)
	// Output: failures: 0
}
