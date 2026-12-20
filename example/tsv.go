// SPDX-License-Identifier: Apache-2.0

// Package example is a complete connector written only against the published
// contract, which is the point of it: if it needed anything from a platform's
// own code, the contract would not be a contract.
//
// It reads tab-separated files with a header row. Deliberately small — a
// format nobody has to argue about, so what is on display is the shape rather
// than the parsing. It registers itself as "tsv".
package example

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	connect "github.com/xogtatech/artio-connect"
)

func init() {
	connect.Register(connect.Registration{
		Kind:     "tsv",
		Describe: "tab-separated text with a header row",
		Open:     Open,
	})
}

// Open reads the header and prepares to stream the rest. Location is the
// file's path; there are no options.
func Open(ctx context.Context, cfg connect.Config) (connect.Source, error) {
	// Checked even though opening a local file is fast: the contract says a
	// connector honours cancellation, and a connector that only honours it
	// where it is slow honours it nowhere anybody can rely on.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for k := range cfg.Options {
		return nil, fmt.Errorf("tsv: unknown option %q; this connector takes none", k)
	}
	f, err := os.Open(cfg.Location)
	if err != nil {
		return nil, fmt.Errorf("tsv: %w", err)
	}
	sc := bufio.NewScanner(f)
	// A line cap, because the file comes from outside. Without one a file with
	// no newlines is read entirely into memory before anything notices.
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	if !sc.Scan() {
		_ = f.Close()
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("tsv: reading header: %w", err)
		}
		return nil, fmt.Errorf("tsv: %s is empty; a header row is required", cfg.Location)
	}
	cols := strings.Split(sc.Text(), "\t")
	seen := map[string]bool{}
	for i, c := range cols {
		if c == "" || seen[c] {
			_ = f.Close()
			return nil, fmt.Errorf("tsv: header column %d is empty or repeated; "+
				"every column needs its own name", i+1)
		}
		seen[c] = true
	}

	return &tsv{ctx: ctx, f: f, sc: sc, cols: cols,
		values: make([]string, len(cols)), present: make([]bool, len(cols))}, nil
}

type tsv struct {
	ctx     context.Context // the read's lifetime, checked on every row
	f       *os.File
	sc      *bufio.Scanner
	cols    []string
	values  []string // reused: the caller keeps neither past the next call
	present []bool
	line    int
	err     error // the first failure; every later Next returns it
	eof     bool
	closed  bool
}

var errClosed = errors.New("tsv: Next called after Close")

func (t *tsv) Columns() []string { return t.cols }

func (t *tsv) Next() ([]string, []bool, error) {
	switch {
	case t.closed:
		return nil, nil, errClosed
	case t.err != nil:
		return nil, nil, t.err // sticky: a failed read never resumes
	case t.eof:
		return nil, nil, io.EOF // and nor does a finished one
	}
	if err := t.ctx.Err(); err != nil {
		return t.fail(fmt.Errorf("tsv: stopped: %w", err))
	}
	if !t.sc.Scan() {
		if err := t.sc.Err(); err != nil {
			return t.fail(fmt.Errorf("tsv: line %d: %w", t.line+2, err))
		}
		t.eof = true
		return nil, nil, io.EOF
	}
	t.line++

	fields := strings.Split(t.sc.Text(), "\t")
	if len(fields) > len(t.cols) {
		// Dropping the extra fields would load a row that is not the row in
		// the file. A tab inside a value is the usual cause, and somebody has
		// to decide what it meant.
		return t.fail(fmt.Errorf("tsv: line %d has %d fields for %d columns",
			t.line+1, len(fields), len(t.cols)))
	}
	for i := range t.cols {
		// Beyond the row's width the field is absent, not empty — a short
		// line means the trailing columns were not provided, and present
		// stays false to say so.
		t.values[i], t.present[i] = "", i < len(fields)
		if i < len(fields) {
			t.values[i] = fields[i]
		}
	}

	return t.values, t.present, nil
}

func (t *tsv) fail(err error) ([]string, []bool, error) {
	t.err = err
	return nil, nil, err
}

func (t *tsv) Close() error {
	if t.closed {
		return nil // safe twice; a platform closes on both paths
	}
	t.closed = true

	return t.f.Close()
}
