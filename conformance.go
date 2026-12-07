// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"context"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"
)

// TB is the part of *testing.T the suite uses.
//
// An interface rather than *testing.T, and the reason is the suite itself. A
// conformance suite that cannot be tested is a suite nobody knows the
// strength of — it would pass a broken connector silently and look like
// review while doing none. testing.T is a concrete struct with unexported
// state, so taking it directly makes the suite unobservable; taking this
// makes it possible to hand Verify a recorder and assert that a deliberately
// broken connector fails.
//
// *testing.T satisfies it as it is, so a connector author writes the obvious
// thing and never sees this type.
//
// Fatalf and Fatal must stop the caller. testing.T does that with
// runtime.Goexit; a substitute should panic.
type TB interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
	Fatal(args ...any)
}

// Fixture is one case the suite runs: a source the connector can open, and
// the rows it must produce.
type Fixture struct {
	// Name appears in failure messages.
	Name string

	// Config opens the fixture. The connector's own test supplies whatever
	// it needs — a temporary file it wrote, a container it started, a
	// credential. The suite also opens it with Credential replaced, to check
	// what happens to a secret; see Verify.
	Config Config

	// Want is the rows, in order. At most drainLimit (100,000) of them.
	Want []Row
}

// Row is one expected row.
type Row struct {
	Values []string

	// Present marks which fields are present. Empty means every field is
	// present, the common case — and is checked as that, so a source that
	// reports a field absent where the fixture gave no Present fails.
	Present []bool
}

// drainLimit bounds every loop that reads to exhaustion.
//
// Found by the suite's own test: a connector that never returned EOF made
// the suite loop forever, so the failure mode of a broken connector was a
// hung test rather than a message. A suite that can hang is a suite somebody
// eventually runs with a timeout and stops reading. It is also why a fixture
// may hold at most this many rows.
const drainLimit = 100_000

// patience is how long the suite waits for a connector to notice a
// cancelled context before calling it stuck. Generous, because a networked
// source has a round trip to make; short enough that a hang is reported
// rather than waited out.
var patience = 5 * time.Second

// Verify runs the conformance suite against a connector.
//
// A connector reads data with a platform's credentials, inside the
// platform's process. "It worked when I tried it" is not the standard — the
// standard is that it behaves the way every other connector behaves in the
// cases nobody demonstrates: an empty source, a cancelled read, a double
// Close, a row whose field is absent rather than empty.
//
// The suite asserts the contract, not the data. It does not know what a
// Parquet file should contain; it knows that whatever a source returns is as
// wide as its columns, that absence and emptiness differ, that io.EOF is
// returned unwrapped and is final, that an error is final, and that a secret
// does not come back in an error. For each fixture it checks:
//
//   - the rows are the fixture's, in order, each as wide as Columns, with
//     Present as given (empty Present meaning all present);
//   - Columns is non-empty, its names non-empty and unique, and unchanged
//     after every row;
//   - the end is io.EOF itself, and Next keeps returning it;
//   - Close is safe twice and after EOF, and Next after Close is an error
//     other than io.EOF;
//   - with Credential replaced by a sentinel secret, no error from Open,
//     Next or Close contains the sentinel, in plain or URL-escaped form; and
//     with Credential nil, Open does not panic.
//
// And with the first fixture:
//
//   - two Sources opened at once and read from two goroutines each produce
//     the fixture's rows (run the test with -race);
//   - Open on a cancelled context returns within five seconds;
//   - cancelling the context after Open makes Next return an error other
//     than io.EOF within five seconds, and again on every later call — the
//     sticky-error rule.
//
// The sentinel pass opens each fixture once with a wrong secret. Against a
// live server that is one failed login per fixture, which matters where an
// account locks after repeated failures; the suite's successful opens in
// between reset most servers' counters.
//
// Call it from the connector's own test:
//
//	func TestConformance(t *testing.T) {
//		connect.Verify(t, myconnector.Open, fixtures(t))
//	}
func Verify(t TB, open Opener, fixtures []Fixture) {
	t.Helper()
	if open == nil {
		t.Fatal("connect: Verify needs an Opener")
	}
	if len(fixtures) == 0 {
		t.Fatal("connect: Verify needs at least one fixture; a suite with " +
			"nothing to run passes and proves nothing")
	}
	for _, f := range fixtures {
		if len(f.Want) > drainLimit {
			t.Fatalf("%s: a fixture may hold at most %d rows", f.Name, drainLimit)
		}
		verifyRows(t, open, f)
		verifyEOFIsSticky(t, open, f)
		verifyCloseTwice(t, open, f)
		verifyCloseAfterEOF(t, open, f)
		verifyNextAfterClose(t, open, f)
		verifySecretStaysSecret(t, open, f)
		verifyNilCredential(t, open, f)
	}
	verifyConcurrentReads(t, open, fixtures[0])
	verifyCancelledBeforeOpen(t, open, fixtures[0])
	verifyCancelledWhileReading(t, open, fixtures[0])
}

// VerifyRegistration checks how a connector registered itself: that kind is
// registered, valid, has an Open and a Describe.
//
// With fixtures it also runs Verify against the registered Open, and, with
// the first fixture's Config, exercises Tables and Keys when the connector
// offers them: Tables must answer, name every object and give each a Kind of
// KindTable or KindView; Keys, asked for the first table Tables listed, must
// answer for that table only; both must return within five seconds of their
// context being cancelled, and neither may put a sentinel secret in an
// error.
//
//	func TestRegistration(t *testing.T) {
//		connect.VerifyRegistration(t, "mykind", fixtures(t)...)
//	}
func VerifyRegistration(t TB, kind string, fixtures ...Fixture) {
	t.Helper()
	r, err := Lookup(kind)
	if err != nil {
		t.Fatalf("%v; is the connector's package imported by this test?", err)
	}
	if r.Kind != kind || !validKind.MatchString(r.Kind) {
		t.Errorf("registered as %q under %q; a kind is lowercase letters, digits, '-' and '_'", r.Kind, kind)
	}
	if r.Open == nil {
		t.Fatalf("%s registered with no Open", kind)
	}
	if strings.TrimSpace(r.Describe) == "" {
		t.Errorf("%s registered with no Describe; a person choosing a source sees it beside the kind", kind)
	}
	if len(fixtures) == 0 {
		return
	}
	Verify(t, r.Open, fixtures)
	cfg := fixtures[0].Config
	if r.Tables != nil {
		verifyTables(t, r, cfg)
	}
}

func verifyTables(t TB, r Registration, cfg Config) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tables, err := r.Tables(ctx, cfg, TablesRequest{})
	if err != nil {
		t.Errorf("Tables: %v", err)
		return
	}
	seen := map[[2]string]bool{}
	for _, tb := range tables {
		if tb.Name == "" {
			t.Errorf("Tables listed an object with no name: %+v", tb)
		}
		if tb.Kind != KindTable && tb.Kind != KindView {
			t.Errorf("Tables listed %s.%s as kind %q; use KindTable or KindView", tb.Schema, tb.Name, tb.Kind)
		}
		k := [2]string{tb.Schema, tb.Name}
		if seen[k] {
			t.Errorf("Tables listed %s.%s twice", tb.Schema, tb.Name)
		}
		seen[k] = true
	}

	withSentinel := cfg
	withSentinel.Credential = sentinelCredential
	if _, err := r.Tables(ctx, withSentinel, TablesRequest{}); err != nil && leaksSentinel(err) {
		t.Errorf("Tables put the credential in its error: %v", err)
	}
	if !returnsWithin(func() { _, _ = r.Tables(cancelled(), cfg, TablesRequest{}) }) {
		t.Errorf("Tables did not return within %v of its context being cancelled", patience)
	}

	if r.Keys == nil || len(tables) == 0 {
		return
	}
	first := tables[0]
	req := KeysRequest{Schema: first.Schema, Tables: []string{first.Name}}
	keys, err := r.Keys(ctx, cfg, req)
	if err != nil {
		t.Errorf("Keys for %s.%s: %v", first.Schema, first.Name, err)
		return
	}
	for _, k := range keys {
		if k.Schema != first.Schema || k.Name != first.Name {
			t.Errorf("Keys was asked for %s.%s and answered for %s.%s as well",
				first.Schema, first.Name, k.Schema, k.Name)
		}
		if dup := duplicate(k.PrimaryKey); dup != "" {
			t.Errorf("Keys names %q twice in the primary key of %s.%s", dup, k.Schema, k.Name)
		}
	}
	if _, err := r.Keys(ctx, withSentinel, req); err != nil && leaksSentinel(err) {
		t.Errorf("Keys put the credential in its error: %v", err)
	}
	if !returnsWithin(func() { _, _ = r.Keys(cancelled(), cfg, req) }) {
		t.Errorf("Keys did not return within %v of its context being cancelled", patience)
	}
}

func mustOpen(t TB, open Opener, f Fixture) Source {
	t.Helper()
	src, err := open(context.Background(), f.Config)
	if err != nil {
		t.Fatalf("opening %s: %v", f.Name, err)
	}
	if src == nil {
		t.Fatalf("opening %s returned neither a Source nor an error", f.Name)
	}

	return src
}

// checkColumns holds Columns to what a platform builds a schema from.
func checkColumns(t TB, name string, cols []string) {
	t.Helper()
	if len(cols) == 0 {
		t.Errorf("%s: Columns is empty; a source with no columns cannot become a table", name)
	}
	seen := map[string]bool{}
	for i, c := range cols {
		if c == "" {
			t.Errorf("%s: column %d has no name", name, i)
		}
		if seen[c] {
			t.Errorf("%s: column %q appears twice in Columns; names must be unique", name, c)
		}
		seen[c] = true
	}
}

// The rows are what the fixture said, and every one is the right width.
func verifyRows(t TB, open Opener, f Fixture) {
	t.Helper()
	src := mustOpen(t, open, f)
	defer src.Close()
	cols := append([]string(nil), src.Columns()...)
	checkColumns(t, f.Name, cols)

	for i := 0; ; i++ {
		values, present, err := src.Next()
		if err == io.EOF {
			if i != len(f.Want) {
				t.Errorf("%s: source ended after %d rows, fixture expects %d", f.Name, i, len(f.Want))
			}
			return
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				t.Errorf("%s: Next returned an error wrapping io.EOF (%v); return io.EOF "+
					"itself, because a platform tests err == io.EOF", f.Name, err)
				return
			}
			t.Fatalf("%s: row %d: %v", f.Name, i, err)
		}
		if i >= len(f.Want) {
			t.Errorf("%s: source produced more than the %d rows the fixture expects", f.Name, len(f.Want))
			return // reported, not fatal: the later checks still have something to say
		}
		// The width rule. A short row is the bug that turns into a column
		// shifted by one, which is silent and survives every eyeball.
		if len(values) != len(cols) || len(present) != len(cols) {
			t.Errorf("%s: row %d has %d values and %d present flags for %d columns; "+
				"all three must match or a downstream column reads its neighbour's data",
				f.Name, i, len(values), len(present), len(cols))
			return
		}
		want := f.Want[i]
		if !slices.Equal(values, want.Values) {
			t.Errorf("%s: row %d: got %q, want %q", f.Name, i, values, want.Values)
		}
		for j := range cols {
			wantPresent := len(want.Present) == 0 || (j < len(want.Present) && want.Present[j])
			if present[j] != wantPresent {
				t.Errorf("%s: row %d column %q: present=%v, want %v — absence and "+
					"emptiness are different and the platform relies on the "+
					"difference", f.Name, i, cols[j], present[j], wantPresent)
			}
			if !present[j] && values[j] != "" {
				t.Errorf("%s: row %d column %q is absent but carries %q; an absent "+
					"field's value is \"\"", f.Name, i, cols[j], values[j])
			}
		}
		// A source that discovers a new field half way through and widens
		// itself leaves every row already written one column short.
		if now := src.Columns(); !slices.Equal(now, cols) {
			t.Errorf("%s: Columns changed after row %d: %v then %v. Report the "+
				"union up front and use the present slice for what a row lacks",
				f.Name, i, cols, now)
			return
		}
	}
}

// drain reads to the end. It reports whether the source ended at all, and
// the error that ended it.
func drain(src Source) (ended bool, err error) {
	for i := 0; i < drainLimit+1; i++ {
		if _, _, err := src.Next(); err != nil {
			return true, err
		}
	}

	return false, nil
}

// Once a source says EOF it keeps saying EOF.
//
// A platform's retry paths call Next again after an error, and a source that
// answers a row after EOF makes a run produce data that depends on how many
// times it was asked.
func verifyEOFIsSticky(t TB, open Opener, f Fixture) {
	t.Helper()
	src := mustOpen(t, open, f)
	defer src.Close()

	ended, err := drain(src)
	if !ended {
		t.Errorf("%s: source produced %d rows without reaching EOF; a source that "+
			"never ends makes a run that never finishes", f.Name, drainLimit)
		return
	}
	if err != io.EOF {
		t.Errorf("%s: draining ended with %v rather than io.EOF itself", f.Name, err)
		return
	}
	for i := 0; i < 3; i++ {
		if _, _, err := src.Next(); err != io.EOF {
			t.Errorf("%s: Next returned %v after io.EOF; EOF must be final", f.Name, err)
			return
		}
	}
}

// Close twice is not an error.
//
// A platform closes on the error path and on the happy one, and they
// overlap: a source that panics or errors on the second call turns a handled
// failure into an unhandled one.
func verifyCloseTwice(t TB, open Opener, f Fixture) {
	t.Helper()
	src := mustOpen(t, open, f)

	if err := src.Close(); err != nil {
		t.Errorf("%s: first Close: %v", f.Name, err)
	}
	if err := src.Close(); err != nil {
		t.Errorf("%s: second Close returned %v; Close must be safe to call twice", f.Name, err)
	}
}

func verifyCloseAfterEOF(t TB, open Opener, f Fixture) {
	t.Helper()
	src := mustOpen(t, open, f)
	_, _ = drain(src)
	if err := src.Close(); err != nil {
		t.Errorf("%s: Close after EOF returned %v", f.Name, err)
	}
}

// Reading a closed source is the caller's bug, and a clean EOF would let a
// platform that did it believe it had read everything.
func verifyNextAfterClose(t TB, open Opener, f Fixture) {
	t.Helper()
	src := mustOpen(t, open, f)
	if err := src.Close(); err != nil {
		t.Errorf("%s: Close: %v", f.Name, err)
	}
	err, panicked := guardedNext(src)
	switch {
	case panicked != nil:
		t.Errorf("%s: Next after Close panicked: %v; return an error", f.Name, panicked)
	case err == nil:
		t.Errorf("%s: Next after Close returned a row; it must return an error", f.Name)
	case errors.Is(err, io.EOF):
		t.Errorf("%s: Next after Close returned %v; a clean end hides a read of a "+
			"closed source, so return an error other than io.EOF", f.Name, err)
	}
}

// guardedNext calls Next with a panic turned into a value, for the checks
// that exist to find a connector that panics.
func guardedNext(src Source) (err error, panicked any) {
	defer func() { panicked = recover() }()
	_, _, err = src.Next()

	return err, nil
}

// sentinel stands in for a real secret. It carries the characters that
// escaping changes — a space, '@', '/', '+', '%', ':' — because a secret
// echoed inside a URL is escaped, and a scrubber that searches for the plain
// form misses it.
const sentinel = "Sentinel p@ss/w+rd%:9f3a"

func sentinelCredential(context.Context) (string, error) { return sentinel, nil }

func sentinelForms() []string {
	userinfo := strings.TrimPrefix(url.UserPassword("", sentinel).String(), ":")
	userinfo = strings.TrimSuffix(userinfo, "@")

	return []string{sentinel, url.QueryEscape(sentinel), url.PathEscape(sentinel), userinfo}
}

func leaksSentinel(err error) bool {
	msg := err.Error()
	for _, form := range sentinelForms() {
		if strings.Contains(msg, form) {
			return true
		}
	}

	return false
}

// A secret never comes back in an error.
//
// The obligation is easy to breach without meaning to: a connection string
// carries the password, and a driver that echoes what it was given turns a
// mistyped host into a password in whatever log catches the error. The
// sentinel is almost certainly the wrong secret, so Open usually fails —
// which is the path this is about.
func verifySecretStaysSecret(t TB, open Opener, f Fixture) {
	t.Helper()
	cfg := f.Config
	cfg.Credential = sentinelCredential
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var errs []error
	src, err := open(ctx, cfg)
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
	for _, err := range errs {
		if leaksSentinel(err) {
			t.Errorf("%s: the credential came back in an error: %v. Scrub it, in its "+
				"URL-escaped forms too", f.Name, err)
		}
	}
}

// A nil Credential is how a platform with no secret says so. A connector
// that calls it without looking turns a configuration mistake into a crash
// of the process reading everyone's data.
func verifyNilCredential(t TB, open Opener, f Fixture) {
	t.Helper()
	cfg := f.Config
	cfg.Credential = nil
	src, panicked := func() (src Source, panicked any) {
		defer func() { panicked = recover() }()
		src, _ = open(context.Background(), cfg)
		return src, nil
	}()
	if panicked != nil {
		t.Errorf("%s: Open panicked with a nil Credential: %v; a nil Credential means "+
			"ErrNoCredential (see Config.ResolveCredential)", f.Name, panicked)
		return
	}
	if src != nil {
		if _, p := guardedNext(src); p != nil {
			t.Errorf("%s: Next panicked with a nil Credential: %v", f.Name, p)
		}
		_ = src.Close()
	}
}

type readResult struct {
	rows []Row
	err  error
}

func readAll(open Opener, cfg Config) readResult {
	src, err := open(context.Background(), cfg)
	if err != nil {
		return readResult{err: err}
	}
	defer src.Close()
	var out readResult
	for i := 0; i < drainLimit+1; i++ {
		values, present, err := src.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			out.err = err
			return out
		}
		out.rows = append(out.rows, Row{
			Values:  append([]string(nil), values...),
			Present: append([]bool(nil), present...),
		})
	}
	out.err = errors.New("no EOF")

	return out
}

// Two Sources at once do not share state.
//
// The bug this finds is a connector that keeps its row buffer, or its
// connection, in a package variable: one source alone is fine, and the
// second pipeline on the same machine reads the first one's rows.
func verifyConcurrentReads(t TB, open Opener, f Fixture) {
	t.Helper()
	results := make(chan readResult, 2)
	for range 2 {
		go func() { results <- readAll(open, f.Config) }()
	}
	for range 2 {
		r := <-results
		if r.err != nil {
			t.Errorf("%s: reading two sources at once: %v", f.Name, r.err)
			continue
		}
		if len(r.rows) != len(f.Want) {
			t.Errorf("%s: reading two sources at once, one produced %d rows, want %d",
				f.Name, len(r.rows), len(f.Want))
			continue
		}
		for i, row := range r.rows {
			if !slices.Equal(row.Values, f.Want[i].Values) {
				t.Errorf("%s: reading two sources at once, row %d was %q, want %q — "+
					"do the sources share a buffer?", f.Name, i, row.Values, f.Want[i].Values)
				break
			}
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

// Opening honours the context.
//
// A connector that ignores it makes a run uncancellable: the operator asks
// for a stop, the scheduler asks for a stop, and the process sits in a dial
// nobody can interrupt.
func verifyCancelledBeforeOpen(t TB, open Opener, f Fixture) {
	t.Helper()
	var src Source
	if !returnsWithin(func() { src, _ = open(cancelled(), f.Config) }) {
		t.Errorf("%s: Open did not return within %v on a cancelled context; a "+
			"connector that ignores cancellation makes a run impossible to stop", f.Name, patience)
		return
	}
	if src == nil {
		return // refused, which is the usual answer
	}
	// A local source may open faster than cancellation is noticed, and that
	// is fine — but then its first row must not be read.
	var err error
	if !returnsWithin(func() { _, _, err = src.Next() }) {
		t.Errorf("%s: Next did not return within %v on a cancelled context", f.Name, patience)
		return // the Next is still running; Close must not race it
	}
	defer src.Close()
	if err == nil || errors.Is(err, io.EOF) {
		t.Errorf("%s: opened on a cancelled context, Next returned %v; it must return "+
			"an error other than io.EOF", f.Name, err)
	}
}

// Cancelling a read stops it, and the error sticks.
//
// This is how a platform stops a run: it cancels the context it opened the
// source with. A connector that only looked at the context while opening
// keeps reading until the source is exhausted; one that answers EOF makes a
// stopped run look complete; one that answers a row on the next call after
// an error resumes a read the platform has already counted as failed.
func verifyCancelledWhileReading(t TB, open Opener, f Fixture) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src, err := open(ctx, f.Config)
	if err != nil || src == nil {
		t.Fatalf("opening %s: %v", f.Name, err)
	}
	cancel()
	for i := 0; i < 3; i++ {
		var err error
		if !returnsWithin(func() { _, _, err = src.Next() }) {
			t.Errorf("%s: Next did not return within %v of the context being cancelled", f.Name, patience)
			return // the Next is still running; Close must not race it
		}
		if err == nil || errors.Is(err, io.EOF) {
			what := "the first"
			if i > 0 {
				what = "a later"
			}
			t.Errorf("%s: after the context was cancelled, %s Next returned %v; it must "+
				"return an error other than io.EOF, and keep returning one", f.Name, what, err)
			break
		}
	}
	if !returnsWithin(func() { _ = src.Close() }) {
		t.Errorf("%s: Close did not return within %v after a cancelled read", f.Name, patience)
	}
}

func duplicate(names []string) string {
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			return n
		}
		seen[n] = true
	}

	return ""
}
