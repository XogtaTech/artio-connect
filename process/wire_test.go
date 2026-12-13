// SPDX-License-Identifier: Apache-2.0

package process

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	connect "github.com/xogtatech/artio-connect"
)

func roundTrip(t *testing.T, values []string, present []bool) {
	t.Helper()
	cols := make([]string, len(values))
	line, err := appendRow(nil, cols, values, present)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(line, []byte("\n")) != 1 || line[len(line)-1] != '\n' {
		t.Fatalf("a row is not one line: %q", line)
	}
	// What encoding/json makes of it must agree: the protocol is JSON, not
	// this package's dialect of it.
	var std []*string
	if err := json.Unmarshal(line, &std); err != nil {
		t.Fatalf("encoding/json refuses %q: %v", line, err)
	}
	gotV, gotP, err := decodeRow(string(line[:len(line)-1]), nil, nil)
	if err != nil {
		t.Fatalf("decodeRow(%q): %v", line, err)
	}
	if !slices.Equal(gotV, values) || !slices.Equal(gotP, present) {
		t.Fatalf("round trip of %q %v gave %q %v", values, present, gotV, gotP)
	}
	for i := range std {
		if (std[i] != nil) != present[i] || (std[i] != nil && *std[i] != values[i]) {
			t.Fatalf("encoding/json reads value %d differently", i)
		}
	}
}

func TestRowRoundTrip(t *testing.T) {
	roundTrip(t, []string{}, []bool{})
	roundTrip(t, []string{""}, []bool{true})
	roundTrip(t, []string{""}, []bool{false})
	var all strings.Builder
	for r := rune(0); r < 0x300; r++ {
		all.WriteRune(r)
	}
	roundTrip(t, []string{all.String(), "  ", "🦫", `\"\\/`, "null", "[1]"},
		[]bool{true, true, true, true, true, true})
}

func FuzzRowRoundTrip(f *testing.F) {
	f.Add("plain", "with \"quotes\"\n", false)
	f.Add("", "\x00\x1f\x7f", true)
	f.Fuzz(func(t *testing.T, a, b string, absent bool) {
		if !utf8.ValidString(a) || !utf8.ValidString(b) {
			_, err := appendRow(nil, []string{"a", "b"}, []string{a, b}, []bool{true, true})
			if err == nil {
				t.Fatal("a value that is not UTF-8 was encoded")
			}
			return
		}
		if absent {
			b = "" // an absent field's value is "", whatever it was
		}
		roundTrip(t, []string{a, b, ""}, []bool{true, !absent, !absent})
	})
}

// decodeRow accepts what JSON accepts for an array of strings and nulls, and
// nothing else.
func FuzzDecodeRowAgreesWithEncodingJSON(f *testing.F) {
	for _, s := range []string{`[]`, `["a",null]`, ` [ "é" ] `, `["🪫"]`, `[1]`, `["a",]`,
		`["\ud83e"]`, `[nul]`, `["a"]x`, `{"a":1}`, `["\x"]`, "[\"\t\"]", `[true]`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		if strings.ContainsAny(line, "\n") {
			return
		}
		values, present, err := decodeRow(line, nil, nil)
		var std []*string
		stdErr := json.Unmarshal([]byte(line), &std)
		if err == nil {
			if stdErr != nil {
				t.Fatalf("decodeRow accepts %q, encoding/json does not: %v", line, stdErr)
			}
			if len(std) != len(values) {
				t.Fatalf("%q: widths differ", line)
			}
			for i := range std {
				if (std[i] != nil) != present[i] || (std[i] != nil && *std[i] != values[i]) {
					t.Fatalf("%q: value %d differs: %q vs %q", line, i, values[i], *std[i])
				}
			}
			return
		}
		// Refusing what encoding/json accepts is allowed only where
		// encoding/json would have changed the value: a lone surrogate or
		// bytes that are not UTF-8 become U+FFFD there, silently. JSON null
		// as the whole line is not an array either.
		if stdErr == nil && std != nil && utf8.ValidString(line) && !strings.Contains(line, `\u`) &&
			strings.TrimSpace(line) != "null" {
			t.Fatalf("decodeRow refuses %q (%v), which encoding/json reads as %v", line, err, std)
		}
	})
}

func TestSecretFormsCoverTheSuiteSentinel(t *testing.T) {
	sentinel := connectSentinel()
	forms := secretForms(sentinel)
	s := newScrubber(sentinel)
	for _, f := range forms {
		out, found := s.scrub("before " + f + " after")
		if !found || strings.Contains(out, f) {
			t.Errorf("form %q survived scrubbing: %q", f, out)
		}
	}
	if out, found := s.scrub("nothing here"); found || out != "nothing here" {
		t.Errorf("scrubbing changed clean text: %q", out)
	}
	if forms := secretForms(""); forms != nil {
		t.Errorf("an empty secret has forms %q", forms)
	}
}

// connectSentinel is the conformance suite's sentinel (connect's unexported
// sentinel, copied): the forms Verify looks for must all be scrubbed here.
func connectSentinel() string { return "Sentinel p@ss/w+rd%:9f3a" }

func TestLogWriterScrubsAcrossWrites(t *testing.T) {
	var out syncBuffer
	old := logOutput
	logOutput = &out
	defer func() { logOutput = old }()
	secret := "hunter2-and-more"
	w := newLogWriter("connector x: ", newScrubber(secret))
	// The secret split across two writes, and a long line with the secret
	// straddling the point where the writer must pass part of it on.
	_, _ = w.Write([]byte("one hunter2-"))
	_, _ = w.Write([]byte("and-more two\nthree"))
	long := strings.Repeat("y", maxLogLine-5) + secret + strings.Repeat("z", 10)
	_, _ = w.Write([]byte(long[:maxLogLine+2]))
	_, _ = w.Write([]byte(long[maxLogLine+2:] + "\n"))
	w.flush()
	got := out.String()
	if strings.Contains(got, secret) || strings.Contains(got, "hunter2-and") {
		t.Fatalf("the secret was forwarded: %q", got[len(got)-200:])
	}
	if !w.leaked.Load() {
		t.Error("the leak was not noticed")
	}
	if !strings.HasPrefix(got, "connector x: one "+redacted+" two\n") {
		t.Errorf("forwarded %q", got[:60])
	}
}

func TestChildEnv(t *testing.T) {
	env := childEnv([]string{"PATH=/bin", "HOME=/h", "PARQ_DSN=secret", "AWS_SECRET_ACCESS_KEY=k",
		"ARTIO_CONNECTOR_X=1", "ARTIO_KEYRING_AUTH=t", "LC_ALL=C", "TZ=UTC", "VAULT_SECRET_ID=v", "=junk"})
	want := []string{"ARTIO_CONNECTOR_X=1", "HOME=/h", "LC_ALL=C", "PATH=/bin", "TZ=UTC"}
	if !slices.Equal(env, want) {
		t.Errorf("childEnv = %q, want %q", env, want)
	}
}

// Serve, called in-process, for the parts of it the executable tests reach
// only indirectly.
func TestServe(t *testing.T) {
	registerOnceForTest(connect.Registration{Kind: "serve-test", Describe: "for TestServe",
		Open: func(ctx context.Context, cfg connect.Config) (connect.Source, error) {
			if cfg.Location == "fail" {
				return nil, errors.New("cannot open " + cfg.Location)
			}
			if cfg.Location == "latin-1" {
				return &fixed{cols: []string{"a"}, rows: [][]string{{"caf\xe9"}}}, nil
			}
			return &fixed{cols: []string{"a"}, rows: [][]string{{cfg.Location}}}, nil
		}})
	run := func(args []string, stdin string) (int, string, string) {
		var out, errb bytes.Buffer
		code := serve(context.Background(), args, strings.NewReader(stdin), &out, &errb)
		return code, out.String(), errb.String()
	}
	req := func(loc string) string {
		b, _ := json.Marshal(request{Protocol: 1, Kind: "serve-test", Location: loc})
		return string(b)
	}

	code, out, _ := run([]string{"open"}, req("hello"))
	if code != 0 || out != "{\"columns\":[\"a\"]}\n[\"hello\"]\n{\"eof\":true}\n" {
		t.Errorf("open: %d %q", code, out)
	}
	code, out, _ = run([]string{"open"}, req("latin-1"))
	if code != 1 || !strings.Contains(out, `"error":"row 0: column \"a\" holds a value that is not UTF-8`) {
		t.Errorf("a value that is not UTF-8: %d %q", code, out)
	}
	code, out, _ = run([]string{"open"}, req("fail"))
	if code != 1 || out != "{\"error\":\"cannot open fail\"}\n" {
		t.Errorf("a failed open: %d %q", code, out)
	}
	code, out, _ = run([]string{"open"}, `{"protocol":3,"kind":"serve-test"}`)
	if code != 2 || !strings.Contains(out, "speaks protocol 3") {
		t.Errorf("protocol 3: %d %q", code, out)
	}
	// Protocol 2 is offered only for a kind with a v2 side; a v1 kind asked
	// for it refuses rather than answering in a protocol it was not offered in.
	code, out, _ = run([]string{"open"}, `{"protocol":2,"kind":"serve-test"}`)
	if code != 2 || !strings.Contains(out, "no v2 side") {
		t.Errorf("protocol 2 for a v1 kind: %d %q", code, out)
	}
	code, out, _ = run([]string{"plan"}, req("x"))
	if code != 2 || !strings.Contains(out, "plan is a command of protocol 2") {
		t.Errorf("plan in protocol 1: %d %q", code, out)
	}
	code, out, _ = run([]string{"open"}, `{"protocol":1,"kind":"serve-test","later_field":true}`)
	if code != 0 {
		t.Errorf("a request with a field this version predates was refused: %q", out)
	}
	code, out, _ = run([]string{"open"}, `{"protocol":1,"kind":"nobody"}`)
	if code != 2 || !strings.Contains(out, "no connector") {
		t.Errorf("an unknown kind: %d %q", code, out)
	}
	code, out, _ = run([]string{"tables"}, req("x"))
	if code != 1 || !strings.Contains(out, "cannot list its tables") {
		t.Errorf("tables from a connector without them: %d %q", code, out)
	}
	code, _, errOut := run([]string{"frobnicate"}, "")
	if code != 2 || !strings.Contains(errOut, "not a command") {
		t.Errorf("an unknown command: %d %q", code, errOut)
	}
	code, _, errOut = run(nil, "")
	if code != 2 || !strings.Contains(errOut, "Artio connector") {
		t.Errorf("no command: %d %q", code, errOut)
	}
	code, out, _ = run([]string{"describe"}, "")
	if code != 0 || !strings.Contains(out, `{"kind":"serve-test","describe":"for TestServe","tables":false,"keys":false}`) ||
		!strings.HasPrefix(out, `{"protocol":1,`) {
		t.Errorf("describe: %d %q", code, out)
	}

	// The credential is scrubbed from an error line by Serve as well.
	secret := "s3cr3t/value"
	b, _ := json.Marshal(request{Protocol: 1, Kind: "serve-test", Location: "fail", Credential: &secret})
	registerOnceForTest(connect.Registration{Kind: "serve-echo", Describe: "echoes its credential",
		Open: func(ctx context.Context, cfg connect.Config) (connect.Source, error) {
			c, _ := cfg.ResolveCredential(ctx)
			return nil, errors.New("login with " + strings.ReplaceAll(c, "/", "%2F") + " failed")
		}})
	b = bytes.Replace(b, []byte(`"serve-test"`), []byte(`"serve-echo"`), 1)
	code, out, _ = run([]string{"open"}, string(b))
	if code != 1 || strings.Contains(out, "s3cr3t") || !strings.Contains(out, redacted) {
		t.Errorf("Serve forwarded the credential: %q", out)
	}
}

type fixed struct {
	cols []string
	rows [][]string
	i    int
}

func (f *fixed) Columns() []string { return f.cols }
func (f *fixed) Next() ([]string, []bool, error) {
	if f.i >= len(f.rows) {
		return nil, nil, io.EOF
	}
	f.i++
	return f.rows[f.i-1], []bool{true}, nil
}
func (f *fixed) Close() error { return nil }
