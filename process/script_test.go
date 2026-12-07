// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package process

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	connect "github.com/xogtatech/artio-connect"
)

// These tests speak the protocol from shell scripts, which can break it in
// ways Serve never would — the point being that the platform side holds
// whatever the other end does, and that the protocol is not Go's alone.

func script(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func describeScript(reply string) string {
	return "case \"$1\" in describe) printf '%s\\n' '" + reply + "' ;; *) exit 9 ;; esac\n"
}

// streamScript answers describe for kind, and open with body after reading
// the request.
func streamScript(kind, body string) string {
	return `case "$1" in
describe) printf '%s\n' '{"protocol":1,"connectors":[{"kind":"` + kind + `","describe":"a script","tables":true}]}' ;;
*) cat >/dev/null
` + body + `
;;
esac
`
}

func loadOne(t *testing.T, kind, body string) connect.Registration {
	t.Helper()
	dir := t.TempDir()
	script(t, dir, "artio-connector-"+kind, streamScript(kind, body))
	found, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Kind != kind {
		t.Fatalf("Load found %+v", found)
	}
	return found[0].Registration
}

// readAll reads a source to its end and returns the rows and how it ended.
func readAll(t *testing.T, reg connect.Registration, cfg connect.Config) ([][]string, error) {
	t.Helper()
	src, err := reg.Open(context.Background(), cfg)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	var rows [][]string
	for i := 0; i < 1000; i++ {
		v, _, err := src.Next()
		if err != nil {
			if _, _, again := src.Next(); again != err && (again == io.EOF) != (err == io.EOF) {
				t.Errorf("the end changed: %v then %v", err, again)
			}
			return rows, err
		}
		rows = append(rows, append([]string(nil), v...))
	}
	t.Fatal("no end")
	return nil, nil
}

func TestTheEndIsOnlyAnEndWhenItSaysSo(t *testing.T) {
	cases := []struct {
		name, body string
		rows       int
		want       string // "" means io.EOF
	}{
		{"complete", `printf '{"columns":["a"]}\n["1"]\n[null]\n{"eof":true}\n'`, 2, ""},
		{"whitespace and escapes", `printf '{"columns":["a","b"]}\n[ "\\u00e9\\ud83e\\udeab" , null ]\n{"eof":true}\n'`, 1, ""},
		{"a line a later v1 defines", `printf '{"columns":["a"]}\n{"progress":1}\n["1"]\n{"eof":true}\n'`, 1, ""},
		{"no end line", `printf '{"columns":["a"]}\n["1"]\n'`, 1, "without an eof or error line"},
		{"no end line, then a crash", `printf '{"columns":["a"]}\n["1"]\n'; exit 3`, 1, "exit status 3"},
		{"killed", `printf '{"columns":["a"]}\n["1"]\n'; kill -9 $$`, 1, "signal: killed"},
		{"end, then a failing exit", `printf '{"columns":["a"]}\n["1"]\n{"eof":true}\n'; exit 1`, 1, "reported the end and then exited with exit status 1"},
		{"more after the end", `printf '{"columns":["a"]}\n{"eof":true}\n["2"]\n'`, 0, "after its eof line"},
		{"end without its newline", `printf '{"columns":["a"]}\n["1"]\n{"eof":true}'`, 1, "part way through a line"},
		{"a row cut short", `printf '{"columns":["a"]}\n["1"'`, 0, "part way through a line"},
		{"a row too wide", `printf '{"columns":["a"]}\n["1","2"]\n{"eof":true}\n'`, 0, "a row of 2 values for 1 columns"},
		{"a row that is not JSON", `printf '{"columns":["a"]}\n["1",]\n{"eof":true}\n'`, 0, "not protocol v1"},
		{"a number for a value", `printf '{"columns":["a"]}\n[1]\n{"eof":true}\n'`, 0, "not protocol v1"},
		{"half a surrogate", `printf '{"columns":["a"]}\n["\\ud83e"]\n{"eof":true}\n'`, 0, "surrogate"},
		{"not UTF-8", `printf '{"columns":["a"]}\n["\377"]\n{"eof":true}\n'`, 0, "not UTF-8"},
		{"columns twice", `printf '{"columns":["a"]}\n{"columns":["a"]}\n{"eof":true}\n'`, 0, "columns a second time"},
		{"eof false", `printf '{"columns":["a"]}\n{"eof":false}\n'`, 0, `"eof" is false`},
		{"eof and error", `printf '{"columns":["a"]}\n{"eof":true,"error":"x"}\n'`, 0, `both "eof" and "error"`},
		{"an error line", `printf '{"columns":["a"]}\n["1"]\n{"error":"the server went away"}\n'; exit 1`, 1, "the server went away"},
		{"an error line, exit 0", `printf '{"columns":["a"]}\n{"error":"still an error"}\n'`, 0, "still an error"},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			kind := "s" + string(rune('a'+i))
			reg := loadOne(t, kind, c.body)
			rows, err := readAll(t, reg, connect.Config{Kind: kind})
			if len(rows) != c.rows {
				t.Errorf("%d rows before the end, want %d", len(rows), c.rows)
			}
			if c.want == "" {
				if err != io.EOF {
					t.Fatalf("ended with %v, want io.EOF", err)
				}
				return
			}
			if err == nil || errors.Is(err, io.EOF) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("ended with %v, want an error saying %q", err, c.want)
			}
		})
	}
}

func TestOpenFailures(t *testing.T) {
	cases := []struct{ name, body, want string }{
		{"an error instead of columns", `printf '{"error":"no such table"}\n'; exit 1`, "no such table"},
		{"a row before the columns", `printf '["1"]\n'`, "first line is not the columns"},
		{"nothing at all", `exit 4`, "exit status 4"},
		{"silence and a clean exit", `exit 0`, "without an eof or error line"},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			kind := "o" + string(rune('a'+i))
			reg := loadOne(t, kind, c.body)
			src, err := reg.Open(context.Background(), connect.Config{Kind: kind})
			if err == nil {
				src.Close()
				t.Fatal("Open succeeded")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Open: %v, want %q", err, c.want)
			}
		})
	}
}

// The credential is scrubbed from what the platform passes on, in every
// escaped form, and a connector that puts it in its log is refused.
func TestCredentialIsScrubbed(t *testing.T) {
	forms := secretForms(fixtureSecret)
	// The error line carries the secret URL-escaped, as a driver echoing a
	// connection string would.
	escaped := strings.ReplaceAll(forms[0], "'", "")
	for _, f := range forms {
		if strings.Contains(f, "%") && f != fixtureSecret {
			escaped = f
		}
	}
	body := `printf '{"columns":["a"]}\n'; printf '%s\n' '{"error":"dial postgres://u:` + escaped + `@db failed"}'; exit 1`
	reg := loadOne(t, "scrub", body)
	_, err := readAll(t, reg, connect.Config{Kind: "scrub", Credential: secretCredential})
	if err == nil {
		t.Fatal("no error")
	}
	for _, f := range forms {
		if strings.Contains(err.Error(), f) {
			t.Fatalf("the error carries the credential as %q: %v", f, err)
		}
	}
	if !strings.Contains(err.Error(), redacted) || !strings.Contains(err.Error(), "credential") {
		t.Errorf("the error does not say what was removed: %v", err)
	}

	// Logged during tables: the answer is refused, and the log forwarded
	// without it.
	dir := t.TempDir()
	script(t, dir, "artio-connector-logleak", `case "$1" in
describe) printf '%s\n' '{"protocol":1,"connectors":[{"kind":"logleak","describe":"x","tables":true}]}' ;;
tables) cat >/dev/null; printf 'password is %s, and again\n' '`+fixtureSecret+`' >&2; printf '{"tables":[]}\n' ;;
esac
`)
	found, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = found[0].Tables(context.Background(), connect.Config{Kind: "logleak", Credential: secretCredential}, connect.TablesRequest{})
	if err == nil || !strings.Contains(err.Error(), "wrote its credential to its log") {
		t.Fatalf("tables from a connector that logged its credential: %v", err)
	}
	if strings.Contains(forwarded.String(), fixtureSecret) {
		t.Fatal("the credential was forwarded from the connector's log")
	}
	if !strings.Contains(forwarded.String(), "connector logleak: password is "+redacted+", and again") {
		t.Errorf("the log line was not forwarded scrubbed; forwarded:\n%s", forwarded.String())
	}
}

func TestLoad(t *testing.T) {
	if found, err := Load(filepath.Join(t.TempDir(), "absent")); err != nil || found != nil {
		t.Fatalf("a directory that does not exist: %v %v", found, err)
	}

	dir := t.TempDir()
	good := script(t, dir, "artio-connector-ok", describeScript(`{"protocol":1,"connectors":[{"kind":"ok-a","describe":"a","tables":true},{"kind":"ok-b","describe":"b","keys":true}]}`))
	// Not candidates: ignored, whatever they hold.
	for _, name := range []string{"README.md", "artio-connector-ok.sha256", "._artio-connector-ok", "artio-connector-Upper", "other"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("junk"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	found, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 || found[0].Kind != "ok-a" || found[1].Kind != "ok-b" || found[0].Path != good {
		t.Fatalf("found %+v", found)
	}
	if found[0].Tables == nil || found[0].Keys != nil || found[1].Tables != nil || found[1].Keys == nil {
		t.Errorf("capabilities not as described: %+v", found)
	}

	broken := []struct{ name, body, want string }{
		{"artio-connector-v2", describeScript(`{"protocol":2,"connectors":[{"kind":"v2","describe":"x"}]}`), "speaks process protocol 2"},
		{"artio-connector-noproto", describeScript(`{"connectors":[{"kind":"np","describe":"x"}]}`), "names no protocol version"},
		{"artio-connector-garbage", describeScript(`hello`), "something other than protocol JSON"},
		{"artio-connector-fails", "echo broken >&2; exit 5\n", "exit status 5"},
		{"artio-connector-badkind", describeScript(`{"protocol":1,"connectors":[{"kind":"Bad","describe":"x"}]}`), `kind "Bad"`},
		{"artio-connector-nodesc", describeScript(`{"protocol":1,"connectors":[{"kind":"nd","describe":""}]}`), "no description"},
		{"artio-connector-none", describeScript(`{"protocol":1,"connectors":[]}`), "lists no connectors"},
		{"artio-connector-dup", describeScript(`{"protocol":1,"connectors":[{"kind":"ok-a","describe":"again"}]}`), "provided by both"},
	}
	for _, b := range broken {
		script(t, dir, b.name, b.body)
	}
	if err := os.WriteFile(filepath.Join(dir, "artio-connector-noexec"), []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = Load(dir)
	if err == nil {
		t.Fatal("Load accepted broken executables")
	}
	for _, b := range append(broken, struct{ name, body, want string }{"artio-connector-noexec", "", "not executable"}) {
		if !strings.Contains(err.Error(), b.want) || !strings.Contains(err.Error(), b.name) {
			t.Errorf("Load's error does not name %s for %q:\n%v", b.name, b.want, err)
		}
	}
}

func TestDescribeThatHangsIsAnError(t *testing.T) {
	old := describeTimeout
	describeTimeout = 300 * time.Millisecond
	defer func() { describeTimeout = old }()
	oldGrace := grace
	grace = 300 * time.Millisecond
	defer func() { grace = oldGrace }()
	dir := t.TempDir()
	script(t, dir, "artio-connector-slow", "trap '' TERM; sleep 30\n")
	start := time.Now()
	_, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "artio-connector-slow") {
		t.Fatalf("Load: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("a hanging describe held Load for %v", d)
	}
}

// A kind compiled into the program cannot also come from a directory.
func TestRegisterDirRefusesACompiledInKind(t *testing.T) {
	registerOnceForTest(connect.Registration{Kind: "test-good-compiled-twin", Describe: "x",
		Open: func(context.Context, connect.Config) (connect.Source, error) { return nil, errors.New("x") }})
	dir := t.TempDir()
	script(t, dir, "artio-connector-twin", describeScript(`{"protocol":1,"connectors":[{"kind":"test-good-compiled-twin","describe":"twin"}]}`))
	_, err := RegisterDir(dir)
	if err == nil || !strings.Contains(err.Error(), "already compiled into this program") {
		t.Fatalf("RegisterDir of a compiled-in kind: %v", err)
	}
}
