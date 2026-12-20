// SPDX-License-Identifier: Apache-2.0

package process

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	connect "github.com/xogtatech/artio-connect"
)

// connectorsDir holds the test connector, built once from testdata/connector
// as artio-connector-test. Every test registers from it through
// registerOnce, since a kind can be registered only once in a process.
var (
	connectorsDir string
	connectorPath string
	registerOnce  sync.Once
	registerErr   error
)

// forwarded is everything the connectors logged, as the platform forwarded
// it.
var forwarded = &syncBuffer{}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "artio-process-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	connectorsDir = dir
	connectorPath = filepath.Join(dir, "artio-connector-test"+exeSuffix())
	build := exec.Command(goTool(), "build", "-o", connectorPath, "./testdata/connector") // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- test only: builds the test connector with the Go toolchain
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "building the test connector:", err)
		os.Exit(1)
	}
	logOutput = forwarded
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func goTool() string {
	if p := filepath.Join(runtime.GOROOT(), "bin", "go"+exeSuffix()); fileExists(p) {
		return p
	}
	return "go"
}

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func registered(t *testing.T) {
	t.Helper()
	registerOnce.Do(func() { _, registerErr = RegisterDir(connectorsDir) })
	if registerErr != nil {
		t.Fatal(registerErr)
	}
}

func s(v string) *string { return &v }

// rowsLocation is the test-good connector's location: the rows as JSON.
func rowsLocation(rows [][]*string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, r := range rows {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('[')
		for j, v := range r {
			if j > 0 {
				b.WriteByte(',')
			}
			if v == nil {
				b.WriteString("null")
			} else {
				b.Write(appendString(nil, *v))
			}
		}
		b.WriteByte(']')
	}
	b.WriteByte(']')
	return b.String()
}

func fixture(name, kind string, cols string, rows [][]*string, opts map[string]string) connect.Fixture {
	options := map[string]string{"columns": cols}
	for k, v := range opts {
		options[k] = v
	}
	want := make([]connect.Row, len(rows))
	for i, r := range rows {
		var row connect.Row
		allPresent := true
		for _, v := range r {
			if v == nil {
				allPresent = false
			}
		}
		for _, v := range r {
			if v == nil {
				row.Values = append(row.Values, "")
			} else {
				row.Values = append(row.Values, *v)
			}
			if !allPresent {
				row.Present = append(row.Present, v != nil)
			}
		}
		want[i] = row
	}
	return connect.Fixture{
		Name:   name,
		Config: connect.Config{Kind: kind, Location: rowsLocation(rows), Options: options},
		Want:   want,
	}
}

// awkward are values that test the encoding: everything JSON escapes, text
// outside ASCII, an empty string that is present beside an absent field.
var awkward = [][]*string{
	{s("1"), s(`quote " backslash \ slash /`), nil},
	{s("2"), s("newline\nreturn\rtab\tbell\x07nul\x00"), s("")},
	{s("3"), s("é ü 漢字 🦫  "), s("x")},
	{s("4"), s(strings.Repeat("long ", 300_000)), s("1.5MB, past the line buffer")},
}

const fixtureSecret = "fixture p@ss/w+rd%:1"

func secretCredential(context.Context) (string, error) { return fixtureSecret, nil }

func TestExternalConnectorPassesConformance(t *testing.T) {
	registered(t)
	withPassword := fixture("needs a password", "test-good", "id,v",
		[][]*string{{s("1"), s("a")}}, map[string]string{"password": fixtureSecret})
	withPassword.Config.Credential = secretCredential
	connect.VerifyRegistration(t, "test-good",
		fixture("awkward values", "test-good", "id,text,note", awkward, nil),
		fixture("empty", "test-good", "id", nil, nil),
		withPassword,
	)
}

// recorder is a connect.TB that records instead of failing, so a test can
// assert that the suite caught a broken connector, and why.
type recorder struct {
	mu   sync.Mutex
	msgs []string
}

type stopped struct{}

func (r *recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}
func (r *recorder) Fatalf(format string, args ...any) { r.Errorf(format, args...); panic(stopped{}) }
func (r *recorder) Fatal(args ...any)                 { r.Errorf("%s", fmt.Sprint(args...)); panic(stopped{}) }

func (r *recorder) run(f func(connect.TB)) {
	defer func() {
		if p := recover(); p != nil {
			if _, ok := p.(stopped); !ok {
				panic(p)
			}
		}
	}()
	f(r)
}

func (r *recorder) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.msgs, "\n")
}

// The suite, run through RegisterDir, catches each way an executable can
// break the contract.
func TestConformanceCatchesBrokenExecutables(t *testing.T) {
	registered(t)
	three := [][]*string{{s("1")}, {s("2")}, {s("3")}, {s("4")}}
	cases := []struct {
		kind string
		want string
	}{
		{"test-truncate", "without an eof or error line"},
		{"test-malformed", "is not protocol v1"},
		{"test-leak", "wrote its credential to its log"},
		{"test-hang", "did not"},
	}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			if c.kind == "test-hang" && runtime.GOOS == "windows" {
				// On Windows the stop is the kill (signal_windows.go): a
				// connector that ignores cancellation is ended at once, so
				// there is no hang left for the suite to catch.
				t.Skip("on Windows a cancelled connector is killed, not asked to stop")
			}
			t.Parallel()
			f := fixture("four rows", c.kind, "id", three, nil)
			f.Config.Credential = secretCredential
			var r recorder
			r.run(func(tb connect.TB) { connect.VerifyRegistration(tb, c.kind, f) })
			got := r.all()
			if !strings.Contains(got, c.want) {
				t.Fatalf("the suite did not catch %s for %q; it said:\n%s", c.kind, c.want, got)
			}
			if strings.Contains(got, fixtureSecret) {
				t.Errorf("a failure message carried the credential:\n%s", got)
			}
			t.Logf("caught:\n%s", got)
		})
	}
}

// The credential reaches the connector on stdin and nowhere else, and the
// platform's environment stays the platform's.
func TestConnectorIsGivenOnlyWhatItNeeds(t *testing.T) {
	registered(t)
	t.Setenv("PARQ_DSN", "platform-secret-dsn")
	t.Setenv("ARTIO_CONNECTOR_REGION", "eu-west-9")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "platform-aws-secret")
	reg, err := connect.Lookup("test-env")
	if err != nil {
		t.Fatal(err)
	}
	src, err := reg.Open(context.Background(), connect.Config{Kind: "test-env", Credential: secretCredential})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for {
		v, _, err := src.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got[v[0]] = v[1]
	}
	if err := src.Close(); err != nil {
		t.Fatal(err)
	}
	if want := connectorPath + " open"; got["argv"] != want {
		t.Errorf("argv is %q, want %q", got["argv"], want)
	}
	for name, value := range got {
		for _, form := range secretForms(fixtureSecret) {
			if strings.Contains(value, form) || strings.Contains(name, form) {
				t.Errorf("%s carries the credential", name)
			}
		}
		if strings.Contains(value, "platform-secret-dsn") || strings.Contains(value, "platform-aws-secret") {
			t.Errorf("%s carries a platform secret", name)
		}
	}
	if got["env:ARTIO_CONNECTOR_REGION"] != "eu-west-9" {
		t.Errorf("ARTIO_CONNECTOR_REGION was not passed on: %v", got)
	}
	if _, ok := got["env:PARQ_DSN"]; ok {
		t.Error("PARQ_DSN was passed on")
	}
	cwd, _ := os.Getwd()
	if got["cwd"] == "" || got["cwd"] == cwd {
		t.Errorf("the connector ran in %q; want an empty directory of its own", got["cwd"])
	}
	if _, err := os.Stat(got["cwd"]); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the connector's working directory %s outlived it", got["cwd"])
	}
}

// A row a connector produces reaches the platform without waiting for the
// buffer to fill, and cancellation stops a connector waiting on its source.
func TestRowsFlowAndCancellationStops(t *testing.T) {
	registered(t)
	reg, _ := connect.Lookup("test-slow")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src, err := reg.Open(ctx, connect.Config{Kind: "test-slow"})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	start := time.Now()
	v, _, err := src.Next()
	if err != nil || v[0] != "first" {
		t.Fatalf("first row: %v %v", v, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("the first row took %v to arrive; it sat in a buffer", d)
	}
	cancel()
	start = time.Now()
	_, _, err = src.Next()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("after cancel, Next returned %v; want an error wrapping context.Canceled", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("stopping took %v", d)
	}
	if _, _, again := src.Next(); again == nil || again == io.EOF {
		t.Errorf("the error was not final: %v", again)
	}
	if err := src.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestTablesAndKeys(t *testing.T) {
	registered(t)
	reg, _ := connect.Lookup("test-good")
	ctx := context.Background()
	tables, err := reg.Tables(ctx, connect.Config{Kind: "test-good"}, connect.TablesRequest{Schema: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if len(tables) != 2 || tables[0] != (connect.Table{Schema: "s", Name: "t1", Kind: "table"}) ||
		tables[1].Kind != connect.KindView {
		t.Errorf("tables: %+v", tables)
	}
	keys, err := reg.Keys(ctx, connect.Config{Kind: "test-good"}, connect.KeysRequest{Schema: "s", Tables: []string{"t1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].Name != "t1" || strings.Join(keys[0].PrimaryKey, ",") != "id" {
		t.Errorf("keys: %+v", keys)
	}
}

func TestRegisterDirRefusesAKindTwice(t *testing.T) {
	registered(t)
	// The same executable again, from a second directory: every kind is
	// already registered, from the first.
	dir := t.TempDir()
	copyFile(t, connectorPath, filepath.Join(dir, "artio-connector-again"+exeSuffix()))
	_, err := RegisterDir(dir)
	if err == nil || !strings.Contains(err.Error(), "already registered from "+connectorPath) {
		t.Fatalf("RegisterDir of a kind already registered: %v", err)
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

// registerOnceForTest registers r unless a previous run of the same test in
// this process (go test -count) already did.
func registerOnceForTest(r connect.Registration) {
	if _, err := connect.Lookup(r.Kind); err == nil {
		return
	}
	connect.Register(r)
}
