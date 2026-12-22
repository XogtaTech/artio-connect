// SPDX-License-Identifier: Apache-2.0

package process

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/trust"
)

// installed copies the test connector into a directory of its own, so that a
// test can sign it, tamper with it or remove it without touching the one
// every other test registers.
func installed(t *testing.T) (dir, exe string) {
	t.Helper()
	dir = t.TempDir()
	exe = filepath.Join(dir, filepath.Base(connectorPath))
	data, err := os.ReadFile(connectorPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, data, 0o755); err != nil {
		t.Fatal(err)
	}

	return dir, exe
}

func throwawayKey(t *testing.T) (trust.SecretKey, *trust.KeyRing) {
	t.Helper()
	sec, pub, err := trust.GenerateKey("throwaway test key")
	if err != nil {
		t.Fatal(err)
	}

	return sec, trust.NewKeyRing(pub)
}

func sign(t *testing.T, exe string, key trust.SecretKey, caps trust.Capabilities) {
	t.Helper()
	if err := trust.SignFile(exe, trust.Manifest{Version: "0.0.1-test", Capabilities: caps}, key); err != nil {
		t.Fatal(err)
	}
}

func find(t *testing.T, found []Connector, kind string) Connector {
	t.Helper()
	for _, c := range found {
		if c.Kind == kind {
			return c
		}
	}
	t.Fatalf("no %s among %d connectors", kind, len(found))

	return Connector{}
}

// readAll opens kind with options and returns its rows as name -> value.
func probeRows(t *testing.T, c Connector, options map[string]string) (map[string]string, error) {
	t.Helper()
	src, err := c.Open(context.Background(), connect.Config{Kind: c.Kind, Location: "[]", Options: options})
	if err != nil {
		return nil, err
	}
	defer src.Close()
	got := map[string]string{}
	for {
		v, _, err := src.Next()
		if err == io.EOF {
			return got, nil
		}
		if err != nil {
			return got, err
		}
		got[v[0]] = v[1]
	}
}

func TestASignedConnectorRuns(t *testing.T) {
	dir, exe := installed(t)
	key, ring := throwawayKey(t)
	sign(t, exe, key, trust.Capabilities{})
	found, err := LoadWith(dir, Options{TrustedKeys: ring})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := probeRows(t, find(t, found, "test-env"), nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(forwarded.String(), "signature verified (test 0.0.1-test, key "+ring.IDs()[0]+")") {
		t.Error("the load did not log the verified signature")
	}
}

// With trusted keys configured, each way of not being signed by one of them
// is refused, and the executable is never run, not even to describe itself.
func TestTrustedKeysRefuseWhatTheyDoNotVouchFor(t *testing.T) {
	key, ring := throwawayKey(t)
	other, _ := throwawayKey(t)
	cases := []struct {
		name  string
		setup func(t *testing.T, exe string)
		want  error
	}{
		{"unsigned", func(t *testing.T, exe string) {}, trust.ErrUnsigned},
		{"wrong key", func(t *testing.T, exe string) { sign(t, exe, other, trust.Capabilities{}) }, trust.ErrUntrustedKey},
		{"tampered binary", func(t *testing.T, exe string) {
			sign(t, exe, key, trust.Capabilities{})
			f, err := os.OpenFile(exe, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.Write([]byte("tamper"))
			f.Close()
		}, trust.ErrMismatch},
		{"invalid signature", func(t *testing.T, exe string) {
			sign(t, exe, key, trust.Capabilities{})
			sig, _ := os.ReadFile(exe + trust.SignatureSuffix)
			i := strings.Index(string(sig), `"signature": "`) + len(`"signature": "`)
			if sig[i] == 'A' {
				sig[i] = 'B'
			} else {
				sig[i] = 'A'
			}
			_ = os.WriteFile(exe+trust.SignatureSuffix, sig, 0o644)
		}, trust.ErrBadSignature},
		{"another connector's signature", func(t *testing.T, exe string) {
			renamed := filepath.Join(filepath.Dir(exe), "artio-connector-other"+exeSuffix())
			sign(t, exe, key, trust.Capabilities{})
			_ = os.Rename(exe+trust.SignatureSuffix, renamed+trust.SignatureSuffix)
			_ = os.Rename(exe, renamed)
		}, trust.ErrMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, exe := installed(t)
			tc.setup(t, exe)
			marker := ranMarker(t, dir)
			found, err := LoadWith(dir, Options{TrustedKeys: ring})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if !strings.Contains(err.Error(), "was not run") || len(found) != 0 {
				t.Errorf("error %q, %d connectors loaded", err, len(found))
			}
			if _, err := os.Stat(marker); err == nil {
				t.Error("a refused executable was run")
			}
		})
	}
}

// ranMarker installs, beside the connector, a script that would create a
// file if anything ran it, and returns that file's path. Unix only; on
// Windows the check is skipped by returning a path nothing creates.
func ranMarker(t *testing.T, dir string) string {
	marker := filepath.Join(t.TempDir(), "ran")
	if runtime.GOOS == "windows" {
		return marker
	}
	script := "#!/bin/sh\ntouch '" + marker + "'\necho '{\"protocol\":1,\"connectors\":[]}'\n"
	if err := os.WriteFile(filepath.Join(dir, "artio-connector-marker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	return marker
}

// A file replaced after its signature was verified is refused when it is
// next run.
func TestAConnectorChangedAfterLoadIsRefused(t *testing.T) {
	dir, exe := installed(t)
	key, ring := throwawayKey(t)
	sign(t, exe, key, trust.Capabilities{})
	found, err := LoadWith(dir, Options{TrustedKeys: ring})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(exe)
	replacement := exe + "-new"
	_ = os.WriteFile(replacement, append(data, "changed"...), 0o755)
	if err := os.Rename(replacement, exe); err != nil {
		t.Fatal(err)
	}
	_, err = probeRows(t, find(t, found, "test-env"), nil)
	if !errors.Is(err, errChanged) {
		t.Fatalf("got %v, want the changed executable refused", err)
	}
}

// Without trusted keys nothing changes for an existing install: unsigned
// connectors run, and the platform says once that nothing was checked.
func TestWithoutTrustedKeysUnsignedRunsWithAWarning(t *testing.T) {
	dir, _ := installed(t)
	found, err := LoadWith(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := probeRows(t, find(t, found, "test-env"), nil); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(forwarded.String(), "connector signatures are not checked"); n != 1 {
		t.Errorf("the warning was printed %d times, want once per process", n)
	}
}

func TestOptionsFromEnv(t *testing.T) {
	t.Setenv(TrustedKeysEnv, filepath.Join(t.TempDir(), "missing.pub"))
	if _, err := OptionsFromEnv(); err == nil {
		t.Error("a missing trusted-keys file was accepted")
	}
	if _, err := Load(t.TempDir()); err == nil {
		t.Error("Load ran with a missing trusted-keys file")
	}
	_, pub, _ := trust.GenerateKey("")
	keys := filepath.Join(t.TempDir(), "keys.pub")
	_ = os.WriteFile(keys, []byte(pub.String()+"\n"), 0o644)
	t.Setenv(TrustedKeysEnv, keys)
	t.Setenv(SandboxEnv, "strict")
	// Absolute paths in this OS's own form: "/etc/ssl" has no drive letter,
	// so it is not absolute on Windows.
	ca, certs := filepath.Join(t.TempDir(), "ca.pem"), t.TempDir()
	t.Setenv(SandboxReadEnv, ca+string(os.PathListSeparator)+certs)
	o, err := OptionsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if o.TrustedKeys.Len() != 1 || o.Sandbox != SandboxStrict || len(o.SandboxRead) != 2 {
		t.Errorf("options %+v", o)
	}
	t.Setenv(SandboxEnv, "maybe")
	if _, err := OptionsFromEnv(); err == nil {
		t.Error("an unknown sandbox mode was accepted")
	}
	t.Setenv(SandboxEnv, "off")
	t.Setenv(SandboxReadEnv, "relative/path")
	if _, err := OptionsFromEnv(); err == nil {
		t.Error("a relative sandbox read path was accepted")
	}
}

func TestStrictRefusesWhereThereIsNoSandbox(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux has a sandbox; sandbox_linux_test.go covers strict there")
	}
	dir, _ := installed(t)
	for _, mode := range []SandboxMode{SandboxStrict, SandboxStrictDegraded} {
		if _, err := LoadWith(dir, Options{Sandbox: mode}); err == nil ||
			!strings.Contains(err.Error(), "no connector sandbox on "+runtime.GOOS) {
			t.Fatalf("%s: got %v, want it refused", mode, err)
		}
	}
	// The default records that there is no sandbox.
	found, err := LoadWith(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r := found[0].Sandbox; r.Mode != "on" || r.OS != runtime.GOOS || len(r.NotEnforced) == 0 {
		t.Errorf("Connector.Sandbox %+v", r)
	}
}

// A negative Options.MaxScriptBytes is refused, naming the field, when the
// options are given to LoadWith or RegisterDirWith: before any executable
// is looked at, so no connector runs under a limit nobody chose. Zero is
// DefaultMaxScriptBytes. Before iteration 18 a negative value silently
// became the default.
func TestANegativeLimitIsRefusedAtConstruction(t *testing.T) {
	dir, _ := installed(t)
	for _, n := range []int64{-1, -1 << 40} {
		opts := Options{Sandbox: SandboxOff, MaxScriptBytes: n}
		found, err := LoadWith(dir, opts)
		if err == nil {
			t.Fatalf("LoadWith with MaxScriptBytes %d: loaded %d connectors, want ErrNegativeLimit", n, len(found))
		}
		if !errors.Is(err, ErrNegativeLimit) || !strings.Contains(err.Error(), "MaxScriptBytes") {
			t.Fatalf("LoadWith with MaxScriptBytes %d: %v, want ErrNegativeLimit naming MaxScriptBytes", n, err)
		}
		if _, err := RegisterDirWith(dir, opts); !errors.Is(err, ErrNegativeLimit) {
			t.Fatalf("RegisterDirWith with MaxScriptBytes %d: %v, want ErrNegativeLimit", n, err)
		}
		if _, err := LoadWith(filepath.Join(dir, "missing"), opts); !errors.Is(err, ErrNegativeLimit) {
			t.Fatalf("LoadWith of a missing directory with MaxScriptBytes %d: %v, want ErrNegativeLimit", n, err)
		}
	}
	if d := (Options{}).maxScriptBytes(); d != DefaultMaxScriptBytes {
		t.Errorf("MaxScriptBytes 0 is %d, want DefaultMaxScriptBytes", d)
	}
	if err := (Options{}).validate(); err != nil {
		t.Errorf("the zero Options: %v", err)
	}
}
