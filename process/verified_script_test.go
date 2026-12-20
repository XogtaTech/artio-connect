// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package process

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/trust"
)

// A verified "#!" script: its interpreter, from the signed first line, is
// run on a verified copy, so replacing the script after the check cannot
// change what runs — in the sandbox and without it.
func TestReplacingAVerifiedScriptCannotChangeWhatRuns(t *testing.T) {
	for _, mode := range runModes {
		for _, shebang := range []string{"#!/bin/sh", "#!/usr/bin/env sh"} {
			t.Run(mode.String()+"/"+shebang, func(t *testing.T) {
				dir := t.TempDir()
				kind := "signed-script"
				exe := dir + "/artio-connector-" + kind
				body := shebang + "\n" + streamScript(kind, `printf '{"columns":["a"]}\n["1"]\n{"eof":true}\n'`)
				if err := os.WriteFile(exe, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
				key, ring := throwawayKey(t)
				sign(t, exe, key, trust.Capabilities{})
				impostorBody, marker := impostor(t)
				swapBeforeStart(t, func(path string) {
					if err := os.WriteFile(path, impostorBody, 0o755); err != nil {
						t.Error(err)
					}
				})
				found, err := LoadWith(dir, Options{TrustedKeys: ring, Sandbox: mode})
				if err != nil {
					t.Fatalf("the describe after the swap failed, so the swapped-in script ran: %v", err)
				}
				if fileExists(marker) {
					t.Fatal("the script swapped in after the check was run")
				}
				if !strings.Contains(forwarded.String(), "connector artio-connector-"+kind+": signature verified") ||
					!strings.Contains(forwarded.String(), "; script, run by /") {
					t.Errorf("the load did not log the pinned interpreter; log:\n%s", forwarded.String())
				}
				// The file at the path changed, so the next run is refused.
				_, err = readAll(t, find(t, found, kind).Registration, connect.Config{Kind: kind})
				if !errors.Is(err, errChanged) {
					t.Fatalf("the next run gave %v, want the changed script refused", err)
				}
			})
		}
	}
}

// An unchanged verified script reads as it always did.
func TestAVerifiedScriptRuns(t *testing.T) {
	dir := t.TempDir()
	kind := "signed-script-rows"
	exe := script(t, dir, "artio-connector-"+kind, streamScript(kind, `printf '{"columns":["a"]}\n["1"]\n{"eof":true}\n'`))
	key, ring := throwawayKey(t)
	sign(t, exe, key, trust.Capabilities{})
	found, err := LoadWith(dir, Options{TrustedKeys: ring})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := readAll(t, find(t, found, kind).Registration, connect.Config{Kind: kind})
	if err != io.EOF || len(rows) != 1 || rows[0][0] != "1" {
		t.Fatalf("got %v, %v; want one row and io.EOF", rows, err)
	}
}

// A signed script whose interpreter cannot be resolved is refused at load,
// and never run.
func TestAVerifiedScriptWithoutItsInterpreterIsRefused(t *testing.T) {
	dir := t.TempDir()
	exe := dir + "/artio-connector-lost"
	if err := os.WriteFile(exe, []byte("#!/no/such/interpreter\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	key, ring := throwawayKey(t)
	sign(t, exe, key, trust.Capabilities{})
	_, err := LoadWith(dir, Options{TrustedKeys: ring, Sandbox: SandboxOff})
	if err == nil || !strings.Contains(err.Error(), "is refused, and was not run: its #! interpreter") {
		t.Fatalf("got %v, want the script refused for its interpreter", err)
	}
}
