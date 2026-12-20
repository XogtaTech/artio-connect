// SPDX-License-Identifier: Apache-2.0

package process

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xogtatech/artio-connect/trust"
)

// swapBeforeStart makes the next start of a connector, after its command
// was made and so after the verified executable was checked, replace the
// file at its path by calling swap once.
func swapBeforeStart(t *testing.T, swap func(path string)) {
	t.Helper()
	done := false
	beforeStart = func(path string) {
		if !done {
			done = true
			swap(path)
		}
	}
	t.Cleanup(func() { beforeStart = nil })
}

// impostor is what a swap puts in place of a verified connector: on Unix a
// script that leaves a marker and fails, on Windows bytes that are no
// program. Either way, a run of it fails the describe.
func impostor(t *testing.T) (body []byte, marker string) {
	t.Helper()
	marker = filepath.Join(t.TempDir(), "impostor-ran")
	if runtime.GOOS == "windows" {
		return []byte("not the verified program"), marker
	}

	return []byte("#!/bin/sh\ntouch '" + marker + "'\nexit 1\n"), marker
}

// runModes are the sandbox modes a verified connector is run in: off, and
// on, which on Linux is the sandbox launcher and elsewhere no sandbox.
var runModes = []SandboxMode{SandboxOff, SandboxOn}

// Replacing a verified connector between the check and the exec cannot
// change what runs: the bytes that were hashed are what is executed. The
// file at the path did change, so the next run is refused.
func TestReplacingAVerifiedConnectorCannotChangeWhatRuns(t *testing.T) {
	type swap struct {
		name string
		do   func(t *testing.T, path string, body []byte)
	}
	swaps := []swap{{"replaced by rename", func(t *testing.T, path string, body []byte) {
		tmp := path + "-new"
		if err := os.WriteFile(tmp, body, 0o755); err != nil {
			t.Error(err)
			return
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Error(err)
		}
	}}}
	if !execByDescriptor {
		// A copy is run, so a file rewritten in place cannot reach the run
		// either. (On Linux the descriptor is run: the file's own write
		// permission is what keeps its contents, see connector-trust.md.)
		swaps = append(swaps, swap{"rewritten in place", func(t *testing.T, path string, body []byte) {
			if err := os.WriteFile(path, body, 0o755); err != nil {
				t.Error(err)
			}
		}})
	}
	for _, mode := range runModes {
		for _, s := range swaps {
			t.Run(mode.String()+"/"+s.name, func(t *testing.T) {
				dir, exe := installed(t)
				key, ring := throwawayKey(t)
				sign(t, exe, key, trust.Capabilities{})
				body, marker := impostor(t)
				swapBeforeStart(t, func(path string) { s.do(t, path, body) })
				found, err := LoadWith(dir, Options{TrustedKeys: ring, Sandbox: mode})
				if err != nil {
					t.Fatalf("the describe after the swap failed, so the swapped-in file ran: %v", err)
				}
				c := find(t, found, "test-env")
				if fileExists(marker) {
					t.Fatal("the file swapped in after the check was run")
				}
				if _, err := probeRows(t, c, nil); !errors.Is(err, errChanged) {
					t.Fatalf("the next run gave %v, want the changed file refused", err)
				}
			})
		}
	}
}

// What a verified run executes, and where.
func TestAVerifiedConnectorRunsTheBytesThatWereChecked(t *testing.T) {
	_, exe := installed(t)
	key, ring := throwawayKey(t)
	sign(t, exe, key, trust.Capabilities{})
	x, err := prepare(exe, Options{TrustedKeys: ring, Sandbox: SandboxOff})
	if err != nil {
		t.Fatal(err)
	}
	runDir := t.TempDir()
	cmd, done, err := x.command("describe", runDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if cmd.Args[0] != exe {
		t.Errorf("argv[0] %q, want the connector's path %q", cmd.Args[0], exe)
	}
	if execByDescriptor {
		if cmd.Path != descriptorPath || len(cmd.ExtraFiles) != 1 {
			t.Fatalf("ran %s with %d extra files, want the verified descriptor", cmd.Path, len(cmd.ExtraFiles))
		}
		return
	}
	want := filepath.Join(runDir, copyDirName, filepath.Base(exe))
	if cmd.Path != want {
		t.Fatalf("ran %s, want the verified copy %s", cmd.Path, want)
	}
	sum, _ := trust.FileSHA256(want)
	if sum != x.sum {
		t.Error("the copy is not the verified file")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Dir(want))
		if err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("the copy's directory: %v, mode %v; want 0700", err, info.Mode().Perm())
		}
	}
}

// Without trusted keys nothing is verified, and the path is what runs.
func TestAnUnverifiedConnectorRunsByPath(t *testing.T) {
	_, exe := installed(t)
	x, err := prepare(exe, Options{Sandbox: SandboxOff})
	if err != nil {
		t.Fatal(err)
	}
	cmd, done, err := x.command("describe", t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if cmd.Path != exe {
		t.Errorf("ran %s, want %s", cmd.Path, exe)
	}
}

func TestPinInterpreter(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not run #! scripts")
	}
	sh := "/bin/sh"
	envPath := []string{"PATH=relative:" + filepath.Dir(sh)}
	cases := []struct {
		line string
		want []string
		err  string
	}{
		{"#!/bin/sh\n", []string{sh}, ""},
		{"#! /bin/sh  -e \n", []string{sh, "-e"}, ""},
		{"#!/bin/sh\t-e -u\n", []string{sh, "-e -u"}, ""},
		{"#!/usr/bin/env sh\n", []string{filepath.Join(filepath.Dir(sh), "sh")}, ""},
		{"#!/usr/bin/env -S sh -e\n", []string{"/usr/bin/env", "-S sh -e"}, ""},
		{"#!sh\n", nil, "not an absolute path"},
		{"#!\n", nil, "names no interpreter"},
		{"#!/no/such/interpreter\n", nil, "interpreter"},
		{"#!/usr/bin/env no-such-program-artio\n", nil, "not on the PATH"},
		{"#!/bin/sh" + strings.Repeat(" ", maxShebang), nil, "longer than"},
	}
	for _, c := range cases {
		head := []byte(c.line)
		if len(head) > maxShebang {
			head = head[:maxShebang]
		}
		got, err := pinInterpreter(head, envPath)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q: got %v, %v; want an error saying %q", c.line, got, err, c.err)
			}
			continue
		}
		if err != nil || strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%q: got %q, %v; want %q", c.line, got, err, c.want)
		}
	}
}
