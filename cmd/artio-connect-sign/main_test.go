// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestKeygenSignVerify(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "throwaway")
	exe := filepath.Join(dir, "artio-connector-demo")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := run([]string{"keygen", "-out", key, "-comment", "test"}, &out, &errs); code != 0 {
		t.Fatalf("keygen: %s", errs.String())
	}
	if code := run([]string{"keygen", "-out", key}, &out, &errs); code == 0 {
		t.Error("keygen overwrote an existing key")
	}
	if code := run([]string{"sign", "-key", key + ".key", "-version", "1.0.0", "-network", "tcp-ports",
		"-tcp-port", "5432", exe}, &out, &errs); code != 0 {
		t.Fatalf("sign: %s", errs.String())
	}
	out.Reset()
	if code := run([]string{"verify", "-keys", key + ".pub", exe}, &out, &errs); code != 0 {
		t.Fatalf("verify: %s", errs.String())
	}
	if !strings.Contains(out.String(), "demo 1.0.0") || !strings.Contains(out.String(), "tcp-ports [5432]") {
		t.Errorf("verify printed %q", out.String())
	}
	_ = os.WriteFile(exe, []byte("#!/bin/sh\necho changed\n"), 0o755)
	errs.Reset()
	if code := run([]string{"verify", "-keys", key + ".pub", exe}, &out, &errs); code == 0 {
		t.Error("verify passed a changed executable")
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(key+".key", 0o644)
		errs.Reset()
		if code := run([]string{"sign", "-key", key + ".key", "-version", "1", exe}, &out, &errs); code == 0 ||
			!strings.Contains(errs.String(), "can be read by others") {
			t.Errorf("signed with a world-readable key: %s", errs.String())
		}
	}
}
