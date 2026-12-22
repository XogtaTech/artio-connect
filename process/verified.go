// SPDX-License-Identifier: Apache-2.0

package process

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/xogtatech/artio-connect/trust"
)

// Running exactly the bytes a signature vouched for.
//
// A verified executable is hashed again before every run, and what runs is
// the bytes that hash covered, not whatever the path names a moment later:
// see executable.command. This file holds the pieces: the hash with the
// file's first line, the verified descriptor, the verified copy, and the
// interpreter of a "#!" script. The sealed in-memory copy of a script on
// Linux is sealedCopy, in sandbox_linux.go.

// maxShebang is the longest "#!" line read, newline included. Linux reads
// at most 256 bytes of it.
const maxShebang = 256

// copyDirName is the directory, inside a run's private directory, that
// holds the verified copy.
const copyDirName = ".artio-connector-exe"

// fileSHA256Head hashes the file at path and returns the hash with the
// file's first bytes, read in the same pass: what is learned from the head
// (that it is a script, and its interpreter) is part of what was hashed.
func fileSHA256Head(path string) (string, []byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a connector candidate in the platform's own connectors directory
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	h := sha256.New()
	head := make([]byte, maxShebang)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return "", nil, err
	}
	head = head[:n]
	h.Write(head)
	if _, err := io.Copy(h, f); err != nil {
		return "", nil, err
	}

	return hex.EncodeToString(h.Sum(nil)), head, nil
}

// openVerified opens the executable, hashes it through the descriptor, and
// returns the descriptor when the hash is the verified one.
func (x *executable) openVerified() (*os.File, error) {
	f, err := os.Open(x.path)
	if err != nil {
		return nil, err
	}
	sum, err := trust.ReaderSHA256(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if sum != x.sum {
		_ = f.Close()
		return nil, changed(sum, x.sum)
	}

	return f, nil
}

// verifiedCopy copies the executable into a directory of its own inside the
// run's private directory, hashes the copy, and returns its path when the
// hash is the verified one. The run's directory is the platform's, mode
// 0700, and removed when the run ends.
func (x *executable) verifiedCopy(runDir string, mode os.FileMode) (string, error) {
	dir := filepath.Join(runDir, copyDirName)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, filepath.Base(x.path))
	src, err := os.Open(x.path)
	if err != nil {
		return "", err
	}
	defer src.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G302 G304 -- a new file in the run's own 0700 directory; mode is 0700 for a program, 0600 for a script
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, src); err != nil {
		_ = out.Close()
		return "", err
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	// The copy itself is what runs, so the copy is what is checked.
	sum, err := trust.FileSHA256(dst)
	if err != nil {
		return "", err
	}
	if sum != x.sum {
		return "", changed(sum, x.sum)
	}

	return dst, nil
}

func changed(got, want string) error {
	return fmt.Errorf("%w: SHA-256 %s, signed %s; restart the platform to verify it again", errChanged, got, want)
}

// isScript says the file starts with "#!". Windows does not run those.
func isScript(head []byte) bool {
	return runtime.GOOS != "windows" && bytes.HasPrefix(head, []byte("#!"))
}

// pinInterpreter reads a script's "#!" line as Linux does — the interpreter,
// then at most one argument, the rest of the line with surrounding blanks
// removed — and resolves it once, so that every run uses the same program:
//
//   - the interpreter must be an absolute path to an executable file;
//   - "#!/usr/bin/env NAME" is resolved here, against the PATH connectors
//     are given, to NAME's absolute path, and that is run directly. An env
//     line with options ("-S ...") is left to env.
//
// The interpreter is a program of the system's, outside the connectors
// directory; the signature covers the script, including this line.
func pinInterpreter(head []byte, env []string) ([]string, error) {
	line, _, ok := bytes.Cut(head[2:], []byte("\n"))
	if !ok {
		return nil, fmt.Errorf("its #! line is longer than %d bytes, or does not end", maxShebang)
	}
	text := strings.Trim(strings.TrimSuffix(string(line), "\r"), " \t")
	interp, arg := text, ""
	if i := strings.IndexAny(text, " \t"); i >= 0 {
		interp, arg = text[:i], strings.Trim(text[i+1:], " \t")
	}
	if interp == "" {
		return nil, errors.New("its #! line names no interpreter")
	}
	if !filepath.IsAbs(interp) {
		return nil, fmt.Errorf("its #! interpreter %q is not an absolute path", interp)
	}
	if err := executableFile(interp); err != nil {
		return nil, fmt.Errorf("its #! interpreter: %w", err)
	}
	if filepath.Base(interp) == "env" && arg != "" && !strings.HasPrefix(arg, "-") && !strings.ContainsAny(arg, " \t") {
		resolved, err := lookPathIn(arg, env)
		if err != nil {
			return nil, fmt.Errorf("its #! line runs %s through env: %w", arg, err)
		}

		return []string{resolved}, nil
	}
	if arg == "" {
		return []string{interp}, nil
	}

	return []string{interp, arg}, nil
}

// lookPathIn finds name in env's PATH, skipping relative entries: a
// connector's interpreter is never found in its working directory.
func lookPathIn(name string, env []string) (string, error) {
	if strings.ContainsRune(name, filepath.Separator) {
		return "", fmt.Errorf("%q is not a plain program name", name)
	}
	path := ""
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			path = v
		}
	}
	for _, d := range filepath.SplitList(path) {
		if !filepath.IsAbs(d) {
			continue
		}
		p := filepath.Join(d, name)
		if executableFile(p) == nil {
			return p, nil
		}
	}

	return "", fmt.Errorf("%s is not on the PATH connectors are given", name)
}

func executableFile(p string) error {
	info, err := os.Stat(p)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not an executable file", p)
	}

	return nil
}
