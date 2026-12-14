// SPDX-License-Identifier: Apache-2.0

package process

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/xogtatech/artio-connect/trust"
)

// The environment variables OptionsFromEnv reads. See
// docs/design/connector-trust.md.
const (
	// TrustedKeysEnv names a file of trusted public keys, or a directory of
	// *.pub files. When it is set every connector must carry a valid
	// signature by one of them.
	TrustedKeysEnv = "ARTIO_CONNECTORS_TRUSTED_KEYS"
	// SandboxEnv is "on" (the default), "strict" or "off".
	SandboxEnv = "ARTIO_CONNECTORS_SANDBOX"
	// SandboxReadEnv lists further paths, separated as PATH is, that a
	// sandboxed connector may read: a TLS CA file, say.
	SandboxReadEnv = "ARTIO_CONNECTORS_SANDBOX_READ"
)

// SandboxMode says whether connectors run in the sandbox.
type SandboxMode int

const (
	// SandboxOn applies what the kernel supports and says what that was.
	// It is the default. Outside Linux there is no sandbox, and this says
	// so once.
	SandboxOn SandboxMode = iota
	// SandboxOff runs connectors without the sandbox.
	SandboxOff
	// SandboxStrict refuses a connector unless Landlock and seccomp can both
	// be applied, and Landlock's network rules when its manifest restricts
	// the network. Outside Linux it refuses every connector.
	SandboxStrict
)

func (m SandboxMode) String() string {
	switch m {
	case SandboxOff:
		return "off"
	case SandboxStrict:
		return "strict"
	}

	return "on"
}

// ParseSandboxMode reads SandboxEnv's value; empty is SandboxOn.
func ParseSandboxMode(s string) (SandboxMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "on":
		return SandboxOn, nil
	case "off":
		return SandboxOff, nil
	case "strict":
		return SandboxStrict, nil
	}

	return SandboxOn, fmt.Errorf("%s=%q: want on, strict or off", SandboxEnv, s)
}

// Options are how a platform runs the connectors it loads.
type Options struct {
	// TrustedKeys, when it holds any key, makes a signature by one of them
	// a condition of running a connector at all. Nil or empty: signatures
	// are not checked.
	TrustedKeys *trust.KeyRing

	// Sandbox is the sandbox mode. The zero value is SandboxOn.
	Sandbox SandboxMode

	// SandboxRead are further absolute paths a sandboxed connector may
	// read.
	SandboxRead []string

	// DigestsPinned says the platform has already checked every candidate
	// against digests of its own (artio-extract's ARTIO_CONNECTORS_ALLOW),
	// so the warning that signatures are not checked is not printed.
	DigestsPinned bool
}

// OptionsFromEnv reads TrustedKeysEnv, SandboxEnv and SandboxReadEnv. A
// trusted-keys path that cannot be read, or holds no keys, is an error: a
// platform told to check signatures never falls back to checking none.
func OptionsFromEnv() (Options, error) {
	var o Options
	if path := os.Getenv(TrustedKeysEnv); path != "" {
		ring, err := trust.LoadKeyRing(path)
		if err != nil {
			return Options{}, fmt.Errorf("%s: %w", TrustedKeysEnv, err)
		}
		o.TrustedKeys = ring
	}
	mode, err := ParseSandboxMode(os.Getenv(SandboxEnv))
	if err != nil {
		return Options{}, err
	}
	o.Sandbox = mode
	for _, p := range filepath.SplitList(os.Getenv(SandboxReadEnv)) {
		if p == "" {
			continue
		}
		if !filepath.IsAbs(p) {
			return Options{}, fmt.Errorf("%s: %q is not an absolute path", SandboxReadEnv, p)
		}
		o.SandboxRead = append(o.SandboxRead, filepath.Clean(p))
	}

	return o, nil
}

// executable is a connector executable as the platform runs it: where it
// is, what was verified about it, and the sandbox it runs in.
type executable struct {
	path string

	// sum is the SHA-256 a trusted signature vouched for; "" when
	// signatures are not checked. Every run checks the file against it.
	sum string

	// box is the sandbox each run gets; nil runs the executable directly.
	box *sandboxPlan
}

// unsignedWarning is printed once per process when connectors run without
// signature checks.
var unsignedWarning sync.Once

// prepare decides how the executable at path is run: it verifies its
// signature when keys are trusted, and plans its sandbox. It runs nothing.
// The line it logs says both.
func prepare(path string, opts Options) (*executable, error) {
	x := &executable{path: path}
	var caps trust.Capabilities
	sig := "signature not checked"
	if opts.TrustedKeys.Len() > 0 {
		sum, err := trust.FileSHA256(path)
		if err != nil {
			return nil, fmt.Errorf("connector %s: %w", path, err)
		}
		m, key, err := trust.VerifyFile(path, sum, opts.TrustedKeys)
		if err != nil {
			return nil, fmt.Errorf("connector %s is refused, and was not run: %w (%s is set, so every "+
				"connector needs a valid %s signature by a trusted key)", path, err, TrustedKeysEnv, trust.SignatureSuffix)
		}
		x.sum, caps = sum, m.Capabilities
		sig = fmt.Sprintf("signature verified (%s %s, key %s)", m.Name, m.Version, key.ID())
	} else if !opts.DigestsPinned {
		unsignedWarning.Do(func() {
			logLine(fmt.Sprintf("warning: connector signatures are not checked (%s is not set); "+
				"any executable in the connectors directory is run", TrustedKeysEnv))
		})
	}
	box, note, err := planSandbox(path, caps, opts)
	if err != nil {
		return nil, fmt.Errorf("connector %s is refused, and was not run: %w", path, err)
	}
	x.box = box
	logLine(fmt.Sprintf("connector %s: %s; %s", filepath.Base(path), sig, note))

	return x, nil
}

func logLine(s string) {
	logMu.Lock()
	defer logMu.Unlock()
	_, _ = io.WriteString(logOutput, s+"\n")
}

// command makes the command for one run of verb in dir, with env. When the
// executable was verified, the file is hashed again first, and a file that
// changed since is refused. The returned function is called once the
// command has started, or failed to.
func (x *executable) command(verb, dir string, env []string) (*exec.Cmd, func(), error) {
	var f *os.File
	done := func() {}
	elf := false
	if x.sum != "" {
		var err error
		f, err = os.Open(x.path)
		if err != nil {
			return nil, nil, err
		}
		var head [4]byte
		n, _ := io.ReadFull(f, head[:])
		elf = n == 4 && bytes.Equal(head[:], []byte("\x7fELF"))
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			f.Close()
			return nil, nil, err
		}
		sum, err := trust.ReaderSHA256(f)
		if err != nil {
			f.Close()
			return nil, nil, err
		}
		if sum != x.sum {
			f.Close()
			return nil, nil, fmt.Errorf("%w: SHA-256 %s, signed %s; restart the platform to verify it again",
				errChanged, sum, x.sum)
		}
		done = func() { _ = f.Close() }
	}
	if x.box == nil {
		cmd := exec.Command(x.path, verb)
		cmd.Env = env

		return cmd, done, nil
	}
	if !elf {
		// A script is run by path: its interpreter must open it by name.
		f = nil
	}

	return x.box.command(x.path, verb, dir, env, f), done, nil
}

var errChanged = errors.New("the executable has changed since its signature was verified")

// sandboxEnv is env with HOME and TMPDIR pointed at the run's own
// directory, the only place a sandboxed connector may write.
func sandboxEnv(env []string, dir string) []string {
	out := make([]string, 0, len(env)+2)
	for _, kv := range env {
		if strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "TMPDIR=") {
			continue
		}
		out = append(out, kv)
	}

	out = append(out, "HOME="+dir, "TMPDIR="+dir)
	sort.Strings(out)

	return out
}
