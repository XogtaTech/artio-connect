// SPDX-License-Identifier: Apache-2.0

package process

import (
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
	// SandboxEnv is "on" (the default), "strict", "strict-degraded" or
	// "off".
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
	// SandboxStrict refuses a connector unless every restriction the
	// sandbox makes can be applied: seccomp, and Landlock ABI 6 or later
	// (Linux 6.12+), which has every right the sandbox uses — truncation,
	// TCP ports, device ioctls, signal and abstract-socket scoping — but
	// RESOLVE_UNIX (ABI 9, Linux 7.1). Below ABI 9 strict closes Unix
	// sockets with seccomp instead: none at all, rather than none by path.
	// The refusal names the kernel's ABI, the ABI needed and each right
	// missing. Outside Linux it refuses every connector.
	SandboxStrict
	// SandboxStrictDegraded is strict for a kernel below Landlock ABI 6,
	// chosen by the operator and never automatically: it needs Landlock and
	// seccomp (and Landlock's network rules for a tcp-ports manifest), applies
	// every Landlock right the kernel has, and has seccomp stand in for what
	// it can of the rest — truncate(2) and read-only O_TRUNC opens refused
	// before ABI 3, signals only to the connector's own process before ABI 6,
	// no Unix socket before ABI 9. Device ioctls before ABI 5 stay
	// unrestricted. Connector.Sandbox records each right not enforced and
	// each one seccomp stands in for. On ABI 6 or later it is strict.
	// Outside Linux it refuses every connector.
	//
	// The platform logs one WARNING for it, the first time a connector is
	// loaded, naming the kernel's ABI and only the rights that ABI leaves to
	// seccomp or leaves unenforced (on ABI 6 to 8, RESOLVE_UNIX alone, as in
	// strict; from ABI 9, none, and no warning).
	SandboxStrictDegraded
)

func (m SandboxMode) String() string {
	switch m {
	case SandboxOff:
		return "off"
	case SandboxStrict:
		return "strict"
	case SandboxStrictDegraded:
		return "strict-degraded"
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
	case "strict-degraded":
		return SandboxStrictDegraded, nil
	}

	return SandboxOn, fmt.Errorf("%s=%q: want on, strict, strict-degraded or off", SandboxEnv, s)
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

	// MaxScriptBytes is the largest verified "#!" script connector the
	// platform runs; 0 is DefaultMaxScriptBytes, and a negative value is
	// refused with ErrNegativeLimit. On Linux each run copies
	// the script into a sealed in-memory file, so this bounds the memory a
	// run can take for it. A larger script is refused with
	// ErrScriptTooLarge, at load and, on Linux, by every run's copy. It is
	// the platform's own setting: no environment variable or connector
	// changes it.
	MaxScriptBytes int64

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

// SandboxReport is what the sandbox applies to every run of a connector, as
// decided when it was loaded: for a platform's evidence (Connector.Sandbox).
type SandboxReport struct {
	// Mode is the mode it was loaded in: "on", "strict", "strict-degraded"
	// or "off".
	Mode string `json:"mode"`
	// OS is the operating system (runtime.GOOS); outside Linux there is no
	// sandbox.
	OS string `json:"os"`
	// LandlockABI is the kernel's Landlock ABI version; 0 without Landlock.
	LandlockABI int `json:"landlock_abi"`
	// Seccomp says the seccomp filter is applied.
	Seccomp bool `json:"seccomp"`
	// NotEnforced names each restriction the sandbox makes on a capable
	// kernel that is not enforced on this one, with what it leaves open.
	// Empty in strict mode.
	NotEnforced []string `json:"not_enforced,omitempty"`
	// Substituted names each Landlock right this kernel lacks for which
	// seccomp stands in (strict and strict-degraded), and how.
	Substituted []string `json:"substituted,omitempty"`
	// Note is the line the platform logged.
	Note string `json:"note"`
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

	// report says what box is.
	report SandboxReport

	// interp is, for a verified "#!" script, the interpreter and its
	// optional argument, read from the signed first line and resolved once,
	// here: each run gives the interpreter a verified copy of the script
	// (see verified.go). Nil for a program, and when nothing was verified.
	interp []string

	// maxScript bounds the copy of a verified script each run makes
	// (Options.MaxScriptBytes).
	maxScript int64
}

// strictLandlockABI is the Landlock ABI strict mode needs (Linux 6.12).
const strictLandlockABI = 6

// DefaultMaxScriptBytes is Options.MaxScriptBytes when it is 0: 16 MiB, far
// more than any script connector needs.
const DefaultMaxScriptBytes int64 = 16 << 20

// ErrScriptTooLarge is the error, wrapped, for a verified script connector
// larger than Options.MaxScriptBytes.
var ErrScriptTooLarge = errors.New("the script connector is larger than Options.MaxScriptBytes allows")

// ErrNegativeLimit is the error, wrapped and naming the field, for an
// Options limit below zero. Zero is the limit's default; a negative value is
// refused by LoadWith and RegisterDirWith rather than read as the default.
var ErrNegativeLimit = errors.New("a negative limit is not allowed (0 is the default)")

// validate refuses a negative limit.
func (o Options) validate() error {
	if o.MaxScriptBytes < 0 {
		return fmt.Errorf("process.Options.MaxScriptBytes is %d: %w", o.MaxScriptBytes, ErrNegativeLimit)
	}

	return nil
}

func (o Options) maxScriptBytes() int64 {
	if o.MaxScriptBytes != 0 {
		return o.MaxScriptBytes
	}

	return DefaultMaxScriptBytes
}

func scriptTooLarge(size, limit int64) error {
	return fmt.Errorf("%w: more than %d bytes (%d)", ErrScriptTooLarge, limit, size)
}

// degradedWarned holds the strict-degraded warnings already logged: each is
// logged once per process, not once per connector, since what it names is
// the kernel's and the same for every connector.
var (
	degradedMu     sync.Mutex
	degradedWarned = map[string]bool{}
)

// degradedWarning is the strict-degraded startup warning for report: the
// kernel's Landlock ABI and only the rights that ABI leaves to seccomp or
// leaves unenforced. "" when there are none (ABI 9 or later).
func degradedWarning(report SandboxReport) string {
	if report.Mode != SandboxStrictDegraded.String() || len(report.NotEnforced)+len(report.Substituted) == 0 {
		return ""
	}
	var parts []string
	if len(report.NotEnforced) > 0 {
		parts = append(parts, "NOT enforced: "+strings.Join(report.NotEnforced, "; "))
	}
	if len(report.Substituted) > 0 {
		parts = append(parts, "enforced by seccomp instead of Landlock: "+strings.Join(report.Substituted, "; "))
	}
	same := ""
	if len(report.NotEnforced) == 0 && report.LandlockABI >= strictLandlockABI {
		same = " (the same as strict on this kernel)"
	}

	return fmt.Sprintf("WARNING: %s=strict-degraded on Landlock ABI %d%s, for every connector: %s",
		SandboxEnv, report.LandlockABI, same, strings.Join(parts, "; "))
}

// warnDegraded logs report's strict-degraded warning, once per process.
func warnDegraded(report SandboxReport) {
	w := degradedWarning(report)
	if w == "" {
		return
	}
	degradedMu.Lock()
	seen := degradedWarned[w]
	degradedWarned[w] = true
	degradedMu.Unlock()
	if !seen {
		logLine(w)
	}
}

// unsignedWarning is printed once per process when connectors run without
// signature checks.
var unsignedWarning sync.Once

// prepare decides how the executable at path is run: it verifies its
// signature when keys are trusted, and plans its sandbox. It runs nothing.
// The line it logs says both.
func prepare(path string, opts Options) (*executable, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	x := &executable{path: path}
	var caps trust.Capabilities
	sig := "signature not checked"
	if opts.TrustedKeys.Len() > 0 {
		sum, head, err := fileSHA256Head(path)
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
		if isScript(head) {
			// The interpreter comes from the bytes the signature covers.
			interp, err := pinInterpreter(head, platformEnv())
			if err != nil {
				return nil, fmt.Errorf("connector %s is refused, and was not run: %w", path, err)
			}
			x.interp = interp
			if info, err := os.Stat(path); err != nil {
				return nil, fmt.Errorf("connector %s: %w", path, err)
			} else if limit := opts.maxScriptBytes(); info.Size() > limit {
				return nil, fmt.Errorf("connector %s is refused, and was not run: %w", path, scriptTooLarge(info.Size(), limit))
			}
			x.maxScript = opts.maxScriptBytes()
			sig += fmt.Sprintf("; script, run by %s", strings.Join(interp, " "))
		}
	} else if !opts.DigestsPinned {
		unsignedWarning.Do(func() {
			logLine(fmt.Sprintf("warning: connector signatures are not checked (%s is not set); "+
				"any executable in the connectors directory is run", TrustedKeysEnv))
		})
	}
	box, report, err := planSandbox(path, caps, x.sum != "", opts)
	if err != nil {
		return nil, fmt.Errorf("connector %s is refused, and was not run: %w", path, err)
	}
	x.box, x.report = box, report
	logLine(fmt.Sprintf("connector %s: %s; %s", filepath.Base(path), sig, report.Note))
	warnDegraded(report)

	return x, nil
}

func logLine(s string) {
	logMu.Lock()
	defer logMu.Unlock()
	_, _ = io.WriteString(logOutput, s+"\n")
}

// command makes the command for one run of verb in dir, with env. The
// returned function is called once the command has started, or failed to.
//
// When the executable was verified, what runs is exactly the bytes that were
// hashed, and a file whose hash no longer matches is refused:
//
//   - a program on Linux is hashed through an open descriptor, and that
//     descriptor is what is executed (execveat in the sandbox,
//     /proc/self/fd/3 without it), so replacing the file at its path after the
//     check changes nothing;
//   - a program elsewhere is copied into the run's private directory, the
//     copy is hashed, and the copy is executed;
//   - a "#!" script is copied, on Linux into a sealed memfd handed to the
//     interpreter as /proc/self/fd/3 (nothing can change it after the
//     check), elsewhere into the run's private directory; the copy is
//     hashed, and the interpreter its signed first line names, resolved
//     when it was loaded, is run on it.
//
// On Linux the executed descriptor is the installed file itself: a process
// that may write that file could rewrite it in place between the check and
// the exec (once it runs, the kernel refuses writes to it). Installing
// connectors read-only to the platform's account closes that; see
// docs/design/connector-trust.md.
//
// When nothing was verified there are no verified bytes to hold to, and the
// path is run.
func (x *executable) command(verb, dir string, env []string) (*exec.Cmd, func(), error) {
	done := func() {}
	switch {
	case x.sum == "":
		argv := []string{x.path, verb}
		if x.box != nil {
			return x.box.command(x.path, argv, dir, env, nil, false), done, nil
		}

		return plainCommand(x.path, argv, env), done, nil

	case x.interp != nil && scriptByDescriptor:
		f, err := sealedCopy(x.path, x.sum, x.maxScript)
		if err != nil {
			return nil, nil, err
		}
		done = func() { _ = f.Close() }
		argv := append(append(make([]string, 0, len(x.interp)+2), x.interp...), descriptorPath, verb)
		if x.box != nil {
			return x.box.command(x.interp[0], argv, dir, env, f, false), done, nil
		}
		cmd := plainCommand(x.interp[0], argv, env)
		cmd.ExtraFiles = []*os.File{f}

		return cmd, done, nil

	case x.interp != nil:
		script, err := x.verifiedCopy(dir, 0o600)
		if err != nil {
			return nil, nil, err
		}
		argv := append(append(make([]string, 0, len(x.interp)+2), x.interp...), script, verb)
		if x.box != nil {
			return x.box.command(x.interp[0], argv, dir, env, nil, false), done, nil
		}

		return plainCommand(x.interp[0], argv, env), done, nil

	case execByDescriptor:
		f, err := x.openVerified()
		if err != nil {
			return nil, nil, err
		}
		done = func() { _ = f.Close() }
		argv := []string{x.path, verb}
		if x.box != nil {
			return x.box.command(x.path, argv, dir, env, f, true), done, nil
		}
		cmd := plainCommand(descriptorPath, argv, env)
		cmd.ExtraFiles = []*os.File{f}

		return cmd, done, nil

	default:
		exe, err := x.verifiedCopy(dir, 0o700)
		if err != nil {
			return nil, nil, err
		}

		return plainCommand(exe, []string{x.path, verb}, env), done, nil
	}
}

// plainCommand runs exe with argv and env, outside any sandbox. exe is the
// connector the loader found in its directory, a verified copy of it, or the
// interpreter its signed "#!" line names; argv carries no shell.
func plainCommand(exe string, argv, env []string) *exec.Cmd {
	cmd := exec.Command(exe) // #nosec G204 -- a connector from the platform's own directory, its verified copy or descriptor, or its signed interpreter; argv, no shell // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- same reason
	cmd.Args = argv
	cmd.Env = env

	return cmd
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
