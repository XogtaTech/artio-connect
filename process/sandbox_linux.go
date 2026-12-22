// SPDX-License-Identifier: Apache-2.0

package process

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/xogtatech/artio-connect/trust"
)

// The sandbox launcher.
//
// Go cannot run code in a child between fork and exec, so a connector is not
// started directly: the platform starts itself again (/proc/self/exe) with
// argv[0] set to sandboxArg0 and the plan in the environment variable
// sandboxPlanEnv. This package's init recognises that, applies the plan on
// its own OS thread — Landlock, seccomp and no_new_privs are per thread and
// survive execve — and executes the connector from that thread. Every
// program that uses this package is therefore its own launcher.
//
// The plan is decided in the platform, once per executable, from what the
// kernel supports; the launcher applies exactly that and fails the run if any
// part of it fails, so what the platform logged is what every run got.
const (
	sandboxArg0    = "artio-connect-sandbox"
	sandboxPlanEnv = "ARTIO_CONNECT_SANDBOX_PLAN"
	// exitSandbox is the launcher's exit status when it could not apply the
	// plan or execute the connector.
	exitSandbox = 125
)

func init() {
	if len(os.Args) == 0 || os.Args[0] != sandboxArg0 {
		return
	}
	runtime.LockOSThread()
	err := launch()
	fmt.Fprintf(os.Stderr, "artio-connect sandbox: %v\n", err)
	os.Exit(exitSandbox)
}

// sandboxPlan is what the launcher applies. The members after the first
// block are per run.
type sandboxPlan struct {
	FSHandled  uint64   `json:"fs_handled,omitempty"`  // Landlock filesystem rights handled; 0: no Landlock
	NetHandled uint64   `json:"net_handled,omitempty"` // Landlock network rights handled
	Scoped     uint64   `json:"scoped,omitempty"`      // Landlock scopes
	ReadExec   []string `json:"read_exec,omitempty"`   // read and execute beneath
	Read       []string `json:"read,omitempty"`        // read beneath
	TCPPorts   []uint16 `json:"tcp_ports,omitempty"`   // TCP connect allowed, with NetHandled
	Seccomp    bool     `json:"seccomp,omitempty"`
	// UnixOnly adds to the seccomp filter: socket() for any family but
	// AF_UNIX fails, so no TCP, UDP, raw, packet or netlink socket can be
	// made. A signed manifest's network "none".
	UnixOnly bool `json:"unix_only,omitempty"`
	// NoUnix adds to the seccomp filter: socket() for AF_UNIX fails too, and
	// socketpair() for datagrams (which can be sent to a named socket).
	// Strict mode's stand-in for Landlock's RESOLVE_UNIX on kernels before
	// ABI 9: without it a connector could connect to any Unix socket the
	// account can reach by path.
	NoUnix bool `json:"no_unix,omitempty"`
	// NoTruncate adds to the seccomp filter: truncate(2), which names a path
	// Landlock before ABI 3 does not check, fails. strict-degraded's
	// stand-in for Landlock's TRUNCATE.
	NoTruncate bool `json:"no_truncate,omitempty"`
	// OwnSignals adds to the seccomp filter: kill, tgkill, rt_sigqueueinfo
	// and rt_tgsigqueueinfo only to the launcher's own pid, which the
	// connector keeps across exec; tkill and pidfd_send_signal fail.
	// strict-degraded's stand-in for Landlock's signal scope.
	OwnSignals bool `json:"own_signals,omitempty"`

	Exe   string   `json:"exe"`
	Argv  []string `json:"argv"`
	Dir   string   `json:"dir"`              // the private directory: read, write, the working directory
	ExeFD bool     `json:"exe_fd,omitempty"` // fd 3 is the verified executable; run it, not Exe
}

// execByDescriptor says a verified executable is run from the descriptor it
// was hashed through, so that replacing the file at its path after the check
// cannot change what runs. Outside Linux a verified copy is run instead.
const execByDescriptor = true

// descriptorPath runs the file open at fd 3 of the new process: ExtraFiles'
// first entry. The kernel resolves it in the child, after the fork.
const descriptorPath = "/proc/self/fd/3"

// command is the launcher command for one run: it executes exe with argv,
// or, with exeFD, the file passed as fd (fd 3 in the new process). A file
// passed without exeFD (a verified script) stays open across the exec.
func (p *sandboxPlan) command(exe string, argv []string, dir string, env []string, fd *os.File, exeFD bool) *exec.Cmd {
	run := *p
	run.Exe, run.Argv, run.Dir, run.ExeFD = exe, argv, dir, exeFD && fd != nil
	plan, _ := json.Marshal(run) // nothing in it can fail to encode
	cmd := exec.Command("/proc/self/exe")
	cmd.Args = []string{sandboxArg0}
	cmd.Env = append(sandboxEnv(env, dir), sandboxPlanEnv+"="+string(plan))
	if fd != nil {
		cmd.ExtraFiles = []*os.File{fd}
	}

	return cmd
}

// scriptByDescriptor says a verified "#!" script is handed to its
// interpreter as a sealed in-memory copy, at descriptorPath: nothing, not
// even a process of the platform's own account, can change it between the
// check and the run. Outside Linux a verified copy on disk is used.
const scriptByDescriptor = true

// sealedCopy copies the file at path into a memfd, seals it against every
// change, hashes the sealed bytes and returns it when that is want. It
// copies at most limit bytes: a larger file is refused with
// ErrScriptTooLarge before more than that is held in memory.
func sealedCopy(path, want string, limit int64) (*os.File, error) {
	const name = "artio-connector-script"
	flags := unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING
	fd, err := unix.MemfdCreate(name, flags|unix.MFD_NOEXEC_SEAL) // never executed: the interpreter reads it
	if errors.Is(err, unix.EINVAL) {
		fd, err = unix.MemfdCreate(name, flags) // a kernel before 6.3, without MFD_NOEXEC_SEAL
	}
	if err != nil {
		return nil, fmt.Errorf("memfd_create: %w", err)
	}
	f := os.NewFile(uintptr(fd), "memfd:"+name) // #nosec G115 -- a descriptor memfd_create just returned
	src, err := os.Open(path)                   // #nosec G304 -- a verified connector in the platform's own connectors directory
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	defer src.Close()
	n, err := io.Copy(f, io.LimitReader(src, limit+1))
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if n > limit {
		_ = f.Close()
		return nil, scriptTooLarge(n, limit)
	}
	seals := unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, seals); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("sealing the copy: %w", err)
	}
	// The sealed bytes are what runs, so they are what is checked.
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, err
	}
	sum, err := trust.ReaderSHA256(f)
	if err == nil && sum != want {
		err = changed(sum, want)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	return f, nil
}

// Landlock rights, from the kernel's uapi (the values are ABI and do not
// change).
const (
	llExecute     = unix.LANDLOCK_ACCESS_FS_EXECUTE
	llWriteFile   = unix.LANDLOCK_ACCESS_FS_WRITE_FILE
	llReadFile    = unix.LANDLOCK_ACCESS_FS_READ_FILE
	llReadDir     = unix.LANDLOCK_ACCESS_FS_READ_DIR
	llTruncate    = 1 << 14
	llIoctlDev    = 1 << 15
	llResolveUnix = 1 << 16

	llNetBindTCP    = 1 << 0
	llNetConnectTCP = 1 << 1

	llScopeAbstractUnix = 1 << 0
	llScopeSignal       = 1 << 1

	llRulePathBeneath = 1
	llRuleNetPort     = 2

	// fileRights are the rights that apply to a file rather than a
	// directory; a rule on a file may grant only these.
	fileRights = llExecute | llWriteFile | llReadFile | llTruncate | llIoctlDev
)

// The paths a sandboxed connector may read and execute: programs and their
// libraries. Missing ones are skipped.
var systemReadExec = []string{"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/nix/store"}

// The paths it may read: what resolving a name, finding the system's
// certificates and time zones, and starting a Go, C, Python or Java runtime
// read. Not /proc in general: another process's environ is there. Its own
// /proc/self is, opened by the launcher, whose process the connector becomes.
var systemRead = []string{
	"/etc/resolv.conf", "/etc/hosts", "/etc/host.conf", "/etc/nsswitch.conf", "/etc/gai.conf",
	"/etc/services", "/etc/protocols", "/etc/passwd", "/etc/group", "/etc/localtime", "/etc/timezone",
	"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/alternatives", "/etc/mime.types",
	"/etc/ssl", "/etc/pki", "/etc/ca-certificates", "/etc/crypto-policies",
	"/proc/self", "/proc/cpuinfo", "/proc/meminfo", "/proc/stat",
	"/sys/fs/cgroup", "/sys/devices/system/cpu", "/sys/kernel/mm/transparent_hugepage",
	"/dev/urandom", "/dev/random", "/dev/zero",
}

// kernelSupport is what the running kernel offers, probed once.
type kernelSupport struct {
	abi     int    // Landlock ABI version; 0: none
	fs      uint64 // filesystem rights it can handle
	net     uint64 // network rights it can handle
	scoped  uint64 // scopes it can apply
	seccomp bool   // seccomp filters, on an architecture this package has a filter for
}

var (
	supportOnce sync.Once
	support     kernelSupport
)

func probeKernel() kernelSupport {
	supportOnce.Do(func() {
		abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
		if errno == 0 && int(abi) > 0 {
			support.abi = int(abi)
			// Each right on its own: a kernel refuses a ruleset that handles
			// one it does not know, so what it accepts is what it has.
			for bit := uint64(1); bit <= llResolveUnix; bit <<= 1 {
				if landlockAccepts(ruleset{fs: bit}) {
					support.fs |= bit
				}
			}
			for _, bit := range []uint64{llNetBindTCP, llNetConnectTCP} {
				if landlockAccepts(ruleset{fs: llReadFile, net: bit}) {
					support.net |= bit
				}
			}
			for _, bit := range []uint64{llScopeAbstractUnix, llScopeSignal} {
				if landlockAccepts(ruleset{fs: llReadFile, scoped: bit}) {
					support.scoped |= bit
				}
			}
		}
		if auditArch != 0 {
			_, err := unix.PrctlRetInt(unix.PR_GET_SECCOMP, 0, 0, 0, 0)
			support.seccomp = err == nil
		}
	})

	return support
}

// ruleset is struct landlock_ruleset_attr.
type ruleset struct{ fs, net, scoped uint64 }

func createRuleset(r ruleset) (int, error) {
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&r)), unsafe.Sizeof(r), 0)
	if errno != 0 {
		return -1, errno
	}

	return int(fd), nil
}

func landlockAccepts(r ruleset) bool {
	fd, err := createRuleset(r)
	if err != nil {
		return false
	}
	_ = unix.Close(fd)

	return true
}

// A Landlock right the sandbox uses that not every kernel has, and what a
// connector can do on a kernel without it. Landlock leaves a right it does
// not know unrestricted, so each of these is a hole on an older kernel, not
// a denial.
type landlockRight struct {
	name   string // the kernel's name for it
	set    int    // the kernelSupport mask it is in: rightFS, rightNet or rightScope
	bits   uint64 // all needed
	abi    int    // the Landlock ABI that added it
	kernel string // the first Linux release with that ABI
	leaves string // what is unrestricted without it
}

const (
	rightFS = iota
	rightNet
	rightScope
)

// landlockRights are, in ABI order, the rights the sandbox relies on beyond
// Landlock's first ABI. (ABI 2's REFER needs no entry: without it, moving a
// file between directories is always denied.)
var landlockRights = []landlockRight{
	{"LANDLOCK_ACCESS_FS_TRUNCATE", rightFS, llTruncate, 3, "6.2",
		"truncating files outside its private directory (truncate(2) on any file the platform's account can write)"},
	{"LANDLOCK_ACCESS_NET_CONNECT_TCP and LANDLOCK_ACCESS_NET_BIND_TCP", rightNet, llNetConnectTCP | llNetBindTCP, 4, "6.7",
		"TCP connect and bind (a tcp-ports manifest's ports cannot be enforced)"},
	{"LANDLOCK_ACCESS_FS_IOCTL_DEV", rightFS, llIoctlDev, 5, "6.10",
		"ioctl on the device files it may open"},
	{"LANDLOCK_SCOPE_SIGNAL", rightScope, llScopeSignal, 6, "6.12",
		"sending signals to any process of the platform's account, the platform included"},
	{"LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET", rightScope, llScopeAbstractUnix, 6, "6.12",
		"connecting to abstract Unix sockets outside the sandbox"},
	{"LANDLOCK_ACCESS_FS_RESOLVE_UNIX", rightFS, llResolveUnix, 9, "7.1",
		"connecting to any Unix socket by path the platform's account can reach (a Docker socket, say)"},
}

// strictABI is the Landlock ABI strict mode needs: the first that has every
// right above but RESOLVE_UNIX. On a kernel with ABI 6 to 8, strict closes
// Unix sockets with seccomp instead (sandboxPlan.NoUnix), so that strict
// runs on the kernels enterprise distributions ship rather than only the
// newest; from ABI 9 Landlock limits them by path.
const (
	strictABI    = strictLandlockABI
	strictKernel = "6.12"
)

func (r landlockRight) String() string {
	return fmt.Sprintf("%s (%s: Landlock ABI %d, Linux %s+)", r.leaves, r.name, r.abi, r.kernel)
}

func (k kernelSupport) has(r landlockRight) bool {
	mask := k.fs
	switch r.set {
	case rightNet:
		mask = k.net
	case rightScope:
		mask = k.scoped
	}

	return k.abi > 0 && mask&r.bits == r.bits
}

// lacking are the rights in landlockRights this kernel does not have: all
// of them without Landlock.
func (k kernelSupport) lacking() []landlockRight {
	var out []landlockRight
	for _, r := range landlockRights {
		if !k.has(r) {
			out = append(out, r)
		}
	}

	return out
}

func describeRights(rs []landlockRight) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = r.String()
	}

	return strings.Join(parts, "; ")
}

// kernelProbe is what planSandbox asks; tests replace it to plan for a
// kernel they do not run on.
var kernelProbe = probeKernel

// substitute is what seccomp does in place of a Landlock right, in strict
// and strict-degraded mode, on a kernel without it. A right with no entry
// has no seccomp stand-in.
var substitute = map[uint64]string{
	llResolveUnix:       "no Unix socket at all (socket(AF_UNIX) and datagram socketpair() refused)",
	llScopeAbstractUnix: "no Unix socket at all (socket(AF_UNIX) and datagram socketpair() refused)",
	llTruncate:          "truncate(2) refused; ftruncate(2) and O_TRUNC need a descriptor open for writing, which Landlock confines to its private directory",
	llScopeSignal:       "signals only to its own process (kill, tgkill and rt_[tg]sigqueueinfo to any other pid, tkill and pidfd_send_signal refused): not even to its own children",
}

// planSandbox decides the sandbox for the executable at path: everything the
// kernel offers, or, in strict mode, an error unless every restriction the
// sandbox makes can be applied, or, in strict-degraded mode, what Landlock
// has with seccomp standing in where it can. signed says a trusted signature
// vouched for caps. The report's Note is the log line's description of it.
func planSandbox(path string, caps trust.Capabilities, signed bool, opts Options) (*sandboxPlan, SandboxReport, error) {
	report := SandboxReport{Mode: opts.Sandbox.String(), OS: runtime.GOOS}
	if opts.Sandbox == SandboxOff {
		report.Note = "sandbox off (" + SandboxEnv + "=off)"
		return nil, report, nil
	}
	k := kernelProbe()
	report.LandlockABI, report.Seccomp = k.abi, k.seccomp
	strict := opts.Sandbox == SandboxStrict
	degraded := opts.Sandbox == SandboxStrictDegraded
	lack := k.lacking()

	// What seccomp stands in for: in strict, RESOLVE_UNIX only (below ABI
	// 9); in strict-degraded, every right it has a rule for.
	p := &sandboxPlan{Seccomp: k.seccomp, UnixOnly: k.seccomp && caps.Network == trust.NetworkNone}
	var uncovered []landlockRight
	for _, r := range lack {
		sub, ok := substitute[r.bits]
		switch {
		case r.set == rightNet && caps.Network != trust.NetworkTCPPorts:
			continue // no port rules to enforce
		case ok && k.seccomp && k.abi > 0 && (degraded || (strict && r.bits == llResolveUnix)):
			switch r.bits {
			case llResolveUnix, llScopeAbstractUnix:
				p.NoUnix = true
			case llTruncate:
				p.NoTruncate = true
			case llScopeSignal:
				p.OwnSignals = true
			}
			report.Substituted = append(report.Substituted, r.name+": "+sub)
			continue
		}
		uncovered = append(uncovered, r)
	}
	have := fmt.Sprintf("Landlock ABI %d", k.abi)
	if k.abi == 0 {
		have = "no Landlock (not in this kernel, or disabled)"
	}
	if !k.seccomp {
		have += " and no seccomp (not in this kernel, or no filter for " + runtime.GOARCH + ")"
	}
	if strict && (k.abi == 0 || !k.seccomp || len(uncovered) > 0) {
		msg := fmt.Sprintf("%s=strict needs Landlock ABI %d or later (Linux %s+) and seccomp; this kernel has %s",
			SandboxEnv, strictABI, strictKernel, have)
		if len(uncovered) > 0 {
			msg += ", so these would not be restricted: " + describeRights(uncovered)
		}
		msg += fmt.Sprintf(". Run the platform on Linux %s or later, or choose %s=strict-degraded (seccomp stands in "+
			"for what it can; each right not enforced is logged and recorded) or =on", strictKernel, SandboxEnv)

		return nil, report, errors.New(msg)
	}
	if degraded {
		var refuse []string
		if k.abi == 0 {
			refuse = append(refuse, "Landlock (without it nothing on the filesystem is restricted)")
		}
		if !k.seccomp {
			refuse = append(refuse, "seccomp (not in this kernel, or no filter for "+runtime.GOARCH+")")
		}
		for _, r := range uncovered {
			if r.set == rightNet {
				refuse = append(refuse, r.String())
			}
		}
		if len(refuse) > 0 {
			return nil, report, fmt.Errorf("%s=strict-degraded needs Landlock, seccomp and, for a tcp-ports manifest, "+
				"Landlock's network rules (ABI 4, Linux 6.7+); this kernel has %s, so it lacks: %s",
				SandboxEnv, have, strings.Join(refuse, "; "))
		}
	}

	var missing []string
	if k.abi == 0 {
		missing = append(missing, "Landlock (not in this kernel, or disabled): nothing on the filesystem is restricted")
	}
	if !k.seccomp {
		missing = append(missing, "seccomp (not in this kernel, or no filter for "+runtime.GOARCH+")")
	}
	if k.abi > 0 {
		for _, r := range uncovered {
			missing = append(missing, r.String())
		}
	}
	report.NotEnforced = missing

	var applied []string
	if k.abi > 0 {
		p.FSHandled, p.Scoped = k.fs, k.scoped
		p.ReadExec = systemReadExec
		p.Read = append(append([]string{}, systemRead...), opts.SandboxRead...)
		fs := "filesystem read-only to its own executable and system paths, writable only in a private temporary directory"
		if len(opts.SandboxRead) > 0 {
			fs += ", plus " + SandboxReadEnv
		}
		parts := []string{fs}
		switch {
		case caps.Network == trust.NetworkNone && k.net&llNetConnectTCP != 0:
			// Belt and braces: seccomp's UnixOnly already refuses the socket.
			p.NetHandled = k.net
			parts = append(parts, "no TCP")
		case caps.Network == trust.NetworkTCPPorts && k.net&llNetConnectTCP != 0:
			p.NetHandled, p.TCPPorts = k.net, caps.TCPPorts
			parts = append(parts, fmt.Sprintf("TCP connect only to ports %v, UDP not restricted", caps.TCPPorts))
		}
		if k.scoped&(llScopeSignal|llScopeAbstractUnix) == llScopeSignal|llScopeAbstractUnix {
			parts = append(parts, "signals and abstract Unix sockets scoped to the connector")
		}
		if k.fs&llResolveUnix != 0 {
			parts = append(parts, "Unix sockets by path limited")
		}
		applied = append(applied, fmt.Sprintf("Landlock ABI %d (%s)", k.abi, strings.Join(parts, "; ")))
	}
	if p.Seccomp {
		applied = append(applied, fmt.Sprintf("seccomp deny-list (%d syscalls)", len(deniedSyscalls())+1))
	}
	if p.NoUnix {
		applied = append(applied, fmt.Sprintf("no Unix sockets (seccomp: no AF_UNIX socket, as Landlock ABI %d cannot limit them by path)", k.abi))
	}
	if p.NoTruncate {
		applied = append(applied, "no truncate(2) (seccomp, as Landlock has no truncate right before ABI 3)")
	}
	if p.OwnSignals {
		applied = append(applied, "signals only to its own process (seccomp, as Landlock scopes no signals before ABI 6)")
	}
	switch {
	case p.UnixOnly && p.NoUnix:
		applied = append(applied, "network none (seccomp: no socket at all)")
	case p.UnixOnly:
		applied = append(applied, "network none (seccomp: no socket but AF_UNIX, so no TCP, UDP, raw, packet or netlink)")
	case caps.Network == trust.NetworkNone:
		applied = append(applied, "network none NOT fully applied (no seccomp: UDP not restricted)")
	case caps.Network == trust.NetworkTCPPorts && p.TCPPorts == nil:
		applied = append(applied, "the manifest's tcp-ports NOT applied (no Landlock network rules: TCP not restricted)")
	case caps.Network == trust.NetworkTCPPorts:
		// Its ports are in the Landlock part above.
	case !signed:
		applied = append(applied, "network NOT restricted (unsigned connector: no signed manifest limits it)")
	default:
		applied = append(applied, "network NOT restricted (its signed manifest says any)")
	}
	applied = append(applied, "no_new_privs", "no core dumps", "HOME and TMPDIR private")
	note := "sandbox: " + strings.Join(applied, ", ")
	if degraded {
		note = "sandbox (strict-degraded): " + strings.Join(applied, ", ")
	}
	if len(missing) > 0 {
		note += "; NOT restricted on this kernel: " + strings.Join(missing, "; ")
	}
	report.Note = note

	return p, report, nil
}

// launch applies the plan in the environment and executes the connector. It
// returns only on failure.
func launch() error {
	raw := os.Getenv(sandboxPlanEnv)
	var p sandboxPlan
	if err := json.Unmarshal([]byte(raw), &p); err != nil || p.Exe == "" || len(p.Argv) == 0 || p.Dir == "" {
		return fmt.Errorf("no usable plan in %s", sandboxPlanEnv)
	}
	env := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, sandboxPlanEnv+"=") {
			env = append(env, kv)
		}
	}

	// Core dumps off: a crash must not write the credential to disk.
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("RLIMIT_CORE: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if p.FSHandled != 0 {
		if err := applyLandlock(&p); err != nil {
			return fmt.Errorf("Landlock: %w", err)
		}
	}
	if p.Seccomp {
		rules := filterRules{unixOnly: p.UnixOnly, noUnix: p.NoUnix, noTruncate: p.NoTruncate}
		if p.OwnSignals {
			rules.signalPid = uint32(os.Getpid()) // #nosec G115 -- a pid is a positive int32
		}
		if err := applySeccomp(rules); err != nil {
			return fmt.Errorf("seccomp: %w", err)
		}
	}
	argv := p.Argv
	if p.ExeFD {
		// The file the platform hashed, not whatever the path names now.
		unix.CloseOnExec(3)
		return fmt.Errorf("executing %s: %w", p.Exe, execveat(3, argv, env))
	}

	return fmt.Errorf("executing %s: %w", p.Exe, syscall.Exec(p.Exe, argv, env)) // #nosec G204 -- p.Exe and argv are the plan this package's own command() wrote for its child: the unverified connector path from the platform's connectors directory, or the interpreter a verified script's signed first line names; argv, no shell; a verified program is run by descriptor via execveat above // nosemgrep: go.lang.security.audit.dangerous-syscall-exec.dangerous-syscall-exec -- same reason
}

func applyLandlock(p *sandboxPlan) error {
	fd, err := createRuleset(ruleset{fs: p.FSHandled, net: p.NetHandled, scoped: p.Scoped})
	if err != nil {
		return fmt.Errorf("creating the ruleset: %w", err)
	}
	defer unix.Close(fd)

	readExec := uint64(llExecute | llReadFile | llReadDir)
	read := uint64(llReadFile | llReadDir)
	// The connector itself, and nothing else of the connectors directory: a
	// verified program is the file open at fd 3, which is what is executed;
	// otherwise the program at Exe, the connector or a verified script's
	// interpreter. (A verified script at fd 3 is a sealed memfd, on no
	// filesystem a rule could name and that Landlock does not restrict.)
	if p.ExeFD {
		if err := allowFD(fd, 3, "the verified connector", readExec&p.FSHandled); err != nil {
			return err
		}
	}
	if !p.ExeFD {
		if err := allowPath(fd, p.Exe, readExec&p.FSHandled, true); err != nil {
			return err
		}
	}
	for _, path := range p.ReadExec {
		if err := allowPath(fd, path, readExec&p.FSHandled, false); err != nil {
			return err
		}
	}
	for _, path := range p.Read {
		if err := allowPath(fd, path, read&p.FSHandled, false); err != nil {
			return err
		}
	}
	// The private directory: everything. /dev/null: read and write.
	if err := allowPath(fd, p.Dir, p.FSHandled, true); err != nil {
		return err
	}
	if err := allowPath(fd, "/dev/null", (llReadFile|llWriteFile|llTruncate|llIoctlDev)&p.FSHandled, false); err != nil {
		return err
	}
	if p.NetHandled&llNetConnectTCP != 0 {
		for _, port := range p.TCPPorts {
			var attr [16]byte // struct landlock_net_port_attr: u64 allowed_access, u64 port
			binary.NativeEndian.PutUint64(attr[0:], llNetConnectTCP)
			binary.NativeEndian.PutUint64(attr[8:], uint64(port))
			if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(fd), llRuleNetPort,
				uintptr(unsafe.Pointer(&attr[0])), 0, 0, 0); errno != 0 {
				return fmt.Errorf("TCP port %d: %w", port, errno)
			}
		}
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(fd), 0, 0); errno != 0 {
		return fmt.Errorf("restricting: %w", errno)
	}

	return nil
}

// allowPath adds a rule granting access beneath path. A path that does not
// exist is skipped unless required; a rule on a file is cut to the rights a
// file can have.
func allowPath(rulesetFD int, path string, access uint64, required bool) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		if !required && (errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EACCES)) {
			return nil
		}
		return fmt.Errorf("%s: %w", path, err)
	}
	defer unix.Close(fd)

	return allowFD(rulesetFD, fd, path, access)
}

// allowFD adds a rule granting access beneath the file or directory open at
// fd; on a file, only the rights a file can have.
func allowFD(rulesetFD, fd int, name string, access uint64) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		access &= fileRights
	}
	if access == 0 {
		return nil
	}
	var attr [12]byte // struct landlock_path_beneath_attr, packed: u64 allowed_access, s32 parent_fd
	binary.NativeEndian.PutUint64(attr[0:], access)
	if fd < 0 || fd > math.MaxInt32 { // parent_fd is an s32; a descriptor from open(2) always fits
		return fmt.Errorf("%s: descriptor %d out of range", name, fd)
	}
	binary.NativeEndian.PutUint32(attr[8:], uint32(fd))
	if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(rulesetFD), llRulePathBeneath,
		uintptr(unsafe.Pointer(&attr[0])), 0, 0, 0); errno != 0 {
		return fmt.Errorf("%s: %w", name, errno)
	}

	return nil
}

// execveat runs the program open at fd, with AT_EMPTY_PATH.
func execveat(fd int, argv, env []string) error {
	empty, err := unix.BytePtrFromString("")
	if err != nil {
		return err
	}
	argvp, err := cStrings(argv)
	if err != nil {
		return err
	}
	envp, err := cStrings(env)
	if err != nil {
		return err
	}
	_, _, errno := unix.Syscall6(unix.SYS_EXECVEAT, uintptr(fd), uintptr(unsafe.Pointer(empty)),
		uintptr(unsafe.Pointer(&argvp[0])), uintptr(unsafe.Pointer(&envp[0])), unix.AT_EMPTY_PATH, 0)

	return errno
}

// cStrings is a NULL-terminated array of C strings.
func cStrings(ss []string) ([]*byte, error) {
	out := make([]*byte, len(ss)+1)
	for i, s := range ss {
		p, err := unix.BytePtrFromString(s)
		if err != nil {
			return nil, err
		}
		out[i] = p
	}

	return out, nil
}
