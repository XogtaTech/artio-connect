// SPDX-License-Identifier: Apache-2.0

package process

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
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
// or, given the verified file, that file.
func (p *sandboxPlan) command(exe string, argv []string, dir string, env []string, verified *os.File) *exec.Cmd {
	run := *p
	run.Exe, run.Argv, run.Dir, run.ExeFD = exe, argv, dir, verified != nil
	plan, _ := json.Marshal(run) // nothing in it can fail to encode
	cmd := exec.Command("/proc/self/exe")
	cmd.Args = []string{sandboxArg0}
	cmd.Env = append(sandboxEnv(env, dir), sandboxPlanEnv+"="+string(plan))
	if verified != nil {
		cmd.ExtraFiles = []*os.File{verified}
	}

	return cmd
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

// planSandbox decides the sandbox for the executable at path: everything the
// kernel offers, or, in strict mode, an error when Landlock, seccomp, or
// network rules a manifest needs are missing. The note is the log line's
// description of it.
func planSandbox(path string, caps trust.Capabilities, opts Options) (*sandboxPlan, string, error) {
	if opts.Sandbox == SandboxOff {
		return nil, "sandbox off (" + SandboxEnv + "=off)", nil
	}
	k := probeKernel()
	strict := opts.Sandbox == SandboxStrict
	var missing []string
	if k.abi == 0 {
		missing = append(missing, "Landlock (not in this kernel, or disabled)")
	}
	if !k.seccomp {
		missing = append(missing, "seccomp (not in this kernel, or no filter for "+runtime.GOARCH+")")
	}
	switch {
	case caps.Network == trust.NetworkTCPPorts && k.net&llNetConnectTCP == 0:
		missing = append(missing, "the manifest's TCP port rules (needs Landlock ABI 4, kernel 6.7+)")
	case caps.Network == trust.NetworkNone && !k.seccomp:
		missing = append(missing, "the manifest's network none (needs seccomp: without it UDP is not restricted)")
	}
	if strict && len(missing) > 0 {
		return nil, "", fmt.Errorf("%s=strict, and this kernel cannot apply: %s", SandboxEnv, strings.Join(missing, "; "))
	}

	p := &sandboxPlan{Seccomp: k.seccomp, UnixOnly: k.seccomp && caps.Network == trust.NetworkNone}
	var applied []string
	if k.abi > 0 {
		p.FSHandled, p.Scoped = k.fs, k.scoped
		p.ReadExec = append([]string{filepath.Dir(path)}, systemReadExec...)
		p.Read = append(append([]string{}, systemRead...), opts.SandboxRead...)
		fs := "filesystem read-only to its own directory and system paths, writable only in a private temporary directory"
		if len(opts.SandboxRead) > 0 {
			fs += ", plus " + SandboxReadEnv
		}
		parts := []string{fs}
		switch {
		case caps.Network == trust.NetworkNone && k.net&llNetConnectTCP != 0:
			// Belt and braces: seccomp's UnixOnly already refuses the socket.
			p.NetHandled = k.net
			parts = append(parts, "no TCP")
		case caps.Network == trust.NetworkNone:
			parts = append(parts, "no TCP rules in this kernel")
		case caps.Network == trust.NetworkTCPPorts && k.net&llNetConnectTCP != 0:
			p.NetHandled, p.TCPPorts = k.net, caps.TCPPorts
			parts = append(parts, fmt.Sprintf("TCP connect only to ports %v, UDP not restricted", caps.TCPPorts))
		default:
			parts = append(parts, "network not restricted")
		}
		if k.fs&llResolveUnix == 0 {
			parts = append(parts, "Unix sockets by path not restricted")
		}
		if k.scoped&llScopeSignal != 0 {
			parts = append(parts, "signals scoped")
		}
		applied = append(applied, fmt.Sprintf("Landlock ABI %d (%s)", k.abi, strings.Join(parts, "; ")))
	}
	if p.Seccomp {
		applied = append(applied, fmt.Sprintf("seccomp deny-list (%d syscalls)", len(deniedSyscalls())+1))
	}
	switch {
	case p.UnixOnly:
		applied = append(applied, "network none (seccomp: no socket but AF_UNIX, so no TCP, UDP, raw, packet or netlink)")
	case caps.Network == trust.NetworkNone:
		applied = append(applied, "network none NOT fully applied (no seccomp: UDP not restricted)")
	}
	applied = append(applied, "no_new_privs", "no core dumps", "HOME and TMPDIR private")
	note := "sandbox: " + strings.Join(applied, ", ")
	if len(missing) > 0 {
		note += "; NOT applied: " + strings.Join(missing, "; ")
	}

	return p, note, nil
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
		if err := applySeccomp(p.UnixOnly); err != nil {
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
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%s: %w", path, err)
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
		return fmt.Errorf("%s: descriptor %d out of range", path, fd)
	}
	binary.NativeEndian.PutUint32(attr[8:], uint32(fd))
	if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(rulesetFD), llRulePathBeneath,
		uintptr(unsafe.Pointer(&attr[0])), 0, 0, 0); errno != 0 {
		return fmt.Errorf("%s: %w", path, errno)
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
