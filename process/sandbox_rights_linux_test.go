// SPDX-License-Identifier: Apache-2.0

package process

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/xogtatech/artio-connect/trust"
)

// supportAt is what a kernel whose Landlock is at ABI abi reports, with
// seccomp: ABI 1's filesystem rights, REFER from ABI 2, and each right in
// landlockRights from its ABI on.
func supportAt(abi int) kernelSupport {
	k := kernelSupport{abi: abi, seccomp: true}
	if abi == 0 {
		return k
	}
	k.fs = 1<<13 - 1 // EXECUTE through MAKE_SYM
	if abi >= 2 {
		k.fs |= 1 << 13 // REFER
	}
	for _, r := range landlockRights {
		if r.abi > abi {
			continue
		}
		switch r.set {
		case rightFS:
			k.fs |= r.bits
		case rightNet:
			k.net |= r.bits
		case rightScope:
			k.scoped |= r.bits
		}
	}

	return k
}

// fakeKernel makes planSandbox plan for k until the test ends.
func fakeKernel(t *testing.T, k kernelSupport) {
	t.Helper()
	kernelProbe = func() kernelSupport { return k }
	t.Cleanup(func() { kernelProbe = probeKernel })
}

// The rights table is the kernel's: each right at the ABI the uapi header
// gives it.
func TestLandlockRightsAreTheKernels(t *testing.T) {
	want := map[string]struct {
		bits uint64
		abi  int
	}{
		"LANDLOCK_ACCESS_FS_TRUNCATE":                                      {unix.LANDLOCK_ACCESS_FS_TRUNCATE, 3},
		"LANDLOCK_ACCESS_FS_IOCTL_DEV":                                     {1 << 15, 5},
		"LANDLOCK_SCOPE_SIGNAL":                                            {1 << 1, 6},
		"LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET":                              {1 << 0, 6},
		"LANDLOCK_ACCESS_FS_RESOLVE_UNIX":                                  {1 << 16, 9},
		"LANDLOCK_ACCESS_NET_CONNECT_TCP and LANDLOCK_ACCESS_NET_BIND_TCP": {3, 4},
	}
	if len(landlockRights) != len(want) {
		t.Fatalf("%d rights, want %d", len(landlockRights), len(want))
	}
	for _, r := range landlockRights {
		w, ok := want[r.name]
		if !ok || w.bits != r.bits || w.abi != r.abi {
			t.Errorf("%s: bits %#x ABI %d, want %#x ABI %d", r.name, r.bits, r.abi, w.bits, w.abi)
		}
	}
	// strict needs every right but RESOLVE_UNIX, which it closes with
	// seccomp below ABI 9.
	for _, r := range landlockRights {
		if r.abi > strictABI && r.bits != llResolveUnix {
			t.Errorf("%s needs ABI %d, above strict's %d", r.name, r.abi, strictABI)
		}
	}
}

// Strict refuses a kernel below the ABI it needs, naming the kernel's ABI,
// the ABI it needs and every right that would be left unrestricted; from
// that ABI on it runs, and closes Unix sockets with seccomp until Landlock
// can limit them by path.
func TestStrictNeedsEveryRightItPromises(t *testing.T) {
	caps := []trust.Capabilities{{}, {Network: trust.NetworkNone}, {Network: trust.NetworkTCPPorts, TCPPorts: []uint16{443}}}
	for abi := 0; abi <= 10; abi++ {
		for _, c := range caps {
			t.Run(fmt.Sprintf("ABI %d/%s", abi, c.Network), func(t *testing.T) {
				k := supportAt(abi)
				fakeKernel(t, k)
				p, rep, err := planSandbox("/opt/artio/connectors/artio-connector-x", c, true, Options{Sandbox: SandboxStrict})
				note := rep.Note
				if abi < strictABI {
					if err == nil {
						t.Fatalf("strict ran on ABI %d: %s", abi, note)
					}
					msg := err.Error()
					have := fmt.Sprintf("this kernel has Landlock ABI %d", abi)
					if abi == 0 {
						have = "this kernel has no Landlock"
					}
					for _, w := range []string{have, fmt.Sprintf("needs Landlock ABI %d or later (Linux %s+)", strictABI, strictKernel)} {
						if !strings.Contains(msg, w) {
							t.Errorf("the refusal does not say %q: %s", w, msg)
						}
					}
					for _, r := range landlockRights {
						named := strings.Contains(msg, r.name) && strings.Contains(msg, r.leaves)
						switch {
						case r.bits == llResolveUnix && abi > 0:
							// Closed by seccomp: not a reason to refuse.
						case r.set == rightNet && c.Network != trust.NetworkTCPPorts:
							// No ports to enforce.
						case r.abi > abi && !named:
							t.Errorf("the refusal does not name %s and what it leaves: %s", r.name, msg)
						case r.abi <= abi && strings.Contains(msg, r.name):
							t.Errorf("the refusal names %s, which ABI %d has: %s", r.name, abi, msg)
						}
					}
					return
				}
				if err != nil {
					t.Fatalf("strict refused ABI %d: %v", abi, err)
				}
				if p.FSHandled != k.fs || p.Scoped != k.scoped || !p.Seccomp {
					t.Errorf("plan handles fs %#x scopes %#x seccomp %v; want fs %#x scopes %#x and seccomp",
						p.FSHandled, p.Scoped, p.Seccomp, k.fs, k.scoped)
				}
				if p.Scoped&(llScopeSignal|llScopeAbstractUnix) != llScopeSignal|llScopeAbstractUnix ||
					p.FSHandled&(llTruncate|llIoctlDev) != llTruncate|llIoctlDev {
					t.Errorf("strict plan lacks a right: fs %#x scopes %#x", p.FSHandled, p.Scoped)
				}
				if wantNoUnix := abi < 9; p.NoUnix != wantNoUnix {
					t.Errorf("NoUnix %v, want %v", p.NoUnix, wantNoUnix)
				}
				if p.NoUnix != strings.Contains(note, "no Unix sockets (seccomp") {
					t.Errorf("the note does not match NoUnix %v: %s", p.NoUnix, note)
				}
				if strings.Contains(note, "NOT restricted on this kernel") {
					t.Errorf("strict ran with a hole: %s", note)
				}
				if c.Network == trust.NetworkTCPPorts && p.NetHandled&llNetConnectTCP == 0 {
					t.Errorf("tcp-ports without network rules: %+v", p)
				}
			})
		}
	}
}

// Strict also needs seccomp.
func TestStrictNeedsSeccomp(t *testing.T) {
	k := supportAt(9)
	k.seccomp = false
	fakeKernel(t, k)
	_, _, err := planSandbox("/x/artio-connector-x", trust.Capabilities{}, true, Options{Sandbox: SandboxStrict})
	if err == nil || !strings.Contains(err.Error(), "no seccomp") {
		t.Fatalf("got %v, want strict refused for seccomp", err)
	}
}

// The default mode runs on any kernel and its log line names each right
// the kernel lacks and what that leaves unrestricted.
func TestOnModeNamesWhatIsNotRestricted(t *testing.T) {
	for abi := 1; abi <= 10; abi++ {
		t.Run(fmt.Sprintf("ABI %d", abi), func(t *testing.T) {
			fakeKernel(t, supportAt(abi))
			caps := trust.Capabilities{Network: trust.NetworkTCPPorts, TCPPorts: []uint16{443}}
			p, rep, err := planSandbox("/x/artio-connector-x", caps, true, Options{})
			note := rep.Note
			if err != nil {
				t.Fatal(err)
			}
			if p.NoUnix {
				t.Error("the default mode closed Unix sockets; only strict does")
			}
			for _, r := range landlockRights {
				if named := strings.Contains(note, r.name) && strings.Contains(note, r.leaves); named != (r.abi > abi) {
					t.Errorf("%s (ABI %d) named %v on ABI %d: %s", r.name, r.abi, named, abi, note)
				}
			}
		})
	}
}

// The network part of the log line says plainly when nothing limits it.
func TestTheLogLineSaysWhenTheNetworkIsUnrestricted(t *testing.T) {
	fakeKernel(t, supportAt(6))
	note := planNote(t, trust.Capabilities{}, false)
	if !strings.Contains(note, "network NOT restricted (unsigned connector: no signed manifest limits it)") {
		t.Errorf("unsigned: %s", note)
	}
	note = planNote(t, trust.Capabilities{Network: trust.NetworkAny}, true)
	if !strings.Contains(note, "network NOT restricted (its signed manifest says any)") {
		t.Errorf("signed any: %s", note)
	}
	note = planNote(t, trust.Capabilities{Network: trust.NetworkTCPPorts, TCPPorts: []uint16{1}}, true)
	if strings.Contains(note, "network NOT restricted") {
		t.Errorf("tcp-ports: %s", note)
	}
}

func planNote(t *testing.T, caps trust.Capabilities, signed bool) string {
	t.Helper()
	_, rep, err := planSandbox("/x/artio-connector-x", caps, signed, Options{})
	if err != nil {
		t.Fatal(err)
	}

	return rep.Note
}

// runFilter evaluates a classic BPF seccomp filter against one syscall, as
// the kernel would, for the instructions seccompFilter uses.
func runFilter(t *testing.T, f []unix.SockFilter, arch, nr uint32, args ...uint64) uint32 {
	t.Helper()
	var data [64]byte // struct seccomp_data
	le := func(off int, v uint32) {
		data[off], data[off+1], data[off+2], data[off+3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
	}
	le(offNR, nr)
	le(offArch, arch)
	for i, a := range args {
		le(16+8*i, uint32(a))
		le(20+8*i, uint32(a>>32))
	}
	var acc uint32
	for pc := 0; pc < len(f); pc++ {
		in := f[pc]
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			o := in.K
			acc = uint32(data[o]) | uint32(data[o+1])<<8 | uint32(data[o+2])<<16 | uint32(data[o+3])<<24
		case unix.BPF_ALU | unix.BPF_AND | unix.BPF_K:
			acc &= in.K
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			pc += int(map[bool]uint8{true: in.Jt, false: in.Jf}[acc == in.K])
		case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			pc += int(map[bool]uint8{true: in.Jt, false: in.Jf}[acc >= in.K])
		case unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			pc += int(map[bool]uint8{true: in.Jt, false: in.Jf}[acc&in.K != 0])
		case unix.BPF_RET | unix.BPF_K:
			return in.K
		default:
			t.Fatalf("instruction %d: code %#x not modelled", pc, in.Code)
		}
	}
	t.Fatal("the filter ran off its end")

	return 0
}

// The seccomp rule set for each combination a plan can ask for.
func TestSeccompFilterPerPlan(t *testing.T) {
	if auditArch == 0 {
		t.Skip("no filter for this architecture")
	}
	const (
		inet   = unix.AF_INET
		unixAF = unix.AF_UNIX
		stream = unix.SOCK_STREAM | unix.SOCK_CLOEXEC
		dgram  = unix.SOCK_DGRAM | unix.SOCK_CLOEXEC | unix.SOCK_NONBLOCK
	)
	type call struct {
		name string
		nr   uint32
		args []uint64
	}
	calls := []call{
		{"socket(AF_INET)", sysSocket, []uint64{inet, stream}},
		{"socket(AF_UNIX)", sysSocket, []uint64{unixAF, stream}},
		{"socketpair(stream)", sysSocketpair, []uint64{unixAF, stream}},
		{"socketpair(dgram)", sysSocketpair, []uint64{unixAF, dgram}},
		{"ptrace", unix.SYS_PTRACE, nil},
		{"clone(CLONE_NEWUSER)", sysClone, []uint64{unix.CLONE_NEWUSER}},
		{"clone(thread)", sysClone, []uint64{unix.CLONE_VM | unix.CLONE_THREAD}},
		{"clone3", sysClone3, nil},
		{"getpid", unix.SYS_GETPID, nil},
	}
	A, P, N := uint32(retAllow), uint32(retEPERM), uint32(retNOSYS)
	want := map[[2]bool][]uint32{
		// unixOnly, noUnix:      inet unix pair-s pair-d ptrace newuser thread clone3 getpid
		{false, false}: {A, A, A, A, P, P, A, N, A},
		{true, false}:  {P, A, A, A, P, P, A, N, A},
		{false, true}:  {A, P, A, P, P, P, A, N, A},
		{true, true}:   {P, P, A, P, P, P, A, N, A},
	}
	for mode, results := range want {
		f := seccompFilter(filterRules{unixOnly: mode[0], noUnix: mode[1]})
		for i, c := range calls {
			if got := runFilter(t, f, auditArch, c.nr, c.args...); got != results[i] {
				t.Errorf("unixOnly %v noUnix %v: %s gave %#x, want %#x", mode[0], mode[1], c.name, got, results[i])
			}
		}
		if got := runFilter(t, f, auditArch^1, unix.SYS_GETPID); got != retKill {
			t.Errorf("unixOnly %v noUnix %v: another architecture gave %#x, want kill", mode[0], mode[1], got)
		}
	}
}

// On the kernel the test runs on, the restrictions that depend on the
// Landlock ABI do what the log line says: each is denied where the kernel
// has it and is said not to be restricted where it does not; in strict
// mode, every one is denied, or strict refuses naming each that is
// missing. The control run, with the sandbox off, shows every probe
// working.
func TestTheRightsTheLogLineClaimsHoldOnThisKernel(t *testing.T) {
	k := requireSandbox(t, false)
	dir, exe := installed(t)
	key, ring := throwawayKey(t)
	sign(t, exe, key, trust.Capabilities{Network: trust.NetworkTCPPorts, TCPPorts: []uint16{1}})

	victim := filepath.Join(t.TempDir(), "platform-data")
	pathSock := filepath.Join(t.TempDir(), "service.sock")
	pl, err := net.Listen("unix", pathSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pl.Close() })
	abstract := "artio-connect-test-" + strconv.Itoa(os.Getpid())
	al, err := net.Listen("unix", "@"+abstract)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	for _, l := range []net.Listener{pl, al} {
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}(l)
	}
	options := map[string]string{
		"truncate":     victim,
		"kill":         strconv.Itoa(os.Getpid()),
		"unix_connect": pathSock,
		"abstract":     abstract,
	}
	run := func(mode SandboxMode) (map[string]string, string, error) {
		t.Helper()
		if err := os.WriteFile(victim, []byte("must survive"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := len(forwarded.String())
		found, err := LoadWith(dir, Options{TrustedKeys: ring, Sandbox: mode})
		if err != nil {
			return nil, "", err
		}
		got, err := probeRows(t, find(t, found, "test-probe"), options)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("sandbox %s: %v", mode, got)

		return got, forwarded.String()[before:], nil
	}

	off, _, err := run(SandboxOff)
	if err != nil {
		t.Fatal(err)
	}
	for p, v := range off {
		if v != "ok" {
			t.Errorf("sandbox off: %s gave %q; the probe is broken, not the sandbox proven", p, v)
		}
	}

	// Which right each probe needs, and the errors that mean it was denied.
	probes := []struct {
		probe  string
		right  uint64
		denied []string
	}{
		{"truncate", llTruncate, []string{"permission denied"}},
		{"kill", llScopeSignal, []string{"operation not permitted"}},
		{"abstract", llScopeAbstractUnix, []string{"operation not permitted"}},
		{"unix_connect", llResolveUnix, []string{"permission denied", "operation not permitted"}},
	}
	rightFor := func(bit uint64) landlockRight {
		for _, r := range landlockRights {
			if r.bits == bit {
				return r
			}
		}
		t.Fatalf("no right %#x", bit)
		return landlockRight{}
	}
	deniedBy := func(v string, errs []string) bool {
		for _, e := range errs {
			if strings.Contains(v, e) {
				return true
			}
		}
		return false
	}

	on, log, err := run(SandboxOn)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range probes {
		r := rightFor(p.right)
		if k.has(r) {
			if !deniedBy(on[p.probe], p.denied) {
				t.Errorf("sandbox on, kernel has %s: %s gave %q, want denied", r.name, p.probe, on[p.probe])
			}
		} else {
			if on[p.probe] != "ok" {
				t.Errorf("sandbox on, kernel lacks %s: %s gave %q; the log line says it is not restricted", r.name, p.probe, on[p.probe])
			}
			if !strings.Contains(log, r.String()) {
				t.Errorf("the log line does not name %s:\n%s", r.name, log)
			}
		}
	}
	if b, _ := os.ReadFile(victim); k.has(rightFor(llTruncate)) && string(b) != "must survive" {
		t.Error("the sandboxed connector truncated a file outside its directory")
	}

	strict, log, err := run(SandboxStrict)
	if err != nil {
		for _, r := range k.lacking() {
			if r.bits == llResolveUnix && k.seccomp {
				continue
			}
			if !strings.Contains(err.Error(), r.String()) {
				t.Errorf("strict's refusal does not name %s: %v", r.name, err)
			}
		}
		if !strings.Contains(err.Error(), fmt.Sprintf("this kernel has Landlock ABI %d", k.abi)) {
			t.Errorf("strict's refusal does not name this kernel's ABI %d: %v", k.abi, err)
		}
		if os.Getenv("ARTIO_REQUIRE_SANDBOX") != "" {
			t.Fatalf("strict refused on a runner that must run it: %v", err)
		}
		t.Logf("strict refused, as it must on Landlock ABI %d: %v", k.abi, err)
		return
	}
	for _, p := range probes {
		if !deniedBy(strict[p.probe], p.denied) {
			t.Errorf("strict: %s gave %q, want denied", p.probe, strict[p.probe])
		}
	}
	if b, _ := os.ReadFile(victim); string(b) != "must survive" {
		t.Error("strict: the connector truncated a file outside its directory")
	}
	if strings.Contains(log, "NOT restricted on this kernel") {
		t.Errorf("strict ran with a hole:\n%s", log)
	}
}

// A verified script reaches its interpreter as a sealed memfd: the bytes
// that were hashed, which no process, the platform's own account included,
// can change before or during the run.
func TestAVerifiedScriptIsASealedCopy(t *testing.T) {
	dir := t.TempDir()
	kind := "sealed-script"
	exe := script(t, dir, "artio-connector-"+kind, streamScript(kind, `printf '{"columns":["a"]}\n["1"]\n{"eof":true}\n'`))
	key, ring := throwawayKey(t)
	sign(t, exe, key, trust.Capabilities{})
	x, err := prepare(exe, Options{TrustedKeys: ring, Sandbox: SandboxOff})
	if err != nil {
		t.Fatal(err)
	}
	cmd, done, err := x.command("describe", t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if len(cmd.ExtraFiles) != 1 || cmd.Args[len(cmd.Args)-2] != descriptorPath {
		t.Fatalf("ran %q with %d extra files, want the script at %s", cmd.Args, len(cmd.ExtraFiles), descriptorPath)
	}
	f := cmd.ExtraFiles[0]
	seals, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE
	if seals&want != want {
		t.Errorf("seals %#x, want %#x", seals, want)
	}
	if _, err := f.WriteAt([]byte("#!/bin/sh\nexit 1\n"), 0); err == nil {
		t.Error("the sealed copy could be written")
	}
	sum, err := trust.ReaderSHA256(io.NewSectionReader(f, 0, 1<<30))
	if err != nil || sum != x.sum {
		t.Errorf("the sealed copy hashes to %s (%v), want the verified %s", sum, err, x.sum)
	}
}

// strict-degraded, on a fake kernel at each ABI: it refuses without
// Landlock, seccomp, or (for a tcp-ports manifest) network rules; otherwise
// it runs with seccomp standing in for truncation before ABI 3, signals
// before ABI 6 and Unix sockets before ABI 9, records device ioctls before
// ABI 5 as not enforced, and from ABI 6 is strict.
func TestStrictDegradedPerABI(t *testing.T) {
	caps := []trust.Capabilities{{}, {Network: trust.NetworkNone}, {Network: trust.NetworkTCPPorts, TCPPorts: []uint16{443}}}
	for abi := 0; abi <= 10; abi++ {
		for _, c := range caps {
			t.Run(fmt.Sprintf("ABI %d/%s", abi, c.Network), func(t *testing.T) {
				fakeKernel(t, supportAt(abi))
				p, rep, err := planSandbox("/x/artio-connector-x", c, true, Options{Sandbox: SandboxStrictDegraded})
				if abi == 0 || (c.Network == trust.NetworkTCPPorts && abi < 4) {
					if err == nil || !strings.Contains(err.Error(), "strict-degraded needs Landlock, seccomp and") {
						t.Fatalf("got %v, want strict-degraded refused", err)
					}
					if abi > 0 && !strings.Contains(err.Error(), "LANDLOCK_ACCESS_NET_CONNECT_TCP") {
						t.Errorf("the refusal does not name the network right: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if p.NoTruncate != (abi < 3) || p.OwnSignals != (abi < 6) || p.NoUnix != (abi < 9) {
					t.Errorf("NoTruncate %v OwnSignals %v NoUnix %v on ABI %d", p.NoTruncate, p.OwnSignals, p.NoUnix, abi)
				}
				if rep.Mode != "strict-degraded" || rep.LandlockABI != abi || !rep.Seccomp {
					t.Errorf("report %+v", rep)
				}
				wantNot := 0
				if abi < 5 {
					wantNot = 1
				}
				if len(rep.NotEnforced) != wantNot || (wantNot == 1 && !strings.Contains(rep.NotEnforced[0], "LANDLOCK_ACCESS_FS_IOCTL_DEV")) {
					t.Errorf("not enforced on ABI %d: %q", abi, rep.NotEnforced)
				}
				for name, lacking := range map[string]bool{
					"LANDLOCK_ACCESS_FS_TRUNCATE":         abi < 3,
					"LANDLOCK_SCOPE_SIGNAL":               abi < 6,
					"LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET": abi < 6,
					"LANDLOCK_ACCESS_FS_RESOLVE_UNIX":     abi < 9,
				} {
					if got := strings.Contains(strings.Join(rep.Substituted, "\n"), name); got != lacking {
						t.Errorf("ABI %d: %s substituted %v, want %v", abi, name, got, lacking)
					}
				}
				if !strings.HasPrefix(rep.Note, "sandbox (strict-degraded): ") {
					t.Errorf("note %q", rep.Note)
				}
			})
		}
	}
	k := supportAt(4)
	k.seccomp = false
	fakeKernel(t, k)
	if _, _, err := planSandbox("/x/artio-connector-x", trust.Capabilities{}, true, Options{Sandbox: SandboxStrictDegraded}); err == nil ||
		!strings.Contains(err.Error(), "seccomp") {
		t.Errorf("without seccomp: %v", err)
	}
}

// strict-degraded is chosen only by name: the default and strict never
// degrade, and the setting parses.
func TestStrictDegradedIsNeverChosenForYou(t *testing.T) {
	if m, err := ParseSandboxMode("strict-degraded"); err != nil || m != SandboxStrictDegraded || m.String() != "strict-degraded" {
		t.Fatalf("got %v, %v", m, err)
	}
	t.Setenv(SandboxEnv, "")
	if o, err := OptionsFromEnv(); err != nil || o.Sandbox != SandboxOn {
		t.Fatalf("default: %v, %v", o.Sandbox, err)
	}
	fakeKernel(t, supportAt(2))
	if _, _, err := planSandbox("/x/artio-connector-x", trust.Capabilities{}, true, Options{Sandbox: SandboxStrict}); err == nil ||
		!strings.Contains(err.Error(), "strict-degraded") {
		t.Errorf("strict on ABI 2 must refuse and name the explicit choice: %v", err)
	}
	p, _, err := planSandbox("/x/artio-connector-x", trust.Capabilities{}, true, Options{})
	if err != nil || p.NoTruncate || p.OwnSignals || p.NoUnix {
		t.Errorf("the default mode took strict-degraded's rules: %+v, %v", p, err)
	}
}

// The rules strict-degraded adds, evaluated as the kernel would.
func TestSeccompFilterDegradedRules(t *testing.T) {
	if auditArch == 0 {
		t.Skip("no filter for this architecture")
	}
	const self = 4242
	f := seccompFilter(filterRules{noTruncate: true, signalPid: self})
	A, P := uint32(retAllow), uint32(retEPERM)
	cases := []struct {
		name string
		nr   uint32
		args []uint64
		want uint32
	}{
		{"truncate", sysTruncate, nil, P},
		{"ftruncate", unix.SYS_FTRUNCATE, nil, A},
		{"kill(self)", sysKill, []uint64{self}, A},
		{"kill(other)", sysKill, []uint64{99}, P},
		{"kill(0): its process group", sysKill, []uint64{0}, P},
		{"kill(-1): every process", sysKill, []uint64{0xffffffff}, P},
		{"tgkill(self, tid)", sysTgkill, []uint64{self, 7}, A},
		{"tgkill(other)", sysTgkill, []uint64{99, 99}, P},
		{"tkill", sysTkill, []uint64{self}, P},
		{"rt_sigqueueinfo(self)", sysRtSigqueueinfo, []uint64{self}, A},
		{"rt_tgsigqueueinfo(other)", sysRtTgsigqueueinfo, []uint64{99}, P},
		{"pidfd_send_signal", sysPidfdSendSignal, nil, P},
		{"getpid", unix.SYS_GETPID, nil, A},
	}
	for _, c := range cases {
		if got := runFilter(t, f, auditArch, c.nr, c.args...); got != c.want {
			t.Errorf("%s gave %#x, want %#x", c.name, got, c.want)
		}
	}
	// Without the rules, none of it is refused.
	plain := seccompFilter(filterRules{})
	for _, c := range []struct {
		nr   uint32
		args []uint64
	}{{sysTruncate, nil}, {sysKill, []uint64{99}}, {sysTkill, nil}} {
		if got := runFilter(t, plain, auditArch, c.nr, c.args...); got != A {
			t.Errorf("default filter refused %d: %#x", c.nr, got)
		}
	}
}

// strict-degraded on this machine's real kernel, planned for an older one:
// the Landlock rights of each lower ABI the kernel can apply, with the
// seccomp stand-ins, applied for real. The connector runs, and what the
// stand-ins cover is denied; what it records and warns names the ABI.
func TestStrictDegradedOnThisKernel(t *testing.T) {
	real := requireSandbox(t, false)
	dir, _ := installed(t)
	victim := filepath.Join(t.TempDir(), "platform-data")
	pathSock := filepath.Join(t.TempDir(), "service.sock")
	pl, err := net.Listen("unix", pathSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pl.Close() })
	abstract := "artio-connect-degraded-" + strconv.Itoa(os.Getpid())
	al, err := net.Listen("unix", "@"+abstract)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })
	options := map[string]string{
		"truncate": victim, "trunc_open": victim, "kill": strconv.Itoa(os.Getpid()),
		"signal_self": "1", "create_tmp": "1", "write_tmp": "1",
		"unix_connect": pathSock, "abstract": abstract,
	}
	for _, abi := range []int{1, 2, 3, 4, 5, 6} {
		if abi > real.abi {
			continue
		}
		t.Run(fmt.Sprintf("as ABI %d", abi), func(t *testing.T) {
			fakeKernel(t, supportAt(abi))
			resetDegradedWarnings(t)
			// The control: the default mode, planned for the same ABI, leaves
			// the holes the stand-ins close.
			if abi < 3 {
				if err := os.WriteFile(victim, []byte("must survive"), 0o600); err != nil {
					t.Fatal(err)
				}
				found, err := LoadWith(dir, Options{})
				if err != nil {
					t.Fatal(err)
				}
				on, err := probeRows(t, find(t, found, "test-probe"), map[string]string{"truncate": victim, "kill": strconv.Itoa(os.Getpid())})
				if err != nil {
					t.Fatal(err)
				}
				if on["truncate"] != "ok" || on["kill"] != "ok" {
					t.Errorf("sandbox on as ABI %d: %v; the stand-ins are proven only if these are holes without them", abi, on)
				}
				if b, _ := os.ReadFile(victim); len(b) != 0 {
					t.Error("truncate(2) did not truncate under Landlock without its truncate right")
				}
			}
			if err := os.WriteFile(victim, []byte("must survive"), 0o600); err != nil {
				t.Fatal(err)
			}
			before := len(forwarded.String())
			found, err := LoadWith(dir, Options{Sandbox: SandboxStrictDegraded})
			if err != nil {
				t.Fatal(err)
			}
			c := find(t, found, "test-probe")
			got, err := probeRows(t, c, options)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("strict-degraded as ABI %d: %v", abi, got)
			denied := func(k string) bool {
				return strings.Contains(got[k], "permission denied") || strings.Contains(got[k], "operation not permitted")
			}
			for _, k := range []string{"truncate", "kill", "unix_connect", "abstract"} {
				if !denied(k) {
					t.Errorf("%s gave %q, want denied", k, got[k])
				}
			}
			for _, k := range []string{"signal_self", "create_tmp", "write_tmp"} {
				if got[k] != "ok" {
					t.Errorf("%s gave %q; it should be allowed", k, got[k])
				}
			}
			if b, _ := os.ReadFile(victim); string(b) != "must survive" {
				t.Error("the connector truncated a file outside its directory")
			}
			if c.Sandbox.Mode != "strict-degraded" || c.Sandbox.LandlockABI != abi {
				t.Errorf("Connector.Sandbox %+v", c.Sandbox)
			}
			log := forwarded.String()[before:]
			warning := fmt.Sprintf("WARNING: %s=strict-degraded on Landlock ABI %d", SandboxEnv, abi)
			if !strings.Contains(log, warning) {
				t.Errorf("no warning %q in:\n%s", warning, log)
			}
		})
	}
}

// resetDegradedWarnings forgets the strict-degraded warnings logged so far,
// now and when the test ends, so that a test sees the warning its own loads
// log.
func resetDegradedWarnings(t *testing.T) {
	t.Helper()
	reset := func() {
		degradedMu.Lock()
		defer degradedMu.Unlock()
		degradedWarned = map[string]bool{}
	}
	reset()
	t.Cleanup(reset)
}

var landlockName = regexp.MustCompile(`LANDLOCK_[A-Z_]+`)

// strict-degraded logs one WARNING per process, not one per connector, and
// it names only the rights this ABI leaves to seccomp or unenforced: on ABI
// 6 to 8 RESOLVE_UNIX alone (as strict does), from ABI 9 nothing and no
// warning. Before iteration 17 every load logged it, and with "NOT
// enforced: none" on ABI 5 to 8.
func TestStrictDegradedWarnsOnceNamingOnlyItsRights(t *testing.T) {
	for abi := 1; abi <= 10; abi++ {
		t.Run(fmt.Sprintf("ABI %d", abi), func(t *testing.T) {
			fakeKernel(t, supportAt(abi))
			resetDegradedWarnings(t)
			var out bytes.Buffer
			old := logOutput
			logOutput = &out
			t.Cleanup(func() { logOutput = old })
			for _, name := range []string{"artio-connector-a", "artio-connector-b", "artio-connector-c"} {
				if _, err := prepare("/x/"+name, Options{Sandbox: SandboxStrictDegraded, DigestsPinned: true}); err != nil {
					t.Fatal(err)
				}
			}
			var warnings []string
			for _, line := range strings.Split(out.String(), "\n") {
				if strings.Contains(line, "WARNING") {
					warnings = append(warnings, line)
				}
			}
			want := map[string]bool{}
			for name, lacking := range map[string]bool{
				"LANDLOCK_ACCESS_FS_TRUNCATE":         abi < 3,
				"LANDLOCK_ACCESS_FS_IOCTL_DEV":        abi < 5,
				"LANDLOCK_SCOPE_SIGNAL":               abi < 6,
				"LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET": abi < 6,
				"LANDLOCK_ACCESS_FS_RESOLVE_UNIX":     abi < 9,
			} {
				if lacking {
					want[name] = true
				}
			}
			if len(want) == 0 {
				if len(warnings) != 0 {
					t.Fatalf("ABI %d has nothing to warn of, but logged %q", abi, warnings)
				}
				return
			}
			if len(warnings) != 1 {
				t.Fatalf("three connectors logged %d warnings, want one:\n%s", len(warnings), strings.Join(warnings, "\n"))
			}
			w := warnings[0]
			t.Log(w)
			if !strings.HasPrefix(w, fmt.Sprintf("WARNING: %s=strict-degraded on Landlock ABI %d", SandboxEnv, abi)) {
				t.Errorf("the warning does not lead with the mode and ABI: %q", w)
			}
			got := map[string]bool{}
			for _, name := range landlockName.FindAllString(w, -1) {
				got[name] = true
			}
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("ABI %d: the warning names %v, want only %v", abi, got, want)
			}
			if strings.Contains(w, "none") || strings.Contains(w, "artio-connector-") {
				t.Errorf("the warning carries noise: %q", w)
			}
			if same := strings.Contains(w, "the same as strict"); same != (abi >= 6) {
				t.Errorf("ABI %d: says the same as strict: %v", abi, same)
			}
		})
	}
}

// A verified script connector larger than Options.MaxScriptBytes is refused
// with ErrScriptTooLarge: at load, and by the run's sealed copy when the
// file has grown since (which never holds more than the limit in memory).
// Before iteration 17 the copy read the whole file into the memfd.
func TestAScriptOverTheLimitIsRefused(t *testing.T) {
	dir := t.TempDir()
	kind := "big-script"
	body := streamScript(kind, `printf '{"columns":["a"]}\n["1"]\n{"eof":true}\n'`)
	exe := script(t, dir, "artio-connector-"+kind, body)
	key, ring := throwawayKey(t)
	sign(t, exe, key, trust.Capabilities{})
	info, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}

	_, err = prepare(exe, Options{TrustedKeys: ring, Sandbox: SandboxOff, MaxScriptBytes: info.Size() - 1})
	if !errors.Is(err, ErrScriptTooLarge) {
		t.Fatalf("a script one byte over the limit: %v, want ErrScriptTooLarge", err)
	}

	x, err := prepare(exe, Options{TrustedKeys: ring, Sandbox: SandboxOff, MaxScriptBytes: info.Size()})
	if err != nil {
		t.Fatalf("a script at the limit: %v", err)
	}
	f, err := os.OpenFile(exe, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(bytes.Repeat([]byte("#"), 1<<20)); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, _, err := x.command("describe", t.TempDir(), nil); !errors.Is(err, ErrScriptTooLarge) {
		t.Fatalf("a script grown past the limit after load: %v, want ErrScriptTooLarge", err)
	}
	if d := (Options{}).maxScriptBytes(); d != DefaultMaxScriptBytes {
		t.Errorf("the default limit is %d", d)
	}
}
