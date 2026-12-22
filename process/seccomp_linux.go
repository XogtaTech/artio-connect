// SPDX-License-Identifier: Apache-2.0

package process

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The seccomp filter is a deny-list: every syscall not named here is
// allowed. Its job is to take away the calls that let one process reach
// into another (ptrace, process_vm_*, pidfd_getfd), into the kernel
// (modules, kexec, bpf, perf, keyrings, io_uring), or out of its view of the
// filesystem (mount and the new mount API, namespaces, chroot,
// open_by_handle_at). It is not a sandbox on its own; Landlock is what limits
// the filesystem and the network.
//
// Denied calls fail with EPERM, except clone3, which fails with ENOSYS so
// that a C library falls back to clone, whose flags the filter can read:
// clone with a namespace flag fails with EPERM. A syscall made through
// another ABI than the platform's (i386 or x32 on amd64) kills the process.
//
// With unixOnly (a signed manifest's network "none"), socket() for any
// address family but AF_UNIX also fails with EPERM: no TCP, no UDP, no raw,
// packet or netlink socket. Landlock limits TCP by port but has no rules for
// UDP, so this is what makes "none" mean no network. A socket inherited from
// the platform would escape it; the platform passes the connector none (its
// stdin, stdout and stderr are pipes).
//
// With noUnix (strict mode on a kernel whose Landlock cannot limit Unix
// sockets by path), socket() for AF_UNIX fails with EPERM as well, and so
// does socketpair() for datagram sockets: a connector can reach no Unix
// socket outside itself, by path or abstract name. A stream socketpair is
// allowed; it is connected to its own other end and nothing else.

const (
	retAllow = unix.SECCOMP_RET_ALLOW
	retKill  = unix.SECCOMP_RET_KILL_PROCESS
	retEPERM = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	retNOSYS = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)

	// namespaceFlags are the clone flags that make a namespace.
	namespaceFlags = unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC |
		unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWTIME

	// seccomp_data offsets: int nr; u32 arch; u64 ip; u64 args[6].
	offNR   = 0
	offArch = 4
	offArg0 = 16 // the low 32 bits of args[0] on a little-endian machine
	offArg1 = 24 // and of args[1]
	// sockTypeMask is the socket type without its flags (SOCK_TYPE_MASK).
	sockTypeMask = 0xf
	x32Flag      = 0x40000000
)

// filterRules are the plan's additions to the deny-list.
type filterRules struct {
	unixOnly   bool   // socket() for AF_UNIX only
	noUnix     bool   // no socket(AF_UNIX), no datagram socketpair()
	noTruncate bool   // no truncate(2)
	signalPid  uint32 // when not 0: signals only to this pid
}

func seccompFilter(r filterRules) []unix.SockFilter {
	unixOnly, noUnix := r.unixOnly, r.noUnix
	var f []unix.SockFilter
	stmt := func(code uint16, k uint32) { f = append(f, unix.SockFilter{Code: code, K: k}) }
	jeq := func(k uint32, jt, jf uint8) {
		f = append(f, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: k, Jt: jt, Jf: jf})
	}
	load := func(off uint32) { stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, off) }
	ret := func(k uint32) { stmt(unix.BPF_RET|unix.BPF_K, k) }

	load(offArch)
	jeq(auditArch, 1, 0)
	ret(retKill)
	load(offNR)
	if checkX32 {
		f = append(f, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: x32Flag, Jt: 0, Jf: 1})
		ret(retKill)
	}
	for _, nr := range deniedSyscalls() {
		jeq(nr, 0, 1)
		ret(retEPERM)
	}
	switch {
	case noUnix && unixOnly:
		jeq(sysSocket, 0, 1)
		ret(retEPERM)
	case noUnix:
		jeq(sysSocket, 0, 3) // not socket: past the three below
		load(offArg0)        // the address family
		jeq(unix.AF_UNIX, 0, 1)
		ret(retEPERM)
		load(offNR)
	case unixOnly:
		jeq(sysSocket, 0, 4) // not socket: past the four below
		load(offArg0)        // the address family
		jeq(unix.AF_UNIX, 0, 1)
		ret(retAllow)
		ret(retEPERM)
	}
	if r.noTruncate {
		// Landlock before ABI 3 does not check truncate(2), which names a
		// path. ftruncate(2) and an open with O_TRUNC need a descriptor
		// open for writing, which Landlock's write right already confines
		// to the private directory.
		jeq(sysTruncate, 0, 1)
		ret(retEPERM)
	}
	if r.signalPid != 0 {
		// Without Landlock's signal scope: a signal only to its own pid (the
		// launcher's, which the connector keeps across exec). Not its
		// children, nor a process group (pid 0 is the platform's group).
		jeq(sysTkill, 0, 1)
		ret(retEPERM)
		jeq(sysPidfdSendSignal, 0, 1)
		ret(retEPERM)
		for _, nr := range []uint32{sysKill, sysTgkill, sysRtSigqueueinfo, sysRtTgsigqueueinfo} {
			jeq(nr, 0, 4) // not this call: past the four below
			load(offArg0) // the pid, or the thread group
			jeq(r.signalPid, 0, 1)
			ret(retAllow)
			ret(retEPERM)
		}
	}
	if noUnix {
		// socketpair makes Unix sockets only; a connected stream pair reaches
		// nothing else, but a datagram socket can be sent to a named one.
		jeq(sysSocketpair, 0, 5) // not socketpair: past the five below
		load(offArg1)            // the type, with SOCK_NONBLOCK and SOCK_CLOEXEC
		stmt(unix.BPF_ALU|unix.BPF_AND|unix.BPF_K, sockTypeMask)
		jeq(unix.SOCK_DGRAM, 0, 1)
		ret(retEPERM)
		ret(retAllow)
	}
	jeq(sysClone3, 0, 1)
	ret(retNOSYS)
	jeq(sysClone, 0, 3)
	load(offArg0)
	f = append(f, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: namespaceFlags, Jt: 0, Jf: 1})
	ret(retEPERM)
	ret(retAllow)

	return f
}

// applySeccomp installs the filter on the calling thread. no_new_privs must
// already be set.
func applySeccomp(r filterRules) error {
	f := seccompFilter(r)
	n := len(f)
	if n == 0 || n > unix.BPF_MAXINSNS { // the kernel's limit, and what keeps Len in a uint16
		return fmt.Errorf("seccomp filter of %d instructions", n)
	}
	prog := unix.SockFprog{Len: uint16(n), Filter: &f[0]}

	return unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0)
}
