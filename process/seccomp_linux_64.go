// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package process

import "golang.org/x/sys/unix"

const (
	sysClone  = unix.SYS_CLONE
	sysClone3 = unix.SYS_CLONE3
	sysSocket = unix.SYS_SOCKET

	sysSocketpair = unix.SYS_SOCKETPAIR

	sysTruncate         = unix.SYS_TRUNCATE
	sysKill             = unix.SYS_KILL
	sysTkill            = unix.SYS_TKILL
	sysTgkill           = unix.SYS_TGKILL
	sysRtSigqueueinfo   = unix.SYS_RT_SIGQUEUEINFO
	sysRtTgsigqueueinfo = unix.SYS_RT_TGSIGQUEUEINFO
	sysPidfdSendSignal  = unix.SYS_PIDFD_SEND_SIGNAL
)

// deniedSyscalls are the syscalls the filter refuses with EPERM, besides
// clone with namespace flags (and clone3, refused with ENOSYS).
func deniedSyscalls() []uint32 {
	common := []uint32{
		// another process
		unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
		unix.SYS_PIDFD_GETFD, unix.SYS_KCMP,
		// the filesystem's shape, and namespaces
		unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT,
		unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_FSPICK, unix.SYS_MOVE_MOUNT,
		unix.SYS_OPEN_TREE, unix.SYS_MOUNT_SETATTR, unix.SYS_SETNS, unix.SYS_UNSHARE,
		unix.SYS_OPEN_BY_HANDLE_AT, unix.SYS_NAME_TO_HANDLE_AT,
		// the kernel
		unix.SYS_KEXEC_LOAD, unix.SYS_KEXEC_FILE_LOAD, unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE,
		unix.SYS_DELETE_MODULE, unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_USERFAULTFD,
		unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
		unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
		unix.SYS_REBOOT, unix.SYS_SWAPON, unix.SYS_SWAPOFF, unix.SYS_ACCT, unix.SYS_QUOTACTL,
		unix.SYS_SYSLOG, unix.SYS_VHANGUP,
		// the machine's clock and name
		unix.SYS_SETTIMEOFDAY, unix.SYS_CLOCK_SETTIME, unix.SYS_CLOCK_ADJTIME, unix.SYS_ADJTIMEX,
		unix.SYS_SETHOSTNAME, unix.SYS_SETDOMAINNAME,
	}

	return append(common, archDenied...)
}
