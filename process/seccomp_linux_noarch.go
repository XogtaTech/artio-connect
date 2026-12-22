// SPDX-License-Identifier: Apache-2.0

//go:build linux && !amd64 && !arm64

package process

// No filter for this architecture: auditArch 0 tells probeKernel that
// seccomp cannot be applied, which the log line and strict mode report.
const (
	auditArch = 0
	checkX32  = false
	sysClone  = 0
	sysClone3 = 0
	sysSocket = 0

	sysSocketpair = 0

	sysTruncate                                     = 0
	sysKill, sysTkill, sysTgkill, sysRtSigqueueinfo = 0, 0, 0, 0
	sysRtTgsigqueueinfo, sysPidfdSendSignal         = 0, 0
)

func deniedSyscalls() []uint32 { return nil }
