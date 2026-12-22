// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os/exec"
	"strconv"
	"syscall"
)

// signalZero sends signal 0, which delivers nothing but is checked as a
// signal would be.
func signalZero(pid string) error {
	n, err := strconv.Atoi(pid)
	if err != nil {
		return err
	}

	return syscall.Kill(n, 0)
}

// ptraceChild starts a child and attaches to it: allowed by the kernel (a
// process may trace its own descendant, whatever Yama says), so a failure
// is the sandbox's.
func ptraceChild() error {
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		return err
	}
	defer func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	}()
	if err := syscall.PtraceAttach(child.Process.Pid); err != nil {
		return err
	}
	_ = syscall.PtraceDetach(child.Process.Pid)

	return nil
}
