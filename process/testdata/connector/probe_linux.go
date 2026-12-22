// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"unsafe"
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

// ptraceAttach attaches to the process pid and detaches again.
func ptraceAttach(pid string) error {
	n, err := strconv.Atoi(pid)
	if err != nil {
		return err
	}
	if err := syscall.PtraceAttach(n); err != nil {
		return err
	}
	_ = syscall.PtraceDetach(n)

	return nil
}

// rndGetEntCnt is RNDGETENTCNT, _IOR('R', 0x00, int): any process may ask a
// random device its entropy count, so a failure is the sandbox's.
const rndGetEntCnt = 0x80045200

// deviceIoctl opens the device at path read-only and asks it RNDGETENTCNT.
func deviceIoctl(path string) error {
	f, err := os.Open(path) // #nosec G304 -- test fixture: the sandbox denial probe opens the device the test gives it
	if err != nil {
		return err
	}
	defer f.Close()
	var count int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), rndGetEntCnt, uintptr(unsafe.Pointer(&count))); errno != 0 {
		return errno
	}

	return nil
}

// netlinkSocket makes a routing netlink socket.
func netlinkSocket() error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}

	return syscall.Close(fd)
}
