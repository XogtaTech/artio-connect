// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package main

import "errors"

func ptraceChild() error { return errors.New("ptrace probe is Linux only") }

func signalZero(string) error { return errors.New("kill probe is Linux only") }

func ptraceAttach(string) error { return errors.New("ptrace probe is Linux only") }

func deviceIoctl(string) error { return errors.New("ioctl probe is Linux only") }

func netlinkSocket() error { return errors.New("netlink probe is Linux only") }
