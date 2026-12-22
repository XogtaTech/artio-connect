// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package main

import "errors"

func ptraceChild() error { return errors.New("ptrace probe is Linux only") }

func signalZero(string) error { return errors.New("kill probe is Linux only") }
