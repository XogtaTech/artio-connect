// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package process

import (
	"os"
	"syscall"
)

// terminate asks a connector to stop: SIGTERM, which Serve turns into the
// cancellation of the connector's context.
func terminate(p *os.Process) error { return p.Signal(syscall.SIGTERM) }

// stopSignals are the signals Serve treats as a request to stop.
var stopSignals = []os.Signal{syscall.SIGTERM, os.Interrupt}
