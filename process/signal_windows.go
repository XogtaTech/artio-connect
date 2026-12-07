// SPDX-License-Identifier: Apache-2.0

//go:build windows

package process

import "os"

// terminate stops a connector. Windows has no signal a parent can send a
// console-less child that the child can catch, so this is the kill the grace
// period would end in anyway: the connector gets no chance to write an error
// line or release what it holds, and the platform reports the read as
// cancelled. PROTOCOL.md says so.
func terminate(p *os.Process) error { return p.Kill() }

// stopSignals are the signals Serve treats as a request to stop: Ctrl-C
// when a person runs a connector in a console.
var stopSignals = []os.Signal{os.Interrupt}
