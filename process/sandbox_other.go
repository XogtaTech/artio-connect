// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package process

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"

	"github.com/xogtatech/artio-connect/trust"
)

// sandboxPlan has no members outside Linux: there is no sandbox to plan.
type sandboxPlan struct{}

func (*sandboxPlan) command(exe string, argv []string, dir string, env []string, fd *os.File, exeFD bool) *exec.Cmd {
	panic("unreachable: no sandbox outside Linux")
}

// execByDescriptor is false outside Linux: there is no portable way to
// execute an open file, so a verified executable is copied into the run's
// private directory, checked there, and the copy is run.
const execByDescriptor = false

// descriptorPath is unused outside Linux.
const descriptorPath = ""

// scriptByDescriptor is false outside Linux: a verified script is run as a
// verified copy in the run's private directory.
const scriptByDescriptor = false

func sealedCopy(path, want string, limit int64) (*os.File, error) {
	panic("unreachable: no memfd outside Linux")
}

// planSandbox outside Linux: signatures, the minimal environment and the
// credential on stdin are all there is. Strict modes refuse.
func planSandbox(path string, caps trust.Capabilities, signed bool, opts Options) (*sandboxPlan, SandboxReport, error) {
	report := SandboxReport{Mode: opts.Sandbox.String(), OS: runtime.GOOS}
	switch opts.Sandbox {
	case SandboxStrict, SandboxStrictDegraded:
		return nil, report, fmt.Errorf("%s=%s, and there is no connector sandbox on %s", SandboxEnv, opts.Sandbox, runtime.GOOS)
	case SandboxOff:
		report.Note = "sandbox off (" + SandboxEnv + "=off)"
		return nil, report, nil
	}
	report.NotEnforced = []string{"no sandbox on " + runtime.GOOS}
	note := "no sandbox on " + runtime.GOOS + " (signatures only)"
	switch {
	case caps.RestrictsNetwork():
		note += "; the manifest's network restriction is not enforced here"
	case !signed:
		note += "; network NOT restricted (unsigned connector)"
	}
	report.Note = note

	return nil, report, nil
}
