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

func (*sandboxPlan) command(path, verb, dir string, env []string, exe *os.File) *exec.Cmd {
	panic("unreachable: no sandbox outside Linux")
}

// planSandbox outside Linux: signatures, the minimal environment and the
// credential on stdin are all there is. Strict mode refuses.
func planSandbox(path string, caps trust.Capabilities, opts Options) (*sandboxPlan, string, error) {
	switch opts.Sandbox {
	case SandboxStrict:
		return nil, "", fmt.Errorf("%s=strict, and there is no connector sandbox on %s", SandboxEnv, runtime.GOOS)
	case SandboxOff:
		return nil, "sandbox off (" + SandboxEnv + "=off)", nil
	}
	note := "no sandbox on " + runtime.GOOS + " (signatures only)"
	if caps.RestrictsNetwork() {
		note += "; the manifest's network restriction is not enforced here"
	}

	return nil, note, nil
}
