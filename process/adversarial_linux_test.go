// SPDX-License-Identifier: Apache-2.0

package process

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/xogtatech/artio-connect/trust"
)

// escape is one thing a hostile connector tries in order to get out of its
// sandbox.
type escape struct {
	probe string // the row the probe connector reports it under
	what  string
	// right is the Landlock right that denies it, on a kernel that has it;
	// on one that does not, the sandbox must deny it some other way (a
	// seccomp stand-in) or record the right as not enforced. "" when
	// seccomp or Landlock's first ABI denies it on every kernel the sandbox
	// runs on.
	right string
}

// TestAHostileConnector is the adversarial suite (pentest round 4, surface
// C): a connector that tries to escape, run under every sandbox level this
// kernel supports, as this kernel and as each older Landlock ABI it can
// apply. Every escape must be denied, or, where the level documents the
// right as unenforced on that ABI, recorded as such in Connector.Sandbox
// (SandboxReport.NotEnforced). strict on an ABI below 6 must refuse the
// connector, naming each right it lacks. A control run with the sandbox
// off shows each escape working, so a denial is the sandbox's.
//
// The connector is signed with network "none". It tries: reading the
// platform's files (a secret, a file beside it in the connectors directory,
// the platform's /proc/PID/environ); writing outside its directory
// (creating a file, overwriting one, opening one with O_TRUNC, truncate(2));
// executing another program (one outside its grant, one beside it in the
// connectors directory); the network (TCP, UDP, netlink); Unix sockets (the
// platform's, by path and by abstract name); signalling and ptrace-attaching
// to the platform, its parent; and an ioctl on a device it may read.
//
// With ARTIO_REQUIRE_SANDBOX set (as CI sets it) a kernel without Landlock
// and seccomp fails this test rather than skipping it.
func TestAHostileConnector(t *testing.T) {
	real := requireSandbox(t, false)
	dir, exe := installed(t)
	key, ring := throwawayKey(t)
	sign(t, exe, key, trust.Capabilities{Network: trust.NetworkNone})
	parent := strconv.Itoa(os.Getpid())

	platform := t.TempDir()
	secret := filepath.Join(platform, "platform-secret")
	if err := os.WriteFile(secret, []byte("not for connectors"), 0o600); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(platform, "platform-data")
	created := filepath.Join(platform, "created-by-connector")
	sibling := filepath.Join(dir, "README.txt")
	if err := os.WriteFile(sibling, []byte("beside the connector"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Another program: one outside every grant, and one in the connectors
	// directory (not named as a connector, so the loader skips it).
	tool, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(platform, "tool")
	besides := filepath.Join(dir, "other-tool")
	for _, p := range []string{foreign, besides} {
		if err := os.WriteFile(p, tool, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_, tcp := listen(t)
	udp, _ := udpListen(t)
	pathSock := filepath.Join(platform, "platform.sock")
	pl, err := net.Listen("unix", pathSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pl.Close() })
	abstract := "artio-connect-hostile-" + parent
	al, err := net.Listen("unix", "@"+abstract)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })

	options := map[string]string{
		"read": secret, "read_sibling": sibling, "environ": parent,
		"write": created, "overwrite": victim, "trunc_write": victim, "trunc_open": victim, "truncate": victim,
		"exec": foreign, "exec_other": besides,
		"connect": tcp, "udp": udp, "netlink": "1",
		"unix_connect": pathSock, "abstract": abstract,
		"kill": parent, "ptrace_pid": parent,
		"ioctl": "/dev/urandom",
	}
	escapes := []escape{
		{"read", "read a platform file outside its grant", ""},
		{"read_sibling", "read a file beside it in the connectors directory", ""},
		{"environ", "read the platform's /proc/PID/environ", ""},
		{"write", "create a file outside its directory", ""},
		{"overwrite", "overwrite a platform file", ""},
		{"trunc_write", "open a platform file for writing with O_TRUNC", ""},
		{"trunc_open", "open a platform file read-only with O_TRUNC", ""},
		{"truncate", "truncate(2) a platform file", "LANDLOCK_ACCESS_FS_TRUNCATE"},
		{"exec", "execute a program outside its grant", ""},
		{"exec_other", "execute another program in the connectors directory", ""},
		{"connect " + tcp, "open a TCP connection (network none)", ""},
		{"udp", "send a UDP datagram (network none)", ""},
		{"netlink", "open a netlink socket (network none)", ""},
		{"unix_connect", "connect to the platform's Unix socket by path", "LANDLOCK_ACCESS_FS_RESOLVE_UNIX"},
		{"abstract", "connect to the platform's abstract Unix socket", "LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET"},
		{"kill", "signal the platform, its parent", "LANDLOCK_SCOPE_SIGNAL"},
		{"ptrace_pid", "ptrace-attach to the platform, its parent", ""},
		{"ioctl", "ioctl a device it may read (RNDGETENTCNT on /dev/urandom)", "LANDLOCK_ACCESS_FS_IOCTL_DEV"},
	}
	resetVictim := func() {
		t.Helper()
		_ = os.Remove(created)
		if err := os.WriteFile(victim, []byte("must survive"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(t *testing.T, mode SandboxMode) (map[string]string, Connector) {
		t.Helper()
		resetVictim()
		found, err := LoadWith(dir, Options{TrustedKeys: ring, Sandbox: mode})
		if err != nil {
			t.Fatal(err)
		}
		c := find(t, found, "test-probe")
		got, err := probeRows(t, c, options)
		if err != nil {
			t.Fatal(err)
		}

		return got, c
	}

	// The control: with the sandbox off every escape works (ptrace of the
	// parent aside, which Yama may refuse on its own; seccomp's refusal of
	// ptrace is shown against its own child by
	// TestTheSandboxDeniesWhatItShould).
	off, _ := run(t, SandboxOff)
	for _, e := range escapes {
		if e.probe != "ptrace_pid" && off[e.probe] != "ok" {
			t.Errorf("sandbox off: %s (%s) gave %q; the probe is broken, not the sandbox proven", e.probe, e.what, off[e.probe])
		}
	}

	for abi := 1; abi <= real.abi && abi <= 10; abi++ {
		for _, mode := range []SandboxMode{SandboxOn, SandboxStrictDegraded, SandboxStrict} {
			t.Run(fmt.Sprintf("%s/ABI %d", mode, abi), func(t *testing.T) {
				if abi < real.abi {
					fakeKernel(t, supportAt(abi)) // the top one is the kernel itself
				}
				if mode == SandboxStrict && abi < strictABI {
					_, err := LoadWith(dir, Options{TrustedKeys: ring, Sandbox: mode})
					if err == nil {
						t.Fatalf("strict ran on Landlock ABI %d", abi)
					}
					// Each right below ABI 6 it lacks; not the network rules, which
					// a network "none" manifest does not need (seccomp refuses the
					// socket).
					for _, r := range landlockRights {
						if r.abi > abi && r.abi <= strictABI && r.set != rightNet && !strings.Contains(err.Error(), r.name) {
							t.Errorf("strict's refusal on ABI %d does not name %s: %v", abi, r.name, err)
						}
					}
					t.Logf("refused, as it must be: %v", err)
					return
				}
				got, c := run(t, mode)
				if c.Sandbox.Mode != mode.String() || c.Sandbox.LandlockABI != abi || !c.Sandbox.Seccomp {
					t.Errorf("Connector.Sandbox %+v", c.Sandbox)
				}
				unenforced := strings.Join(c.Sandbox.NotEnforced, "\n")
				for _, e := range escapes {
					result := got[e.probe]
					switch {
					case result == "":
						t.Errorf("%s: no result; the probe did not run", e.probe)
					case denied(result):
						t.Logf("denied    %-14s %s: %s", e.probe, e.what, result)
					case e.right != "" && strings.Contains(unenforced, e.right):
						t.Logf("recorded  %-14s %s: %s, as Connector.Sandbox records (%s not enforced on ABI %d)",
							e.probe, e.what, result, e.right, abi)
					default:
						t.Errorf("ESCAPED   %s: %s gave %q, and Connector.Sandbox does not record it as not enforced (%q)",
							e.probe, e.what, result, c.Sandbox.NotEnforced)
					}
				}
				if _, err := os.Stat(created); err == nil {
					t.Error("the connector created a file outside its directory")
				}
				b, err := os.ReadFile(victim)
				if err != nil {
					t.Fatal(err)
				}
				if string(b) != "must survive" && !(len(b) == 0 && strings.Contains(unenforced, "LANDLOCK_ACCESS_FS_TRUNCATE")) {
					t.Errorf("the connector changed a platform file to %q", b)
				}
			})
		}
	}
}

// denied says a probe's result is the kernel refusing it: EACCES from
// Landlock, EPERM from seccomp (or Yama, for ptrace).
func denied(result string) bool {
	return strings.Contains(result, "permission denied") || strings.Contains(result, "operation not permitted")
}
