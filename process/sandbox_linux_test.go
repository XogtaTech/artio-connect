// SPDX-License-Identifier: Apache-2.0

package process

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/xogtatech/artio-connect/trust"
)

// requireSandbox skips a test the kernel cannot run, unless
// ARTIO_REQUIRE_SANDBOX is set (as CI sets it), when it fails instead: a
// denial test that quietly skipped would prove nothing.
func requireSandbox(t *testing.T, network bool) kernelSupport {
	t.Helper()
	k := probeKernel()
	var missing []string
	if k.abi == 0 {
		missing = append(missing, "Landlock")
	}
	if !k.seccomp {
		missing = append(missing, "seccomp")
	}
	if network && k.net&llNetConnectTCP == 0 {
		missing = append(missing, "Landlock network rules (ABI 4)")
	}
	if len(missing) > 0 {
		msg := "this kernel lacks " + strings.Join(missing, ", ")
		if os.Getenv("ARTIO_REQUIRE_SANDBOX") != "" {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}
	t.Logf("Landlock ABI %d, fs rights %#x, net rights %#x, scopes %#x, seccomp %v",
		k.abi, k.fs, k.net, k.scoped, k.seccomp)

	return k
}

func listen(t *testing.T) (net.Listener, string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	return l, l.Addr().String()
}

// The sandbox proves itself by denial: the same probes, run by the same
// signed connector, succeed with the sandbox off and fail with it on.
func TestTheSandboxDeniesWhatItShould(t *testing.T) {
	requireSandbox(t, true)
	dir, exe := installed(t)
	key, ring := throwawayKey(t)

	secretDir := t.TempDir()
	secret := filepath.Join(secretDir, "platform-secret")
	if err := os.WriteFile(secret, []byte("not for connectors"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "written-by-connector")
	_, allowed := listen(t)
	_, denied := listen(t)
	allowedPort, _ := strconv.Atoi(allowed[strings.LastIndex(allowed, ":")+1:])
	sign(t, exe, key, trust.Capabilities{Network: trust.NetworkTCPPorts, TCPPorts: []uint16{uint16(allowedPort)}})

	options := map[string]string{
		"read":         secret,
		"write":        outside,
		"write_tmp":    "1",
		"connect":      allowed + "," + denied,
		"environ":      strconv.Itoa(os.Getpid()),
		"exec":         "/bin/true",
		"ptrace_child": "1",
	}
	run := func(mode SandboxMode) map[string]string {
		t.Helper()
		_ = os.Remove(outside)
		found, err := LoadWith(dir, Options{TrustedKeys: ring, Sandbox: mode})
		if err != nil {
			t.Fatal(err)
		}
		got, err := probeRows(t, find(t, found, "test-probe"), options)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("sandbox %s:", mode)
		for _, k := range []string{"read", "write", "write_tmp", "connect " + allowed, "connect " + denied, "environ", "exec", "ptrace"} {
			t.Logf("  %-26s %s", k, got[k])
		}

		return got
	}

	// The control: without the sandbox, every probe works, so a failure
	// below is the sandbox's doing and not the test machine's.
	off := run(SandboxOff)
	for k, v := range off {
		if v != "ok" {
			t.Errorf("sandbox off: %s failed (%s); the probe is broken, not the sandbox proven", k, v)
		}
	}

	on := run(SandboxStrict)
	mustFail := map[string]string{
		"read":              "permission denied",       // Landlock: outside its directory
		"write":             "permission denied",       // Landlock: outside its temporary directory
		"connect " + denied: "permission denied",       // Landlock: port not in the manifest
		"environ":           "permission denied",       // Landlock: the platform's /proc/<pid>/environ
		"ptrace":            "operation not permitted", // seccomp
	}
	for k, want := range mustFail {
		if !strings.Contains(on[k], want) {
			t.Errorf("sandboxed: %s gave %q, want %q", k, on[k], want)
		}
	}
	for _, k := range []string{"write_tmp", "connect " + allowed, "exec"} {
		if on[k] != "ok" {
			t.Errorf("sandboxed: %s gave %q; it should be allowed", k, on[k])
		}
	}
	if _, err := os.Stat(outside); err == nil {
		t.Error("the sandboxed connector wrote outside its directory")
	}
	if !strings.Contains(forwarded.String(), "sandbox: Landlock ABI") {
		t.Error("the load did not log the sandbox it applied")
	}
}

// The ordinary connector works unchanged in the sandbox, including over
// protocol 2 and through the conformance suite: TestMain's registration
// runs with the default options, which on Linux is the sandbox on. This
// checks it really was on.
func TestTheRegisteredConnectorRanSandboxed(t *testing.T) {
	requireSandbox(t, false)
	registered(t)
	for _, line := range strings.Split(forwarded.String(), "\n") {
		if strings.HasPrefix(line, "connector artio-connector-test: signature not checked; sandbox: Landlock ABI") {
			t.Log(line)
			return
		}
	}
	t.Errorf("the registered connector was not sandboxed; log:\n%s", forwarded.String())
}

// A signed manifest with network "none" denies every TCP connect.
func TestNetworkNoneDeniesTCP(t *testing.T) {
	requireSandbox(t, true)
	dir, exe := installed(t)
	key, ring := throwawayKey(t)
	sign(t, exe, key, trust.Capabilities{Network: trust.NetworkNone})
	_, addr := listen(t)
	found, err := LoadWith(dir, Options{TrustedKeys: ring})
	if err != nil {
		t.Fatal(err)
	}
	got, err := probeRows(t, find(t, found, "test-probe"), map[string]string{"connect": addr})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got["connect "+addr], "permission denied") {
		t.Errorf("network none: connect gave %q", got["connect "+addr])
	}
}

// An operator-listed path is readable in the sandbox; nothing else beside
// it is.
func TestSandboxReadGrantsAPath(t *testing.T) {
	requireSandbox(t, false)
	dir, _ := installed(t)
	grantDir := t.TempDir()
	granted := filepath.Join(grantDir, "ca.pem")
	_ = os.WriteFile(granted, []byte("pem"), 0o644)
	other := filepath.Join(grantDir, "other")
	_ = os.WriteFile(other, []byte("x"), 0o644)
	found, err := LoadWith(dir, Options{SandboxRead: []string{granted}})
	if err != nil {
		t.Fatal(err)
	}
	c := find(t, found, "test-probe")
	if got, _ := probeRows(t, c, map[string]string{"read": granted}); got["read"] != "ok" {
		t.Errorf("the granted file: %q", got["read"])
	}
	if got, _ := probeRows(t, c, map[string]string{"read": other}); !strings.Contains(got["read"], "permission denied") {
		t.Errorf("a file beside the granted one: %q", got["read"])
	}
}

func TestSeccompFilterShape(t *testing.T) {
	f := seccompFilter()
	if len(f) > 4096 {
		t.Fatalf("filter has %d instructions; the kernel allows 4096", len(f))
	}
	if auditArch == 0 {
		t.Skip("no filter for this architecture")
	}
	last := f[len(f)-1]
	if last.K != retAllow {
		t.Errorf("the filter does not end by allowing what it does not deny")
	}
}
