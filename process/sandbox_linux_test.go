// SPDX-License-Identifier: Apache-2.0

package process

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-connect/trust"
)

// requireSandbox skips a test the kernel cannot run, unless
// ARTIO_REQUIRE_SANDBOX is set (as CI sets it), when it fails instead: a
// denial test that quietly skipped would prove nothing.
func requireSandbox(t *testing.T, network bool) kernelSupport {
	k, _ := sandboxFor(t, network)

	return k
}

// sandboxFor is requireSandbox, and the strongest mode this kernel runs: strict
// where it can, else on. With ARTIO_REQUIRE_SANDBOX set, a kernel that
// cannot run strict fails the test instead.
func sandboxFor(t *testing.T, network bool) (kernelSupport, SandboxMode) {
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
	if _, _, err := planSandbox("/bin/true", trust.Capabilities{}, false, Options{Sandbox: SandboxStrict}); err != nil {
		if os.Getenv("ARTIO_REQUIRE_SANDBOX") != "" {
			t.Fatalf("this kernel cannot run strict: %v", err)
		}
		t.Logf("strict is refused on this kernel, so this runs with the sandbox on: %v", err)

		return k, SandboxOn
	}

	return k, SandboxStrict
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
	_, mode := sandboxFor(t, true)
	dir, exe := installed(t)
	key, ring := throwawayKey(t)

	secretDir := t.TempDir()
	secret := filepath.Join(secretDir, "platform-secret")
	if err := os.WriteFile(secret, []byte("not for connectors"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "written-by-connector")
	// Another file in the connectors directory: the connector may read and
	// run its own file, not the directory.
	sibling := filepath.Join(dir, "README.txt")
	if err := os.WriteFile(sibling, []byte("beside the connector"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, allowed := listen(t)
	_, denied := listen(t)
	allowedPort, _ := strconv.Atoi(allowed[strings.LastIndex(allowed, ":")+1:])
	sign(t, exe, key, trust.Capabilities{Network: trust.NetworkTCPPorts, TCPPorts: []uint16{uint16(allowedPort)}})

	options := map[string]string{
		"read":         secret,
		"read_sibling": sibling,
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
		for _, k := range []string{"read", "read_sibling", "write", "write_tmp", "connect " + allowed, "connect " + denied, "environ", "exec", "ptrace"} {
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

	on := run(mode)
	mustFail := map[string]string{
		"read":              "permission denied",       // Landlock: outside its grants
		"read_sibling":      "permission denied",       // Landlock: its own file, not the connectors directory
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

// udpListen is a UDP socket on loopback and a channel that receives the
// first datagram that reaches it.
func udpListen(t *testing.T) (string, <-chan struct{}) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	got := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 64)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			select {
			case got <- struct{}{}:
			default:
			}
		}
	}()

	return pc.LocalAddr().String(), got
}

func received(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	case <-time.After(2 * time.Second):
		return false
	}
}

// A signed manifest with network "none" means no network: TCP and UDP are
// both refused (seccomp refuses every socket but AF_UNIX), while a Unix
// socket in its own directory still works. The control run, with the
// sandbox off, shows the same probes succeeding.
func TestNetworkNoneDeniesTCPAndUDP(t *testing.T) {
	k, mode := sandboxFor(t, false)
	dir, exe := installed(t)
	key, ring := throwawayKey(t)
	sign(t, exe, key, trust.Capabilities{Network: trust.NetworkNone})
	_, tcp := listen(t)
	udp, datagrams := udpListen(t)
	options := map[string]string{"connect": tcp, "udp": udp, "unix": "probe.sock"}
	run := func(mode SandboxMode) map[string]string {
		t.Helper()
		found, err := LoadWith(dir, Options{TrustedKeys: ring, Sandbox: mode})
		if err != nil {
			t.Fatal(err)
		}
		got, err := probeRows(t, find(t, found, "test-probe"), options)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("sandbox %s: connect %q, udp %q, unix %q", mode, got["connect "+tcp], got["udp"], got["unix"])

		return got
	}

	off := run(SandboxOff)
	for _, k := range []string{"connect " + tcp, "udp", "unix"} {
		if off[k] != "ok" {
			t.Errorf("sandbox off: %s gave %q; the probe is broken, not the sandbox proven", k, off[k])
		}
	}
	if !received(datagrams) {
		t.Fatal("sandbox off: the UDP datagram never arrived; the probe proves nothing")
	}

	on := run(mode)
	for _, k := range []string{"connect " + tcp, "udp"} {
		if !strings.Contains(on[k], "operation not permitted") {
			t.Errorf("network none: %s gave %q, want operation not permitted", k, on[k])
		}
	}
	if received(datagrams) {
		t.Error("network none: a UDP datagram reached the listener")
	}
	// Strict on a kernel whose Landlock cannot limit Unix sockets by path
	// allows none (seccomp); otherwise one in its own directory works.
	if mode == SandboxStrict && k.fs&llResolveUnix == 0 {
		if !strings.Contains(on["unix"], "operation not permitted") {
			t.Errorf("network none, strict, no RESOLVE_UNIX: a Unix socket gave %q, want operation not permitted", on["unix"])
		}
	} else if on["unix"] != "ok" {
		t.Errorf("network none: a Unix socket in its own directory gave %q; it should be allowed", on["unix"])
	}
	applied := "network none (seccomp: no socket but AF_UNIX"
	if mode == SandboxStrict && k.fs&llResolveUnix == 0 {
		applied = "network none (seccomp: no socket at all)"
	}
	if !strings.Contains(forwarded.String(), applied) {
		t.Errorf("the load did not log %q", applied)
	}
}

// tcp-ports leaves UDP open, so that DNS keeps working; the log line says
// so. This pins the documented behaviour.
func TestTCPPortsLeavesUDPAndSaysSo(t *testing.T) {
	_, mode := sandboxFor(t, true)
	dir, exe := installed(t)
	key, ring := throwawayKey(t)
	sign(t, exe, key, trust.Capabilities{Network: trust.NetworkTCPPorts, TCPPorts: []uint16{443}})
	udp, datagrams := udpListen(t)
	found, err := LoadWith(dir, Options{TrustedKeys: ring, Sandbox: mode})
	if err != nil {
		t.Fatal(err)
	}
	got, err := probeRows(t, find(t, found, "test-probe"), map[string]string{"udp": udp})
	if err != nil {
		t.Fatal(err)
	}
	if got["udp"] != "ok" || !received(datagrams) {
		t.Errorf("tcp-ports: udp gave %q; tcp-ports does not restrict UDP", got["udp"])
	}
	if !strings.Contains(forwarded.String(), "UDP not restricted") {
		t.Error("the load did not log that UDP is not restricted")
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
	f := seccompFilter(filterRules{unixOnly: true, noUnix: true, noTruncate: true, signalPid: 1})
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
