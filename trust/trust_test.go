// SPDX-License-Identifier: Apache-2.0

package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixture writes a fake executable, signs it with a throwaway key and returns
// its path and a key ring trusting that key.
func fixture(t *testing.T, caps Capabilities) (string, SecretKey, *KeyRing) {
	t.Helper()
	dir := t.TempDir()
	exe := filepath.Join(dir, "artio-connector-demo")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\necho demo\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sec, pub, err := GenerateKey("test")
	if err != nil {
		t.Fatal(err)
	}
	if err := SignFile(exe, Manifest{Version: "1.2.3", Capabilities: caps}, sec); err != nil {
		t.Fatal(err)
	}

	return exe, sec, NewKeyRing(pub)
}

func verifyPath(t *testing.T, exe string, ring *KeyRing) (Manifest, error) {
	t.Helper()
	sum, err := FileSHA256(exe)
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := VerifyFile(exe, sum, ring)

	return m, err
}

func TestAValidSignatureVerifies(t *testing.T) {
	exe, _, ring := fixture(t, Capabilities{Network: NetworkTCPPorts, TCPPorts: []uint16{27017}})
	m, err := verifyPath(t, exe, ring)
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != "demo" || m.Version != "1.2.3" || m.Capabilities.Network != NetworkTCPPorts ||
		len(m.Capabilities.TCPPorts) != 1 || m.Capabilities.TCPPorts[0] != 27017 {
		t.Fatalf("manifest %+v", m)
	}
}

func TestUnsignedIsErrUnsigned(t *testing.T) {
	exe, _, ring := fixture(t, Capabilities{})
	if err := os.Remove(exe + SignatureSuffix); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyPath(t, exe, ring); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("got %v, want ErrUnsigned", err)
	}
}

func TestAnotherKeyIsNotTrusted(t *testing.T) {
	exe, _, _ := fixture(t, Capabilities{})
	_, other, err := GenerateKey("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyPath(t, exe, NewKeyRing(other)); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("got %v, want ErrUntrustedKey", err)
	}
}

// A signature file that claims a trusted key's id but was made with another
// key fails the signature check, not just the lookup.
func TestAForgedKeyIDFails(t *testing.T) {
	exe, _, ring := fixture(t, Capabilities{})
	attacker, _, err := GenerateKey("")
	if err != nil {
		t.Fatal(err)
	}
	sum, _ := FileSHA256(exe)
	forged, err := Sign(Manifest{Name: "demo", Version: "9", SHA256: sum}, attacker)
	if err != nil {
		t.Fatal(err)
	}
	trusted := ring.IDs()[0]
	forged = bytes.Replace(forged, []byte(attacker.Public().ID()), []byte(trusted), 1)
	if err := os.WriteFile(exe+SignatureSuffix, forged, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyPath(t, exe, ring); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

func TestATamperedExecutableFails(t *testing.T) {
	exe, _, ring := fixture(t, Capabilities{})
	if err := os.WriteFile(exe, []byte("#!/bin/sh\necho evil\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyPath(t, exe, ring); !errors.Is(err, ErrMismatch) {
		t.Fatalf("got %v, want ErrMismatch", err)
	}
}

func TestATamperedManifestFails(t *testing.T) {
	exe, _, ring := fixture(t, Capabilities{Network: NetworkNone})
	sig, _ := os.ReadFile(exe + SignatureSuffix)
	widened := bytes.Replace(sig, []byte(`"network":"none"`), []byte(`"network":"any"`), 1)
	if bytes.Equal(widened, sig) {
		t.Fatal("fixture did not contain the network field")
	}
	_ = os.WriteFile(exe+SignatureSuffix, widened, 0o644)
	if _, err := verifyPath(t, exe, ring); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

// A signature made for one connector does not pass for another, even with
// the same bytes: the manifest names the executable.
func TestAManifestNameMismatchFails(t *testing.T) {
	exe, _, ring := fixture(t, Capabilities{})
	other := filepath.Join(filepath.Dir(exe), "artio-connector-other")
	data, _ := os.ReadFile(exe)
	sig, _ := os.ReadFile(exe + SignatureSuffix)
	_ = os.WriteFile(other, data, 0o755)
	_ = os.WriteFile(other+SignatureSuffix, sig, 0o644)
	_, err := verifyPath(t, other, ring)
	if !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), `"demo"`) {
		t.Fatalf("got %v, want a name mismatch", err)
	}
}

// The sha in a signed manifest must be the file's: a signature over another
// build's manifest is refused.
func TestAManifestSHAMismatchFails(t *testing.T) {
	exe, sec, ring := fixture(t, Capabilities{})
	sig, err := Sign(Manifest{Name: "demo", Version: "1", SHA256: strings.Repeat("ab", 32)}, sec)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(exe+SignatureSuffix, sig, 0o644)
	if _, err := verifyPath(t, exe, ring); !errors.Is(err, ErrMismatch) {
		t.Fatalf("got %v, want ErrMismatch", err)
	}
}

func TestUnknownManifestFieldsAreRefused(t *testing.T) {
	sec, pub, _ := GenerateKey("")
	// Sign by hand a manifest with a field this version does not know.
	body := []byte(`{"format":1,"name":"demo","version":"1","sha256":"` + strings.Repeat("ab", 32) +
		`","capabilities":{},"filesystem":"none"}`)
	file := []byte(`{"format":"` + signatureFormat + `","key_id":"` + pub.ID() + `","manifest":` + string(body) +
		`,"signature":"` + b64(sec, body) + `"}`)
	if _, _, err := Verify(file, NewKeyRing(pub)); err == nil || !strings.Contains(err.Error(), "filesystem") {
		t.Fatalf("got %v, want the unknown field refused", err)
	}
}

func TestBadCapabilitiesAreRefusedAtSigning(t *testing.T) {
	sec, _, _ := GenerateKey("")
	for _, c := range []Capabilities{
		{Network: "some"},
		{Network: NetworkTCPPorts},
		{Network: NetworkAny, TCPPorts: []uint16{1}},
		{Network: NetworkTCPPorts, TCPPorts: []uint16{0}},
	} {
		if _, err := Sign(Manifest{Name: "x", Version: "1", SHA256: strings.Repeat("ab", 32), Capabilities: c}, sec); err == nil {
			t.Errorf("%+v signed", c)
		}
	}
}

func TestKeyFilesRoundTrip(t *testing.T) {
	sec, pub, _ := GenerateKey("release 2026")
	back, err := ParseSecretKey(sec.Marshal())
	if err != nil || back.Public().ID() != pub.ID() {
		t.Fatalf("secret key round trip: %v", err)
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "a.pub"), []byte("# a comment\n\n"+pub.String()+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "ignored.txt"), []byte("not a key"), 0o644)
	ring, err := LoadKeyRing(dir)
	if err != nil || ring.Len() != 1 || ring.IDs()[0] != pub.ID() {
		t.Fatalf("directory ring: %v %v", ring.IDs(), err)
	}
	if _, err := LoadKeyRing(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing key file loaded")
	}
	empty := filepath.Join(dir, "empty.pub")
	_ = os.WriteFile(empty, []byte("# nothing\n"), 0o644)
	if _, err := LoadKeyRing(empty); err == nil {
		t.Error("a key file with no keys loaded")
	}
	_ = os.WriteFile(empty, []byte("ssh-ed25519 AAAA\n"), 0o644)
	if _, err := LoadKeyRing(empty); err == nil {
		t.Error("a malformed key file loaded")
	}
}

func b64(sec SecretKey, body []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(sec.key, signed(body)))
}
