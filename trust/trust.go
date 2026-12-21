// SPDX-License-Identifier: Apache-2.0

// Package trust signs and verifies connector executables.
//
// A publisher (or an operator, for what they built themselves) signs a small
// manifest — the connector's name, version, the SHA-256 of the executable and
// the capabilities it needs — with an Ed25519 key. The signature sits next to
// the executable as <executable>.sig. A platform that has been given trusted
// public keys verifies it before running anything; see process.Options and
// docs/design/connector-trust.md.
//
// The package uses only the standard library.
package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// ExecutablePrefix is the prefix of a connector executable's file name; it
// is process.ExecutablePrefix, repeated here so that this package does not
// import the process package.
const ExecutablePrefix = "artio-connector-"

// SignatureSuffix is appended to an executable's path to name its signature.
const SignatureSuffix = ".sig"

const (
	signatureFormat = "artio-connector-signature/1"
	manifestFormat  = 1
	// domain is prepended to the manifest before it is signed, so that a
	// signature made for anything else can never verify as a manifest's.
	domain = "artio-connector-manifest-v1\x00"

	publicTag = "artio-ed25519"
	secretTag = "artio-ed25519-secret" // #nosec G101 -- the key-file format's tag, not a credential
)

// Network modes a manifest may declare. NetworkNone is no network: on
// Linux, no socket but a Unix-domain one (seccomp). NetworkTCPPorts limits
// TCP connect to the listed ports (Landlock) and leaves UDP open, for DNS.
const (
	NetworkAny      = "any"
	NetworkNone     = "none"
	NetworkTCPPorts = "tcp-ports"
)

var (
	// ErrUnsigned is returned for an executable with no signature file.
	ErrUnsigned = errors.New("not signed")
	// ErrUntrustedKey is returned for a signature by a key that is not
	// trusted.
	ErrUntrustedKey = errors.New("signed by a key that is not trusted")
	// ErrBadSignature is returned for a signature that does not verify.
	ErrBadSignature = errors.New("signature does not verify")
	// ErrMismatch is returned when a verified manifest does not describe
	// the file it sits next to.
	ErrMismatch = errors.New("manifest does not match the executable")
)

// Capabilities is what a connector says it needs. The zero value is an
// unrestricted network.
type Capabilities struct {
	// Network is NetworkAny (or empty), NetworkNone or NetworkTCPPorts.
	Network string `json:"network,omitempty"`
	// TCPPorts are the TCP ports the connector may connect to, with
	// NetworkTCPPorts.
	TCPPorts []uint16 `json:"tcp_ports,omitempty"`
}

// RestrictsNetwork reports whether the capabilities limit the network.
func (c Capabilities) RestrictsNetwork() bool {
	return c.Network == NetworkNone || c.Network == NetworkTCPPorts
}

func (c Capabilities) validate() error {
	switch c.Network {
	case "", NetworkAny, NetworkNone:
		if len(c.TCPPorts) > 0 {
			return fmt.Errorf("tcp_ports is given with network %q; it needs %q", c.Network, NetworkTCPPorts)
		}
	case NetworkTCPPorts:
		if len(c.TCPPorts) == 0 {
			return fmt.Errorf("network %q lists no ports", NetworkTCPPorts)
		}
		for _, p := range c.TCPPorts {
			if p == 0 {
				return errors.New("tcp_ports holds port 0")
			}
		}
	default:
		return fmt.Errorf("network %q is not %q, %q or %q", c.Network, NetworkAny, NetworkNone, NetworkTCPPorts)
	}

	return nil
}

// Manifest is what is signed.
type Manifest struct {
	Format       int          `json:"format"`
	Name         string       `json:"name"`
	Version      string       `json:"version"`
	SHA256       string       `json:"sha256"`
	Capabilities Capabilities `json:"capabilities"`
}

// signatureFile is <executable>.sig. Manifest is kept as the bytes that
// were signed.
type signatureFile struct {
	Format    string          `json:"format"`
	KeyID     string          `json:"key_id"`
	Manifest  json.RawMessage `json:"manifest"`
	Signature string          `json:"signature"`
}

// ConnectorName is the name a manifest must carry for the executable at
// path: its file name without the prefix (and, on Windows, ".exe").
func ConnectorName(path string) string {
	name := filepath.Base(path)
	if runtime.GOOS == "windows" && strings.HasSuffix(strings.ToLower(name), ".exe") {
		name = name[:len(name)-len(".exe")]
	}

	return strings.TrimPrefix(name, ExecutablePrefix)
}

// FileSHA256 returns the hex SHA-256 of the file at path, following a
// symbolic link as running it would.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- the caller names the file to hash; reading it is the point
	if err != nil {
		return "", err
	}
	defer f.Close()

	return ReaderSHA256(f)
}

// ReaderSHA256 returns the hex SHA-256 of what r holds.
func ReaderSHA256(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

// A PublicKey is a trusted signer.
type PublicKey struct {
	Key     ed25519.PublicKey
	Comment string
}

// ID is the key's identifier: the first 8 bytes of its SHA-256, in hex.
func (k PublicKey) ID() string { return keyID(k.Key) }

func keyID(k ed25519.PublicKey) string {
	sum := sha256.Sum256(k)
	return hex.EncodeToString(sum[:8])
}

// String is the key as a line of a trusted-keys file.
func (k PublicKey) String() string {
	s := publicTag + " " + base64.StdEncoding.EncodeToString(k.Key)
	if k.Comment != "" {
		s += " " + k.Comment
	}

	return s
}

// A KeyRing is a set of trusted public keys.
type KeyRing struct {
	keys map[string]PublicKey // by ID
}

// NewKeyRing makes a key ring of keys.
func NewKeyRing(keys ...PublicKey) *KeyRing {
	r := &KeyRing{keys: map[string]PublicKey{}}
	for _, k := range keys {
		r.keys[k.ID()] = k
	}

	return r
}

// Len is the number of keys.
func (r *KeyRing) Len() int {
	if r == nil {
		return 0
	}

	return len(r.keys)
}

// IDs lists the keys' identifiers, sorted.
func (r *KeyRing) IDs() []string {
	if r == nil {
		return nil
	}
	var ids []string
	for id := range r.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	return ids
}

// ParsePublicKeys reads lines of "artio-ed25519 <base64> [comment]". Blank
// lines and lines starting with '#' are skipped; anything else is an error.
func ParsePublicKeys(data []byte) ([]PublicKey, error) {
	var out []PublicKey
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != publicTag {
			return nil, fmt.Errorf("line %d: want %q followed by a base64 key", n+1, publicTag)
		}
		raw, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("line %d: not a base64 Ed25519 public key", n+1)
		}
		out = append(out, PublicKey{Key: ed25519.PublicKey(raw), Comment: strings.Join(fields[2:], " ")})
	}

	return out, nil
}

// LoadKeyRing reads trusted keys from path: a file of public-key lines, or a
// directory whose *.pub files are. A path that does not exist, or that holds
// no keys, is an error: a platform told to check signatures must not quietly
// check nothing.
func LoadKeyRing(path string) (*KeyRing, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	files := []string{path}
	if info.IsDir() {
		files, err = filepath.Glob(filepath.Join(path, "*.pub"))
		if err != nil {
			return nil, err
		}
		sort.Strings(files)
	}
	var keys []PublicKey
	for _, f := range files {
		data, err := os.ReadFile(f) // #nosec G304 -- trusted-key files the operator named in ARTIO_CONNECTORS_TRUSTED_KEYS
		if err != nil {
			return nil, err
		}
		k, err := ParsePublicKeys(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		keys = append(keys, k...)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s holds no %s keys", path, publicTag)
	}

	return NewKeyRing(keys...), nil
}

// A SecretKey signs manifests.
type SecretKey struct {
	key ed25519.PrivateKey
}

// GenerateKey makes a new key pair from crypto/rand.
func GenerateKey(comment string) (SecretKey, PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SecretKey{}, PublicKey{}, err
	}

	return SecretKey{key: priv}, PublicKey{Key: pub, Comment: comment}, nil
}

// Public is the key's public half.
func (s SecretKey) Public() PublicKey {
	return PublicKey{Key: s.key.Public().(ed25519.PublicKey)}
}

// Marshal is the secret key file's contents. Keep it private.
func (s SecretKey) Marshal() []byte {
	return []byte(secretTag + " " + base64.StdEncoding.EncodeToString(s.key.Seed()) + "\n")
}

// ParseSecretKey reads what Marshal wrote.
func ParseSecretKey(data []byte) (SecretKey, error) {
	fields := strings.Fields(string(data))
	if len(fields) != 2 || fields[0] != secretTag {
		return SecretKey{}, fmt.Errorf("not an %s key file", secretTag)
	}
	seed, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(seed) != ed25519.SeedSize {
		return SecretKey{}, fmt.Errorf("not an %s key file", secretTag)
	}

	return SecretKey{key: ed25519.NewKeyFromSeed(seed)}, nil
}

// SignFile signs the executable at path: it hashes it, fills in the
// manifest's format, name and sha256, and writes <path>.sig. Name and SHA256
// in m, if set, must agree with the file.
func SignFile(path string, m Manifest, key SecretKey) error {
	sum, err := FileSHA256(path)
	if err != nil {
		return err
	}
	name := ConnectorName(path)
	if m.Name != "" && m.Name != name {
		return fmt.Errorf("manifest name %q is not the executable's name %q", m.Name, name)
	}
	if m.SHA256 != "" && m.SHA256 != sum {
		return fmt.Errorf("manifest sha256 %s is not the executable's %s", m.SHA256, sum)
	}
	m.Format, m.Name, m.SHA256 = manifestFormat, name, sum
	sig, err := Sign(m, key)
	if err != nil {
		return err
	}

	return os.WriteFile(path+SignatureSuffix, sig, 0o644) // #nosec G306 -- a signature file is public, and the platform's account must read it
}

// Sign returns the contents of a signature file for m.
func Sign(m Manifest, key SecretKey) ([]byte, error) {
	if m.Format == 0 {
		m.Format = manifestFormat
	}
	if err := m.check(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(key.key, signed(body))
	// Written by hand rather than with MarshalIndent, which would re-indent
	// the manifest: the signature is over its bytes exactly as they are in
	// the file.
	var out bytes.Buffer
	fmt.Fprintf(&out, "{\n  \"format\": %q,\n  \"key_id\": %q,\n  \"manifest\": %s,\n  \"signature\": %q\n}\n",
		signatureFormat, keyID(key.key.Public().(ed25519.PublicKey)), body,
		base64.StdEncoding.EncodeToString(sig))

	return out.Bytes(), nil
}

func signed(manifest []byte) []byte {
	return append([]byte(domain), manifest...)
}

func (m Manifest) check() error {
	if m.Format != manifestFormat {
		return fmt.Errorf("manifest format %d; this program reads %d", m.Format, manifestFormat)
	}
	if m.Name == "" || strings.ContainsAny(m.Name, "/\\") {
		return fmt.Errorf("manifest name %q is not a connector name", m.Name)
	}
	if b, err := hex.DecodeString(m.SHA256); err != nil || len(b) != sha256.Size || m.SHA256 != strings.ToLower(m.SHA256) {
		return fmt.Errorf("manifest sha256 %q is not a lowercase hex SHA-256", m.SHA256)
	}
	if err := m.Capabilities.validate(); err != nil {
		return fmt.Errorf("manifest capabilities: %w", err)
	}

	return nil
}

// Verify checks the signature file sig against the keys and returns the
// manifest it signs. It does not look at any executable; see VerifyFile.
func Verify(sig []byte, keys *KeyRing) (Manifest, PublicKey, error) {
	var f signatureFile
	dec := json.NewDecoder(bytes.NewReader(sig))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return Manifest{}, PublicKey{}, fmt.Errorf("%w: unreadable signature file: %v", ErrBadSignature, err)
	}
	if f.Format != signatureFormat {
		return Manifest{}, PublicKey{}, fmt.Errorf("%w: format %q, not %q", ErrBadSignature, f.Format, signatureFormat)
	}
	key, ok := keys.lookup(f.KeyID)
	if !ok {
		return Manifest{}, PublicKey{}, fmt.Errorf("%w (key %s)", ErrUntrustedKey, f.KeyID)
	}
	raw, err := base64.StdEncoding.DecodeString(f.Signature)
	if err != nil || !ed25519.Verify(key.Key, signed(f.Manifest), raw) {
		return Manifest{}, PublicKey{}, fmt.Errorf("%w (key %s)", ErrBadSignature, f.KeyID)
	}
	// Only now, with the bytes known to be the signer's, is the manifest
	// read; unknown fields are refused, so that a restriction a newer
	// manifest adds is never silently dropped.
	var m Manifest
	mdec := json.NewDecoder(bytes.NewReader(f.Manifest))
	mdec.DisallowUnknownFields()
	if err := mdec.Decode(&m); err != nil {
		return Manifest{}, PublicKey{}, fmt.Errorf("signed manifest: %w", err)
	}
	if err := m.check(); err != nil {
		return Manifest{}, PublicKey{}, err
	}

	return m, key, nil
}

func (r *KeyRing) lookup(id string) (PublicKey, bool) {
	if r == nil {
		return PublicKey{}, false
	}
	k, ok := r.keys[id]

	return k, ok
}

// VerifyFile verifies the executable at path whose SHA-256 is sum (computed
// by the caller from the file it will run) against <path>.sig and the keys.
// The manifest must name the executable and carry sum.
func VerifyFile(path, sum string, keys *KeyRing) (Manifest, PublicKey, error) {
	sig, err := os.ReadFile(path + SignatureSuffix) // #nosec G304 -- the signature beside the connector being verified
	if errors.Is(err, os.ErrNotExist) {
		return Manifest{}, PublicKey{}, ErrUnsigned
	}
	if err != nil {
		return Manifest{}, PublicKey{}, err
	}
	m, key, err := Verify(sig, keys)
	if err != nil {
		return Manifest{}, PublicKey{}, err
	}
	if want := ConnectorName(path); m.Name != want {
		return Manifest{}, PublicKey{}, fmt.Errorf("%w: it names connector %q, the file is %q", ErrMismatch, m.Name, want)
	}
	if m.SHA256 != sum {
		return Manifest{}, PublicKey{}, fmt.Errorf("%w: it is for SHA-256 %s, the file's is %s", ErrMismatch, m.SHA256, sum)
	}

	return m, key, nil
}
