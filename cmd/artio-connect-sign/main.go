// SPDX-License-Identifier: Apache-2.0

// Command artio-connect-sign makes signing keys, and signs and verifies
// connector executables, for a platform that checks them
// (ARTIO_CONNECTORS_TRUSTED_KEYS; see docs/design/connector-trust.md).
//
//	artio-connect-sign keygen -out NAME [-comment TEXT]
//	artio-connect-sign sign -key NAME.key -version V [-network any|none|tcp-ports] [-tcp-port N ...] EXECUTABLE...
//	artio-connect-sign verify -keys FILE-OR-DIR EXECUTABLE...
//
// It is deliberately not named artio-connector-*: a platform runs every file
// with that prefix in its connectors directory.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/xogtatech/artio-connect/trust"
)

const usage = `artio-connect-sign: sign and verify Artio connector executables

  artio-connect-sign keygen -out NAME [-comment TEXT]
      write NAME.key (secret, mode 0600) and NAME.pub (the line a platform
      trusts); refuses to overwrite either
  artio-connect-sign sign -key NAME.key -version V [-network any|none|tcp-ports]
                     [-tcp-port N]... EXECUTABLE...
      write EXECUTABLE.sig next to each executable
  artio-connect-sign verify -keys FILE-OR-DIR EXECUTABLE...
      check each executable as a platform would, and print its manifest
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "keygen":
		err = keygen(args[1:], stdout)
	case "sign":
		err = sign(args[1:], stdout)
	case "verify":
		err = verify(args[1:], stdout)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "artio-connect-sign:", err)
		return 1
	}

	return 0
}

func keygen(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "path prefix: writes PREFIX.key and PREFIX.pub")
	comment := fs.String("comment", "", "a comment on the public key line (who it belongs to)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() != 0 {
		return errors.New("keygen needs -out and nothing else")
	}
	sec, pub, err := trust.GenerateKey(strings.TrimSpace(*comment))
	if err != nil {
		return err
	}
	// O_EXCL: never overwrite a key, which would lose it.
	f, err := os.OpenFile(*out+".key", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(sec.Marshal()); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	p, err := os.OpenFile(*out+".pub", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G302 -- the public key is public; the secret key is written 0600 above
	if err != nil {
		return err
	}
	if _, err := io.WriteString(p, pub.String()+"\n"); err != nil {
		_ = p.Close()
		return err
	}
	if err := p.Close(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "key %s: secret %s.key (keep it private), public %s.pub\n", pub.ID(), *out, *out)

	return nil
}

type ports []uint16

func (p *ports) String() string { return fmt.Sprint(*p) }
func (p *ports) Set(s string) error {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return fmt.Errorf("%q is not a TCP port", s)
	}
	*p = append(*p, uint16(n))

	return nil
}

func sign(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyPath := fs.String("key", "", "the secret key file")
	version := fs.String("version", "", "the connector's version")
	network := fs.String("network", trust.NetworkAny, "any, none or tcp-ports")
	var tcp ports
	fs.Var(&tcp, "tcp-port", "a TCP port the connector may connect to (with -network tcp-ports); repeat for more")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *version == "" || fs.NArg() == 0 {
		return errors.New("sign needs -key, -version and at least one executable")
	}
	key, err := readSecretKey(*keyPath)
	if err != nil {
		return err
	}
	caps := trust.Capabilities{Network: *network, TCPPorts: tcp}
	for _, exe := range fs.Args() {
		if err := trust.SignFile(exe, trust.Manifest{Version: *version, Capabilities: caps}, key); err != nil {
			return fmt.Errorf("%s: %w", exe, err)
		}
		fmt.Fprintf(stdout, "signed %s with key %s -> %s%s\n", exe, key.Public().ID(), exe, trust.SignatureSuffix)
	}

	return nil
}

// readSecretKey refuses a key file others can read, as ssh does.
func readSecretKey(path string) (trust.SecretKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return trust.SecretKey{}, err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return trust.SecretKey{}, fmt.Errorf("%s can be read by others (mode %v); chmod 600 it", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path) // #nosec G304 -- the secret key file named on the command line, after its mode is checked
	if err != nil {
		return trust.SecretKey{}, err
	}

	return trust.ParseSecretKey(data)
}

func verify(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	keys := fs.String("keys", "", "trusted public keys: a file, or a directory of *.pub files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keys == "" || fs.NArg() == 0 {
		return errors.New("verify needs -keys and at least one executable")
	}
	ring, err := trust.LoadKeyRing(*keys)
	if err != nil {
		return err
	}
	var failed []error
	for _, exe := range fs.Args() {
		sum, err := trust.FileSHA256(exe)
		if err == nil {
			var m trust.Manifest
			var k trust.PublicKey
			m, k, err = trust.VerifyFile(exe, sum, ring)
			if err == nil {
				fmt.Fprintf(stdout, "ok %s: %s %s, key %s, network %s%s\n", exe, m.Name, m.Version, k.ID(),
					orAny(m.Capabilities.Network), portList(m.Capabilities.TCPPorts))
				continue
			}
		}
		failed = append(failed, fmt.Errorf("%s: %w", exe, err))
	}

	return errors.Join(failed...)
}

func orAny(s string) string {
	if s == "" {
		return trust.NetworkAny
	}

	return s
}

func portList(p []uint16) string {
	if len(p) == 0 {
		return ""
	}

	return fmt.Sprintf(" %v", p)
}
