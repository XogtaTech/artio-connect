// SPDX-License-Identifier: Apache-2.0

// Package process runs a connector as a program of its own, so that a
// platform can use a connector it was not built with.
//
// A connector compiled into a platform is chosen when the platform is built.
// That is the right default — nothing is loaded at run time — but it means a
// person with a released platform and a source it does not read has to
// rebuild the platform. This package is the other way: the connector is its
// own executable, the platform finds it in a directory, and the two talk over
// stdin and stdout. The connector is written exactly as it would be for
// compiling in — a package that calls connect.Register — and the platform
// sees an ordinary connect.Registration.
//
// # Writing one
//
// A connector executable is a main package that imports the connector and
// calls Serve:
//
//	package main
//
//	import (
//		"github.com/xogtatech/artio-connect/process"
//
//		_ "example.com/yourorg/yourconnector" // registers "yourkind"
//	)
//
//	func main() { process.Serve() }
//
// Build it as artio-connector-<name> (ExecutablePrefix) and put it in the
// platform's connectors directory. One executable may provide several kinds:
// every kind registered in it is served.
//
// # Running them
//
// A platform calls RegisterDir with its connectors directory at startup. Each
// kind the executables there provide is then registered with the connect
// package, and connect.Lookup finds it beside the compiled-in ones:
//
//	if _, err := process.RegisterDir(dir); err != nil {
//		return err // a broken executable, or a kind registered twice
//	}
//	reg, err := connect.Lookup(kind)
//
// Every Open, Tables and Keys runs the executable once. The Source an
// external Open returns keeps the contract the connector's Go code is held to
// in-process — errors final, io.EOF unwrapped and only for a stream the
// connector declared complete and then exited cleanly from, cancellation
// prompt — whatever the executable actually does, so that a connector that
// crashes, hangs or is cut off produces a failed read and never a short one.
// connect.Verify and connect.VerifyRegistration therefore work unchanged
// against a registration RegisterDir made, and a connector's own tests should
// run them that way as well as in-process.
//
// # What a connector is given
//
// The request — kind, location, options and the credential — on stdin, and
// nothing in its arguments or environment that it did not ask for: the
// environment is a short fixed list (PATH, HOME, TMPDIR, TZ, the locale, the
// system certificate and proxy variables) plus every variable whose name
// starts with EnvPrefix, and the working directory is an empty temporary one.
// The platform's own environment, which holds its other credentials, is not
// passed on.
//
// What a connector writes to stderr is its log. The platform forwards each
// line with the connector's kind in front and the credential removed in every
// escaped form; a connector whose log carried the credential has broken the
// contract, and its read fails.
//
// # Signatures and the sandbox
//
// With trusted keys (Options.TrustedKeys, or ARTIO_CONNECTORS_TRUSTED_KEYS
// through OptionsFromEnv), an executable runs only with a valid signature by
// one of them over a manifest naming it and its SHA-256 (package trust); one
// without is refused before it is run, and the digest is checked again before
// every run. On Linux each run is confined by Landlock, a seccomp deny-list,
// no_new_privs and no core dumps, as far as the kernel allows, and the line
// logged at load says what was applied; Options.Sandbox turns it off or makes
// it strict. The platform re-executes itself to apply it, which this
// package's init handles. Other operating systems get signatures only. See
// docs/design/connector-trust.md.
//
// PROTOCOL.md in the module is the normative description of the protocol,
// for anyone implementing it in another language.
//
// # Protocol 2 (experimental)
//
// A connector registered with connectv2.Register is also served over
// process protocol 2 (PROTOCOL-2.md): a plan verb, and binary frames of
// typed columnar batches. Serve offers it in describe for each such kind,
// alongside protocol 1, which every kind keeps. RegisterDir gives each kind
// an executable offers over protocol 2 its v2 side through
// connectv2.Upgrade, so connectv2.Lookup reads it natively; connect.Lookup
// still reads it over protocol 1.
package process
