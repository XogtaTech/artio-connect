# Security Policy

## Supported versions

| Version | Status |
|---|---|
| `main` | Security fixes land here first |
| Latest v1 minor | Supported until the next minor, plus 90 days |
| Anything older | Unsupported |

The v1 compatibility promise is in `STABILITY.md`.

## Reporting a vulnerability

**Email: security@xogtatech.com** (PGP available on request).

Please do not open a public issue for anything exploitable. We aim to
acknowledge within 3 business days and to publish a fix within 90 days,
sooner for something being exploited. Coordinated disclosure is expected in
return, and reporters are credited unless they ask not to be.

There is no bug bounty.

## What counts here

This package is small and has no dependencies, so its own attack surface is
close to nothing. The security-relevant part is what it makes *other* people's
code do, and what platforms believe when it says a connector conforms.

- **A conformance rule that passes a connector it should refuse.** The suite
  is what a platform relies on before running somebody else's connector
  against production data. A gap in `Verify` — a secret that can leak in a
  form the sentinel check does not look for, a cancellation it does not
  notice being ignored — is a gap in everyone's review.
- **Unbounded behaviour the contract permits.** A connector that never
  returns EOF, or returns rows forever, must be caught by the suite rather
  than by the operator.
- **Anything in the contract that invites a value to be interpreted rather
  than carried.** Every value is text on purpose; a change that makes this
  package parse, evaluate or type-infer is one to argue about in public before
  it is written.

Out of scope: vulnerabilities in a third-party connector. Report those to
whoever wrote it — though if the conformance suite should have caught it, that
part is ours and we want to hear.

## What the contract does not do

A connector is not sandboxed. It is Go code compiled into the platform's
process, it is handed a resolved credential, and it sees every row. Nothing in
this package stops a connector reading the filesystem, opening sockets, or
keeping the credential after `Close`; the contract states the obligations and
the suite checks the ones that can be checked from outside. A platform that
runs connectors it did not write should review them as it would any other
dependency, or run them in a separate process.
