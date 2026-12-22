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

This package is small, and depends on nothing but the standard library and
`golang.org/x/sys`, so its own attack surface is close to nothing. The security-relevant part is what it makes *other* people's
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

A connector compiled into the platform is not sandboxed. It is Go code in the
platform's process, it is handed a resolved credential, and it sees every row.
Nothing in this package stops it reading the filesystem, opening sockets, or
keeping the credential after `Close`; the contract states the obligations and
the suite checks the ones that can be checked from outside. Review it as you
would any other dependency.

A connector run as its own program (`process`) can be held to more:

- **Signatures**, on every OS, when the platform trusts keys
  (`ARTIO_CONNECTORS_TRUSTED_KEYS`): an unsigned, re-signed, altered or
  renamed executable is refused before it runs, and what runs is exactly
  the bytes that were checked (the verified descriptor on Linux, a verified
  private copy elsewhere; a `#!` script as a verified copy under its pinned
  interpreter, on Linux a sealed memfd), so swapping the file after the
  check changes nothing.
- **A sandbox on Linux** — Landlock filesystem rules (the connector's own
  executable, not its directory), TCP connect limited by port when a signed
  manifest asks, signals and abstract Unix sockets scoped to the connector,
  a seccomp **deny-list**, `no_new_privs`, no core dumps. It is on by
  default where the kernel has it, and logs what it applied and names each
  restriction the kernel cannot apply.
- **Strict mode** (`ARTIO_CONNECTORS_SANDBOX=strict`) **needs Linux 6.12 or
  later** (Landlock ABI 6) and seccomp, and refuses to run a connector on
  anything less, naming the kernel's ABI, the ABI it needs and each right
  that would be missing. Below Linux 7.1 (Landlock ABI 9), whose Landlock
  cannot limit Unix sockets by path, strict refuses every Unix socket with
  seccomp instead. Production runs strict with trusted keys.
- **`strict-degraded`**, only when an operator chooses it, runs on an older
  kernel with Landlock and seccomp: every Landlock right the kernel has,
  with seccomp standing in for truncation (`truncate(2)` refused), signal
  scoping (signals only to the connector's own process) and Unix sockets
  (none at all). **Device `ioctl`s before Linux 6.10 are not enforced**,
  because seccomp has no rule for them. Each load warns, naming the kernel's
  ABI and each right not enforced, and `Connector.Sandbox` records it for
  the platform's evidence.

Which level each distribution can use (README has the details):

| OS (stock kernel) | Landlock ABI | `strict` | `strict-degraded` | not enforced under `strict-degraded` |
|---|---|---|---|---|
| RHEL 8 (4.18) | none | refused | refused | use `on`: seccomp, `no_new_privs`, no filesystem limits |
| RHEL 9.0 to 9.5 (5.14) | none | refused | refused | as RHEL 8 |
| RHEL 9.6 and later (5.14, Landlock backported) | the backport's; the log line names it | if 6 or more | yes | per the ABI rows below |
| RHEL 10 (6.12) | 6 | yes | same as `strict` | nothing |
| Ubuntu 22.04 (5.15) | 1 | refused | yes; a `tcp-ports` manifest is refused | device `ioctl`s |
| Ubuntu 22.04 HWE, 24.04 (6.8) | 4 | refused | yes | device `ioctl`s |
| Ubuntu 24.04.2 HWE (6.11) | 5 | refused | yes | nothing (signals by seccomp) |
| Ubuntu 24.04.3 HWE and later (6.14+) | 6 or more | yes | same as `strict` | nothing |
| Debian 12 (6.1) | 2 | refused | yes; a `tcp-ports` manifest is refused | device `ioctl`s |
| Debian 13 (6.12) | 6 | yes | same as `strict` | nothing |

The ABI is that of the distribution's stock kernel with Landlock enabled
(`landlock` in `/sys/kernel/security/lsm`); a different kernel, or Landlock
left out of the boot's `lsm=` list, changes it. The load log line and
`Connector.Sandbox` name the ABI the platform actually found, and are what
to trust.


What that still leaves, stated plainly so nobody relies on more:

- No sandbox at all on macOS, Windows or the BSDs.
- The seccomp filter is a deny-list, not an allow-list. A `none` manifest
  allows no socket but a Unix-domain one; a `tcp-ports` manifest limits TCP by
  port, never by host, and does not limit UDP (DNS needs it). **An unsigned
  connector's network is not limited at all**, by design (nothing signed
  says what it needs), and the log line says so.
- Outside strict mode, a kernel's missing Landlock rights are holes, each
  named in the log line: before Linux 6.2 a connector can truncate any file
  the account can write; before 6.7 a `tcp-ports` manifest is not enforced;
  before 6.10 device `ioctl`s are not limited; before 6.12 it can signal any
  process of the account (the platform included) and reach abstract Unix
  sockets; before 7.1 it can connect to any Unix socket the account can reach
  by path (a Docker socket, say).
- A process that can write the installed connector file could rewrite it in
  place between the signature check and the exec on Linux, where the
  executed descriptor is that file (replacing or renaming it cannot). Install
  connectors read-only to the platform's account.
- The sandbox does not hide the credential from the connector, which needs
  it; a connector can send it, and the rows, to any host on an allowed port.
- No memory or CPU limits.
- No revocation beyond removing a key from the trusted file.

A way around any of the enforced parts — a connector that reads outside its
grant, connects to a port its manifest does not list, runs with a forged or
stale signature, or escapes the seccomp filter on a supported architecture —
is in scope here.

See [`docs/design/connector-trust.md`](docs/design/connector-trust.md).
