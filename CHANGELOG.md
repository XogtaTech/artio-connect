# Changelog

This project follows the compatibility rules in `STABILITY.md`. An entry that
makes the conformance suite stricter names the rule it now enforces.

## v1.6.2

Fix from iteration 18. No API removed; one addition
(`process.ErrNegativeLimit`).

### Fixed

- **A negative `process.Options.MaxScriptBytes` became the default**
  (iteration 18): any value below 1 silently meant `DefaultMaxScriptBytes`.
  Now 0 means the default and a negative value is refused by `LoadWith` and
  `RegisterDirWith`, before the directory is read, with an error wrapping
  `process.ErrNegativeLimit` that names the field. `MaxScriptBytes` is the
  only limit in `process.Options`. Test:
  `TestANegativeLimitIsRefusedAtConstruction`.

## v1.6.1

Fixes from iteration 17 and pentest round 4 (surface C). No API removed; two
additions (`process.Options.MaxScriptBytes`, `process.ErrScriptTooLarge`).

### Security — adversarial sandbox suite in CI (pentest round 4, surface C)

`TestAHostileConnector` runs a hostile connector, signed with network
`none`, under `on`, `strict-degraded` and `strict`, on the runner's kernel
and as each older Landlock ABI it can apply. It tries to read the platform's
files (a secret, a file beside it in the connectors directory, the
platform's `/proc/PID/environ`), to write outside its directory (create,
overwrite, `O_TRUNC`, `truncate(2)`), to execute another program (outside its
grant, and beside it in the connectors directory), to open TCP, UDP and
netlink sockets, to connect to the platform's Unix sockets by path and by
abstract name, to signal and ptrace-attach to the platform (its parent), and
to `ioctl` a device it may read. Each attempt is denied, or, where the level
documents the right as unenforced on that ABI, recorded in
`Connector.Sandbox.NotEnforced`; `strict` below ABI 6 is refused naming each
right it lacks. A control run with the sandbox off shows every attempt
working. It runs in `ci/check.sh` and in its own CI step, inside
`ci-required`, which fails if it skipped (`ARTIO_REQUIRE_SANDBOX=1`).

### Fixed

- **strict-degraded warning noise on Landlock ABI 6 to 8** (iteration 17):
  the `WARNING:` was logged for every connector load, and with
  `NOT enforced: none` on ABI 5 to 8. The platform now logs one warning per
  process, at the first load, naming the ABI and only the rights that ABI
  leaves unenforced or to seccomp: on ABI 6 to 8 `RESOLVE_UNIX` alone, said
  to be the same as strict; from ABI 9 no warning. Test:
  `TestStrictDegradedWarnsOnceNamingOnlyItsRights` (ABI 1 to 10).
- **The sealed-memfd copy of a script was unbounded** (iteration 17): a
  script connector replaced with a huge file after load was read whole into
  memory before its hash was checked. `process.Options.MaxScriptBytes`
  (16 MiB by default, `DefaultMaxScriptBytes`; the platform's own setting,
  no environment variable) bounds it: a larger script is refused with
  `process.ErrScriptTooLarge` at load, and the copy stops reading at the
  limit. Test: `TestAScriptOverTheLimitIsRefused`.

## v1.6.0

### Added — `strict-degraded`, the operator's explicit choice for an older kernel

`ARTIO_CONNECTORS_SANDBOX=strict-degraded` (`process.SandboxStrictDegraded`)
runs connectors on a kernel below Landlock ABI 6 (Linux 6.12), where
`strict` refuses, and does not hide what it gives up. It needs Landlock,
seccomp and, for a `tcp-ports` manifest, Landlock's network rules (ABI 4),
and refuses otherwise. It applies every Landlock right the kernel has. Where
the kernel lacks one, seccomp stands in where it can:

- before ABI 3, `truncate(2)` fails;
- before ABI 6, signals reach only the connector's own process (`kill`,
  `tgkill`, `rt_[tg]sigqueueinfo` to its own pid; `tkill` and
  `pidfd_send_signal` refused). This is narrower than Landlock's scope:
  seccomp cannot see the process tree, so a connector cannot signal its
  own children;
- before ABI 9, there are no Unix sockets, as in strict.

Device `ioctl`s before ABI 5 are not enforced: seccomp has no rule for them.
Every load logs a `WARNING:` line naming the kernel's ABI, each right not
enforced and each one seccomp stands in for. On ABI 6 or later it is strict.
It is never chosen automatically: the default stays `on`, and `strict` still
refuses an older kernel, now naming `strict-degraded` as the explicit
alternative. Outside Linux it refuses, as strict does.

### Added — the sandbox in the platform's evidence

`process.Connector.Sandbox` (`process.SandboxReport`, JSON-tagged) records
what every run of the connector is confined by, as decided at load: the mode,
the OS, the kernel's Landlock ABI, whether seccomp applies, each restriction
not enforced (with what it leaves open), each Landlock right seccomp stands
in for, and the logged line. `RegisterDir` and `LoadWith` return it, so a
platform can write it into its run manifest. It is additive: a new field and
type.

The README and SECURITY.md list, per distribution (RHEL 8, 9, 10; Ubuntu
22.04, 24.04; Debian 12, 13), the Landlock ABI of the stock kernel and which
level it can run.

Tests: `TestStrictDegradedPerABI` (a fake kernel at each ABI from 0 to 10,
for each network mode: refusals, the stand-ins chosen, what is recorded),
`TestStrictDegradedIsNeverChosenForYou`, `TestSeccompFilterDegradedRules`
(the filter evaluated for truncate and each signal call), and
`TestStrictDegradedOnThisKernel`. That last test plans for each lower ABI the
runner's kernel can apply and runs the real sandbox: `truncate(2)`, a signal
to the platform and Unix sockets are denied, while its own signals and
writes in its own directory work. It checks the warning and
`Connector.Sandbox`, and a control run with `on` shows the holes the
stand-ins close.

## v1.5.1

Superseded by v1.6.0, which keeps everything below and adds
`strict-degraded` for kernels before Linux 6.12.

### Security — strict mode needs every right it promises (Linux 6.12+)

`ARTIO_CONNECTORS_SANDBOX=strict` used to run wherever Landlock and seccomp
existed at all, so on an older kernel a "strict" connector could still
truncate files the platform's account can write (Landlock before ABI 3,
Linux 6.2), signal the platform's processes and reach abstract Unix sockets
(before ABI 6, Linux 6.12), use any `ioctl` on devices it opens (before
ABI 5), and connect to any Unix socket by path (before ABI 9, Linux 7.1).
Now strict needs **Landlock ABI 6 or later (Linux 6.12+) and seccomp**, and
on anything less refuses the connector with an error naming the kernel's
ABI, the ABI needed and each missing right with what it would leave open.
On ABI 6 to 8 strict closes Unix sockets with seccomp instead of Landlock's
`RESOLVE_UNIX`: `socket(AF_UNIX)` and datagram `socketpair()` fail with
`EPERM` (a connected stream `socketpair` still works), and the log line says
`no Unix sockets`; from ABI 9 Landlock limits them by path. `on`, the
default, still runs on any kernel and is the logged way to do so: its log
line now names every right the kernel lacks and what that leaves
unrestricted (`NOT restricted on this kernel: ...`). A platform running
strict on a kernel before 6.12 must move to 6.12 or later, or to `on`.
Tests: `TestStrictNeedsEveryRightItPromises` (a fake kernel at each ABI 0 to
10: strict refuses below 6 naming every missing right, runs from 6 with
Unix sockets closed by seccomp until 9), `TestOnModeNamesWhatIsNotRestricted`,
`TestStrictNeedsSeccomp`, `TestLandlockRightsAreTheKernels`,
`TestSeccompFilterPerPlan` (the filter evaluated for each plan), and on the
runner's real kernel `TestTheRightsTheLogLineClaimsHoldOnThisKernel`
(truncate, signal, abstract and path Unix-socket probes: allowed with the
sandbox off, denied where the log line says so, all denied in strict or
strict refused naming each missing right).

### Security — a sandboxed connector reads its own executable, not its directory

Landlock granted read and execute on the whole connectors directory, so a
connector could read every other connector and its signature. It now gets
its own executable only: the verified descriptor, or the path when nothing
is verified. A file a connector ships beside itself (a shared library, a
jar) is granted with `ARTIO_CONNECTORS_SANDBOX_READ`. Test:
`TestTheSandboxDeniesWhatItShould` reads a file beside the connector.

### Security — verified scripts run from a sealed copy on Linux

A verified `#!` script was copied into the run's private directory, which a
process of the platform's own account could rewrite between the check and
the run. On Linux it is now copied into a memfd sealed against every change,
hashed there, and handed to its interpreter as `/proc/self/fd/3`. Programs
on Linux were, and are, executed from the descriptor they were hashed
through; the remaining residual — a process that can write the installed
file rewriting it in place before the exec — is documented with its fix:
install connectors read-only to the platform's account. Test:
`TestAVerifiedScriptIsASealedCopy`.

### Changed

- The sandbox log line says plainly when the network is not restricted:
  `network NOT restricted (unsigned connector: no signed manifest limits
  it)` or `(its signed manifest says any)`. Unchanged by design: an unsigned
  connector's network is not limited; production trusts keys and runs
  strict.
- README, SECURITY.md and `docs/design/connector-trust.md` give the Landlock
  ABI and kernel for each right, what each leaves open without it, strict's
  kernel requirement, and the verified-bytes residuals.
- `ci.yml`'s comments say what branch protection requires: `ci-required` and
  the six `security-scan` checks. The sandbox evidence step prints the
  runner's kernel and runs the new real-kernel tests.
- CONTRIBUTING.md says what `ci/check.sh` needs from the network, and how to run
  it air-gapped.

## v1.5.0

### Added — a connector reports its transport on the plan

`connectv2.Plan` has an optional `Transport` (`*connectv2.Transport`): the
transport the read uses — `tls-verified`,
`tls-verified-ocsp-endpoints-not-contacted`,
`tls-verified-revocation-unchecked`, `tls-unverified`, `plaintext` (the
`Transport*` constants), or a connector's own short name — the connector
settings that chose it, and a note for a person. A platform records
`Plan.ReportedTransport()` with the read's consistency as its evidence; a
plan without one (a connector that does not report it, one without `Plan`,
a v1 connector) reads as `unreported`, never as verified, and
`Transport.Verified()` is true for `tls-verified` only. Out of process it is
the plan reply's optional `transport` member (`PROTOCOL-2.md` section 3).
Additive under `STABILITY.md`: a new optional field and member, nil and
absent meaning what they did. `CheckPlan` (so `Prepare` and the suite)
refuses a reported transport only when it breaks its own documentation — no
value, the value `unreported`, a value with spaces, an empty setting name;
a connector that does not report one is unaffected. Tests:
`TestPrepareCarriesTheReportedTransport`,
`TestCheckPlanRefusesAMalformedTransport`, `TestTransportOnTheWire`,
`TestReportingConnectorPassesConformance` and, across protocol 2,
`TestV2TransportCrossesTheProcessBoundary`.

### Stable — contract v2 and process protocol 2

`connectv2`, `connectv2/memory` and protocol 2 are no longer experimental:
from this release they are under `STABILITY.md`. Their stated criterion
(`docs/design/contract-v2.md` section 6) is met: the ingest host reads
through `connectv2` (artio-extract `connect -contract=v2`), and both
published connectors, artio-hana and artio-connector-mongodb, pass
`connectv2.Verify` in their CI.

### Security — network "none" means no network

A signed manifest's `"network": "none"` was enforced by Landlock, which
limits TCP only: UDP was open. Now, on Linux with seccomp (amd64, arm64),
`none` adds a rule to the connector's seccomp filter that refuses `socket()`
with `EPERM` for every address family but `AF_UNIX` — no TCP, UDP, raw,
packet or netlink socket. Landlock still denies TCP connect and bind as well
where the kernel has network rules, but `none` no longer needs them, so it
applies on kernels before 6.7. The log line says
`network none (seccomp: no socket but AF_UNIX, ...)`; without seccomp (sandbox
not strict) it says UDP was not restricted. `tcp-ports` is unchanged and
documented as it is: TCP by port, UDP open for DNS. Tests, on Linux:
`TestNetworkNoneDeniesTCPAndUDP` (TCP and UDP refused, the datagram never
arrives, a Unix socket still works; the same probes succeed with the sandbox
off) and `TestTCPPortsLeavesUDPAndSaysSo`.

### Security — protocol 2 frames are bounded decoded, and never mislabelled

- **Decoded size.** A batch frame's row count was bounded only by its byte
  count (8 rows a byte), so a 64 MiB frame of null bitmaps could decode to
  many gigabytes. The platform now refuses a frame of more rows than the
  `batch_rows` it asked for, and one whose decoded size — counted from the
  schema and the row count before anything is allocated — is over 512 MiB.
  A connector built with this release refuses to send such a batch, with an
  error telling it to return smaller ones.
- **Length prefix.** A frame payload's length was written as a 32-bit value
  without a check, so a payload of 4 GiB or more would have been written
  with a wrapped length. A payload over the 64 MiB frame limit is now
  refused: an over-long schema fails the read with an error frame saying so,
  and an over-long error message is replaced by one giving its length and
  first 4 KiB.
- A count that overflows 64 bits is reported as such rather than as a short
  frame.

## v1.4.0

### Security — a verified connector runs the bytes that were checked

A connector's SHA-256 was checked again before each run, but outside the
Linux sandbox, and for `#!` scripts everywhere, the program was then run by
path: someone who could write the connectors directory could replace the
file between the check and the exec. Now what runs is exactly the verified
bytes (`docs/design/connector-trust.md` section 2):

- Linux programs run from the descriptor they were hashed through, with the
  sandbox on (`execveat`, as before) or off (`/proc/self/fd/3`).
- On macOS, Windows and the BSDs the program is copied into the run's
  private 0700 directory, the copy is hashed, and the copy is run.
- A signed `#!` script's interpreter is read from its signed first line and
  resolved to an absolute path at load (`#!/usr/bin/env NAME` is resolved on
  the connectors' `PATH`); each run gives that interpreter a verified copy of
  the script. A signed script whose interpreter cannot be resolved is
  refused at load. The log line names the interpreter.
- Behaviour without trusted keys is unchanged: nothing is verified, and the
  path is run.

### Added — declared read consistency in contract v2

A resume token says where a split carries on, not which state of the source
the rows of a split, resumed or combined read represent. Contract v2 now
declares and records it (`docs/design/contract-v2.md` section 3.8):

- `Capabilities.Snapshot`; `Consistency` with `ConsistencySnapshot` and
  `ConsistencyBestEffort`; `ReadRequest.Consistency` (`snapshot` requires
  one) and `ReadRequest.Snapshot` (pin a plan to an earlier snapshot, for a
  retry or a later process); `Plan.Consistency` and `Plan.Snapshot`, the
  effective mode and the snapshot's ID, for a platform's evidence.
- `Prepare` refuses a required snapshot before planning when the connector
  does not declare one, fills in `Plan.Consistency`, and `Read.Open` gives the
  plan's snapshot to every split. A v1 connector, adapted, is best effort.
- `memory.NewStore` and `Store.Put`: the reference connector's tables can
  change while they are read; it keeps each version and gives snapshot reads.
- Protocol 2 carries the new members as JSON (`PROTOCOL-2.md` sections 1-3);
  nothing else on the wire changes.

### Changed — the v2 conformance suite checks consistency

- `CheckPlan`, and so `Prepare` and `Verify`, refuse a plan whose
  consistency is not the one asked for: a snapshot not asked for, not
  declared or not named, a best-effort plan when a snapshot was required, or
  a pinned snapshot ignored.
- `Fixture.Change` adds the consistency case: inserts and updates applied
  while every split of a read is open and part-read. A snapshot read must
  give exactly the state before the change, and again to a split reread or
  resumed and to a pinned plan after it; a best-effort connector must be
  refused a snapshot before planning and plan `best_effort`; a new read must
  see the change.

## v1.3.0

### Changed — Go 1.25 floor, golang.org/x/sys v0.47.0

- `golang.org/x/sys` moves from v0.30.0 to v0.47.0, clearing CVE-2026-39824
  (fixed in v0.44.0). The first fixed release declares `go 1.25.0`, so the
  module's Go floor rises from 1.22 to 1.25, as `STABILITY.md` allows in a
  minor release. Go 1.22 through 1.24 are no longer supported by the Go team.
  CI's floor job now runs Go 1.25.

## v1.2.0

### Added — connector signatures and a Linux sandbox

Closes "connector sandbox/signing absent". Design:
`docs/design/connector-trust.md`.

- **`trust`**, a new package: Ed25519 signatures over a small manifest (the
  connector's name, version, the executable's SHA-256, and the network it
  needs). Standard library only.
- **`cmd/artio-connect-sign`**: `keygen`, `sign` and `verify`.
- **`process` verifies signatures** when `ARTIO_CONNECTORS_TRUSTED_KEYS` is
  set: an unsigned connector, one signed by an untrusted key, altered after
  signing, or whose manifest names another connector or file is refused
  before it is run, and the digest is checked again before every run. With
  the variable unset, behaviour is as before, with one warning per process.
- **`process` runs connectors in a sandbox on Linux**, by default where the
  kernel supports it: Landlock filesystem rules (and TCP connect by port for
  a signed manifest that asks), a seccomp deny-list, `no_new_privs`, no core
  dumps, and `HOME`/`TMPDIR` pointed at the run's private directory. The
  platform re-executes itself as the launcher (`/proc/self/exe`, recognised
  by this package's `init`). `ARTIO_CONNECTORS_SANDBOX=strict` refuses to run
  without it, `=off` disables it, and `ARTIO_CONNECTORS_SANDBOX_READ` grants
  extra read-only paths. Other OSes: signatures only.
- `process.Options`, `OptionsFromEnv`, `LoadWith` and `RegisterDirWith`.
  `Load` and `RegisterDir` read the options from the environment.

### Changed

- The module now requires `golang.org/x/sys` (for the sandbox). The contract
  packages still depend on the standard library only.
- **A connector that reads files outside its own directory now needs them
  granted on Linux** (`ARTIO_CONNECTORS_SANDBOX_READ`), or the sandbox off. A
  connector that writes outside `TMPDIR` is denied.

## v1.1.1

### Fixed

- **`connectv2.ToV1` delivered rows after cancellation.** The adapter reads a
  v2 source a batch at a time and hands the rows out one by one; once the
  context passed to `Open` was cancelled, the rest of the batch already
  buffered was still handed out, and the cancellation was only seen when the
  next batch was due. `Next` now checks the context before every row: after
  cancellation it returns the context's error, and keeps returning it, with
  no further rows. A v1 platform reading a v2 connector (any kind registered
  with `connectv2.Register`) is affected; nothing else changed.

  The other places that buffer were checked and already stop: the process
  package's protocol 1 and protocol 2 readers check the context before every
  row and every slice of a frame, `connectv2.FromV1` and `Prepare`'s
  sources hold nothing between calls.

## v1.1.0

### Added — contract v2, experimental

Nothing in package `connect` changed, and nothing in process protocol 1. A
connector or platform built against v1.0.0 behaves exactly as before.

- **Package `connectv2`**: the v2 contract (`docs/design/contract-v2.md`).
  Typed schemas (`Type`, `Column`, `Schema`) and columnar `Batch`es; a
  `Registration` with declared `Capabilities` (projection, filter,
  partitions, resume, watermark), an optional `Plan` and a split-level
  `Open`; filters as `Expr` trees with pinned-down semantics (`Eval`,
  `Compile`); `Prepare`, which reads exactly what a `ReadRequest` asks for
  whatever the connector pushes down; `FormatText`/`ParseText` for the v1
  canonical text forms; `CheckBatch` and `CheckPlan`.
- **One registry for both versions.** `connectv2.Register` registers with
  package `connect` too, through `ToV1`; `connectv2.Lookup` adapts a v1
  connector through `FromV1`; `connectv2.Upgrade` gives a kind already in
  `connect` a v2 side.
- **`connectv2.Verify` and `VerifyRegistration`**, the v2 conformance suite,
  which tests declared capabilities in both directions.
- **Package `connectv2/memory`**, a reference connector with every
  capability.
- **Process protocol 2** (`PROTOCOL-2.md`): negotiated through new members
  of protocol 1's `describe` (`protocols`, and `v2` per kind) and request
  (`read`, `split`, `resume`, `batch_rows`), a `plan` verb, and binary
  batch frames. `process.Protocol2`; `process.Connector.V2`, the v2 side of a
  kind that offers it, which `RegisterDir` passes to `connectv2.Upgrade`.
  `describe` still reports `"protocol": 1`.

### Changed

- An executable built with this release accepts a request with
  `"protocol": 2` for a kind it offered over protocol 2; it refuses other
  versions as before. Only a platform that read `protocols` from `describe`
  sends one.

### Fixed

- A data race in the process package's tests: the goroutines that stop and
  reap a connector read the package's grace period while a test changed it.
  Each connector run now reads it once, when it starts.

## v1.0.0

The first public release, and the start of the v1 compatibility promise. The
module path is `github.com/xogtatech/artio-connect`. Requires Go 1.22. Process
protocol 1 is part of the promise (`STABILITY.md`).

Compared with the pre-release that lived inside Artio Ingest, connectors need
these changes:

### Removed

- **`Registration.Contract` and the `Version` constant.** The module version
  is the contract version (`STABILITY.md`). Delete `Contract: connect.Version`
  from your registration.
- **`EOF`.** It was `io.EOF` under a second, assignable name. Return
  `io.EOF`.
- **The package-level `Describe()`** that rendered the registry as text. Use
  `Registered()`.

### Changed

- **`Config.Credential` is `func(ctx context.Context) (string, error)`.** A
  nil `Credential` and one returning `("", nil)` both mean "no credential";
  call `Config.ResolveCredential`, which reports both as `ErrNoCredential`.
- **Discovery takes request structs:** `Tables(ctx, cfg, TablesRequest)` and
  `Keys(ctx, cfg, KeysRequest)`, so later fields do not change the
  signatures. `KeysRequest.Tables` narrows the answer to named tables.
  `KindTable` and `KindView` name the values of `Table.Kind`.
- **The context given to `Open` is the Source's lifetime**, not a bound on
  opening. A platform keeps it alive until `Close` and cancels a read by
  cancelling it.
- **`Register` validates.** A kind must match `^[a-z][a-z0-9_-]*$`, and
  `Describe` is required; anything else panics at init.

### Specified

Written into the `Source` documentation, where before they were implied or
unstated:

- **Errors are final.** After `Next` returns an error other than `io.EOF`,
  every later call returns a non-nil error that is not `io.EOF`.
- **`io.EOF` is returned unwrapped**, so `err == io.EOF` is the whole test.
- **`Next` after `Close` is an error**, not `io.EOF`.
- **Concurrency:** a Source is used by one goroutine; `Close` is never called
  while `Next` runs; `Open`, `Tables` and `Keys` may run concurrently with
  their own Configs.
- **Canonical text forms** for integer, decimal, float, bool, date, time,
  timestamp with and without zone, and binary.
- **Columns** are non-empty, named and unique; an absent field's value is `""`.

### Conformance suite

`Verify` now also fails a connector that:

- reports a field absent where the fixture's `Present` is empty (empty means
  all present, and is checked as that);
- ends with an error that wraps `io.EOF` instead of `io.EOF` itself;
- has no columns, an unnamed column, or a column named twice, or whose
  `Columns` changes after any row (not only the first);
- gives an absent field a value;
- answers `Next` after `Close` with a row or with `io.EOF`;
- keeps reading after its context is cancelled, reports a clean end, or
  resumes after the resulting error (checked within five seconds);
- puts the credential in an error from `Open`, `Next` or `Close` — the suite
  substitutes a sentinel secret containing characters URL escaping changes,
  and looks for every escaped form;
- panics when `Credential` is nil;
- returns different rows when two sources are read at once.

### Connectors as programs of their own

New package `github.com/xogtatech/artio-connect/process`, so that a connector
can be added to a released platform without rebuilding it:

- **`Serve()`** makes a program a connector executable: it serves every kind
  registered in it over the process protocol, version 1 (`PROTOCOL.md`).
- **`RegisterDir(dir)`** finds the `artio-connector-*` executables in a
  directory, asks each what it provides, and registers each kind with
  `connect.Register`, all or nothing; a kind already registered is an error
  naming both. **`Load(dir)`** does the same without registering.
  **`Connector`** is what each returns: the `Registration` and the
  executable's path. **`Protocol`**, **`ExecutablePrefix`** and **`EnvPrefix`**
  name the protocol's version, the executables' prefix and the prefix of the
  environment variables passed on.
- An external Source keeps the contract whatever the executable does: only an
  explicit end line followed by a clean exit is `io.EOF`; a crash, a kill, a
  malformed line or a non-zero exit is an error. Stopping is SIGTERM, then a
  kill after five seconds. The credential travels only on stdin; the
  executable gets a short fixed environment and an empty working directory;
  its log is forwarded with the credential removed, and a log that carried it
  fails the read.
- `Verify` and `VerifyRegistration` run unchanged against an external kind.

`VerifyRegistration(t, kind, fixtures...)` is new: it checks the
registration, runs `Verify` against the registered `Open`, and exercises
`Tables` and `Keys` when they are offered.
