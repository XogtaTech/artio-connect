# artio-connect v1 stability policy

This policy applies from `v1.0.0`.

artio-connect is an interface other people implement. A change to it is a
change to every connector in existence and to every platform that runs them,
so the promise here is stronger than for an ordinary library: a connector
written against v1.0.0 compiles and behaves correctly against every later v1
release, without being touched.

## The module version is the contract version

There is no separate contract number. A connector does not declare one, and a
platform does not check one: what a connector was built against is the
artio-connect version in its `go.mod`, and the Go toolchain's minimal version
selection picks the one a platform is built with. Earlier pre-release builds
carried a `Contract` field on `Registration` and a `Version` constant; they
were removed before v1.0.0 because a value compiled into both sides of the
check could never fail it.

## What v1 promises

Semantic import versioning, and in particular:

- **`Source` is frozen.** Its three methods, their signatures and their
  documented meaning — text forms, absence, `io.EOF`, sticky errors,
  cancellation, `Close` semantics — do not change for the life of v1. No
  method is ever added to it, because adding one breaks every connector.
- **`Opener`, `Config`, `Registration`, `TablesRequest`, `KeysRequest`,
  `Table`, `TableKeys`, `Fixture`, `Row` and `TB` keep every field and
  signature they have.** Their fields may grow; none is removed or retyped.
- **New capability arrives as something optional:** an interface a `Source`
  may also implement (a platform discovers it with a type assertion and works
  without it), a new optional field on a struct (its zero value meaning what
  v1.0.0 did), or a new function. A connector that ignores the addition keeps
  working.
- **The text forms in the `Source` documentation are fixed.** A connector
  that writes a value in its documented form today is correct for all of v1.
  A form may be added for a type the list does not yet name.
- **`Register`, `Lookup`, `Kinds`, `Registered`, `Verify` and
  `VerifyRegistration` keep their signatures.** `ErrNoCredential` and
  `Config.ResolveCredential` keep their meaning.

## The process protocol

The `process` package (`Serve`, `RegisterDir`, `Load`, `Connector`,
`Protocol`, `ExecutablePrefix`, `EnvPrefix`) keeps its signatures for the life
of v1, like the rest of the module. The wire between a platform and a
connector executable is a promise of its own, because the two sides are built
separately — often by different people, from different releases:

- **Protocol 1, as `PROTOCOL.md` describes it, is fixed for the life of v1.**
  A connector executable built with any v1 release works with a platform built
  with any other v1 release, in either direction.
- **It grows only as `PROTOCOL.md` section 9 allows**: new members that
  receivers ignore, new stream lines that cannot end a stream, new verbs a
  platform uses only when `describe` offers them.
- **A change beyond that is protocol 2.** It would be negotiated per
  executable through `describe`, and a v1 platform refuses an executable that
  speaks only protocol 2 with an error naming it — never by misreading it.
- **What the platform passes** — the environment list, the empty working
  directory, the credential only on stdin — may be narrowed for security in a
  minor release, with a `CHANGELOG.md` note; it is never widened to include
  the platform's own environment.

## What may change in a minor or patch release

- **The conformance suite may get stricter**, when it was passing a connector
  that breaks a rule the documentation already states. That is a bug fix in
  the suite, not a change to the contract: the connector was already wrong.
  Each such change is called out in `CHANGELOG.md` with the rule it enforces,
  so a connector author whose test starts failing knows why.
- Error message wording, and documentation that clarifies without changing
  meaning.
- The process package's limits — the grace period before a kill, the
  `describe` timeout, the longest line — may be raised, never lowered.

The suite never gets stricter about something the documentation does not
say. A new rule is a change to the contract and needs a /v2.

## Contract v2 and process protocol 2 (stable)

Package `connectv2`, package `connectv2/memory` and process protocol 2
(`PROTOCOL-2.md`) are **stable**, under this policy, from the first release
after v1.4.0. Their stabilisation criterion (`docs/design/contract-v2.md`
section 6) is met: the ingest host reads through `connectv2` (artio-extract `connect
-contract=v2`, shipped in artio-ingest v1.7.x), and both published
connectors pass `connectv2.Verify` in their CI (artio-hana in process and
against HANA Express; artio-connector-mongodb in process, out of process
over protocol 2, and against MongoDB 8.0). The promises above apply to them as to package `connect`:

- **`connectv2.Source` is frozen** (`Schema`, `NextBatch`, `Close` and their
  documented meaning). `Registration`, `Capabilities`, `ReadRequest`, `Plan`,
  `Split`, `OpenRequest`, `Schema`, `Column`, `Type`, `Batch`, `Vector`,
  `Value` and `Expr` keep every field and signature; fields may grow, a new
  one's zero value meaning what it meant before (`Plan.Transport`, added
  after v1.4.0, is such a field: nil means the connector reported no
  transport, recorded as `unreported`). The text forms
  `FormatText` and `ParseText` give are fixed.
- **Protocol 2 grows only as `PROTOCOL-2.md` section 6 allows**: new
  members receivers ignore, new verbs used only when `describe` offers them.
  A new frame type, or a change to the batch encoding, is a protocol 3.
- **The v2 conformance suite gets stricter only** where it was passing a
  connector that breaks a rule the documentation already states, noted in
  `CHANGELOG.md` with the rule, as for v1.

They live in this module rather than
under a `/v2` module path, and they do not change anything this policy
covers: package `connect` and process protocol 1 keep every promise above,
the `process` package's additions are new members only, and a v1 connector or
platform is never offered protocol 2 — it is negotiated per executable and
kind through members a v1 reader ignores (`PROTOCOL.md` section 9).
`docs/design/contract-v2.md` sets out the compatibility guarantees in full.

The registry rule below is met in this form: `connectv2.Register` registers
with package `connect` as well, and `connectv2.Lookup` reads connectors
registered with either, so one build has one registry.

## If there is ever a /v2

A `/v2` module path is a new import path, and a platform built with both would
otherwise have two registries — connectors registered with one invisible to
the other. So a `github.com/xogtatech/artio-connect/v2` must **bridge to the
v1 registry**: v2 imports v1, and a connector registered through either
version is visible to a platform that looks it up through either, adapted at
the boundary. Until that bridge exists and is tested, there is no v2.

## Supported Go versions

v1.0.0 through v1.2.0 require Go 1.22 or newer; v1.3.0 and later
require Go 1.25 or newer. CI runs the floor and the newest stable
release. The floor follows the oldest Go release the Go team still supports
where practical; raising it requires a minor release and a note in
`CHANGELOG.md`, never a patch.

The module has no dependencies outside the standard library, and that is part
of the promise: a dependency added to an interface is a dependency added to
every connector.

## Security

Reports go privately to `security@xogtatech.com`; see `SECURITY.md`. A
conformance rule that passes a connector it should refuse is treated as a
security defect, because platforms rely on the suite before running somebody
else's connector against their data.
