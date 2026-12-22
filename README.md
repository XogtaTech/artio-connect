# artio-connect

The contract a source connector implements, and the conformance suite that
decides whether it has.

```sh
go get github.com/xogtatech/artio-connect@v1
```

A connector is a Go package that reads one kind of source — a file format, a
database, a queue — and hands its rows to a platform as text. The contract is
three methods:

```go
type Source interface {
    Columns() []string
    Next() (values []string, present []bool, err error)
    Close() error
}
```

The smallness is deliberate: a connector author should hold the whole contract
in their head, and a platform running somebody else's connector should have a
small surface to be suspicious of. Go 1.25 or newer. The contract (`connect`,
`connectv2`) depends on the standard library only; the `process` package also
uses `golang.org/x/sys` for its Linux sandbox.

**Status:** v1.6.2; the v1 contract is stable under semantic versioning — see
[Versioning and stability](#versioning-and-stability). The contract has been
implemented by two connectors so far, both written by XogtaTech:
[artio-hana](https://github.com/xogtatech/artio-hana) (compiled in) and
[artio-connector-mongodb](https://github.com/xogtatech/artio-connector-mongodb)
(its own program, over the process protocol). If you write a third and the
contract gets in your way, open an issue: that is the feedback v1 has not had
yet, and it shapes what v1 adds.

**Contract v2** ([`connectv2`](connectv2/)) — typed columnar batches,
projection and filter pushdown, partitioned and resumable reads, each
declared by the connector and tested by its own conformance suite. It sits
beside v1 in this module, changes nothing about it, and is stable under the
same policy: Artio's ingest host reads through it and both published
connectors pass its suite. See [Contract v2](#contract-v2).

## A complete connector

One row per line of the location, in one column. Everything the contract asks
of a connector is in it.

```go
package lines

import (
    "context"
    "errors"
    "fmt"
    "io"
    "strings"

    connect "github.com/xogtatech/artio-connect"
)

func init() {
    connect.Register(connect.Registration{
        Kind:     "lines",
        Describe: "one row per line of the location itself",
        Open:     Open,
    })
}

func Open(ctx context.Context, cfg connect.Config) (connect.Source, error) {
    if err := ctx.Err(); err != nil {
        return nil, err
    }
    if len(cfg.Options) > 0 {
        return nil, errors.New("lines: takes no options") // refuse, don't ignore
    }
    s := &source{ctx: ctx, present: []bool{true}}
    if cfg.Location != "" {
        s.rest = strings.Split(cfg.Location, "\n")
    }
    return s, nil
}

type source struct {
    ctx     context.Context // the read's lifetime: checked on every row
    rest    []string
    err     error // the first failure; returned again on every later call
    closed  bool
    present []bool
}

func (s *source) Columns() []string { return []string{"line"} }

func (s *source) Next() ([]string, []bool, error) {
    switch {
    case s.closed:
        return nil, nil, errors.New("lines: Next after Close")
    case s.err != nil:
        return nil, nil, s.err
    case s.ctx.Err() != nil:
        s.err = fmt.Errorf("lines: %w", s.ctx.Err())
        return nil, nil, s.err
    case len(s.rest) == 0:
        return nil, nil, io.EOF // itself, unwrapped, and again on every call
    }
    line := s.rest[0]
    s.rest = s.rest[1:]
    return []string{line}, s.present, nil
}

func (s *source) Close() error { s.closed = true; return nil }
```

[`example/`](example/) is a fuller one — tab-separated files, with absent
fields — written against nothing but this package.

## Proving it

```go
func TestConformance(t *testing.T) {
    connect.VerifyRegistration(t, "lines", connect.Fixture{
        Name:   "three lines",
        Config: connect.Config{Kind: "lines", Location: "a\n\nc"},
        Want: []connect.Row{
            {Values: []string{"a"}},
            {Values: []string{""}}, // present and empty
            {Values: []string{"c"}},
        },
    })
}
```

`Verify` asserts the contract, not the data. For every fixture it checks the
rows and their width; that `Columns` is named, unique and stable; that the end
is `io.EOF` itself and stays the end; that `Close` is safe twice and `Next`
after it is an error; that a sentinel secret put in `Credential` never comes
back in an error, plain or URL-escaped; and that a nil `Credential` does not
panic. With the first fixture it reads two sources at once (run with `-race`),
and cancels a read to check that `Next` fails within five seconds and keeps
failing. `VerifyRegistration` does all of that through the registry and also
exercises `Tables` and `Keys`.

The suite takes a `TB` interface rather than `*testing.T` so it can itself be
tested: [`conformance_test.go`](conformance_test.go) hands it connectors
broken in nineteen realistic ways and asserts that each is caught, for the
stated reason.

### Running the suite on your own connector

The suite is ordinary Go test code in this module, so a third party runs it
with nothing but `go test` — no Artio platform, no XogtaTech service:

1. In your connector's module, `go get github.com/xogtatech/artio-connect@v1`.
2. Write a `_test.go` that builds the fixtures your source needs — a
   temporary file, a container your test starts, a credential — and calls
   `connect.VerifyRegistration(t, "<kind>", fixtures...)` (through the
   registry, which also exercises `Tables` and `Keys`), or
   `connect.Verify(t, Open, fixtures)` for an `Opener` on its own.
3. Run `go test -race ./...`. The race detector is what checks the
   two-readers-at-once case.

Give it at least one fixture with an absent field, one that is empty, and,
if your connector takes a credential, one that needs it — the sentinel pass
opens each fixture once with a wrong secret, which against a live server is
one failed login per fixture.

For a connector that runs as its own program, build the executable into
`t.TempDir()` in the test, call `process.RegisterDir` on that directory, and
run `VerifyRegistration` on the kind it registers; the suite then also
catches a program that dies part way, hangs when stopped, corrupts its
output or logs its credential.
[`process/process_test.go`](process/process_test.go)
(`TestExternalConnectorPassesConformance`) does exactly this.

What the suite does not check: that your values are right for your source
beyond the fixtures you give it, performance, and anything a connector does
outside the contract (files, sockets, keeping the credential) — see
[SECURITY.md](SECURITY.md).

## How a platform uses connectors

Nothing is loaded at run time. A platform imports each connector for its
side effect, which registers it, and finds it by the kind a contract names:

```go
import _ "github.com/xogtatech/artio-hana" // registers "hana"

reg, err := connect.Lookup(kind)          // error names the kinds this build has
ctx, cancel := context.WithCancel(parent) // lives until Close; cancel to stop the read
defer cancel()
src, err := reg.Open(ctx, connect.Config{
    Kind:       kind,
    Location:   "SAPABAP1.BKPF",
    Options:    map[string]string{"host": "hana:30015", "user": "READER"},
    Credential: func(ctx context.Context) (string, error) { return secrets.Get(ctx, ref) },
})
defer src.Close()
cols := src.Columns()
for {
    values, present, err := src.Next()
    if err == io.EOF {
        break
    }
    if err != nil {
        return err // final: the source will not resume
    }
    // values[i] is cols[i] as text; present[i] false means absent (NULL)
}
```

`Kinds()` and `Registered()` list what a build has, for a picker or a startup
check.

## The rules that are not obvious

**Every value is text.** Not for convenience — because the alternative is
worse. A CSV declares no types, and inferring them from a sample makes a
column of digits an integer until the day a row arrives with a leading zero
and an account number loses it. Typing belongs downstream, to a schema a
person agreed to.

**A typed value has exactly one text form**, so the same value read through
two connectors is the same string:

| type | form | example |
|---|---|---|
| integer | `-`?digits, no leading zeros or `+` | `-42` |
| decimal | plain, never an exponent; at the declared scale when there is one | `1234.50` |
| float | shortest that round-trips at the column's precision; plain, never an exponent; `NaN`, `Infinity`, `-Infinity` | `0.1`, `1000000000000000000000` |
| bool | `true` / `false` | |
| date | `YYYY-MM-DD` | `2026-09-11` |
| time | `HH:MM:SS`, fraction only when non-zero, trailing zeros removed | `14:30:05.1234567` |
| timestamp, no zone | `YYYY-MM-DDTHH:MM:SS[.f…]` — **no** `Z` | `2026-09-11T14:30:05.1234567` |
| timestamp, with zone | RFC 3339 with its offset, `Z` for UTC | `2026-09-11T14:30:05+01:00` |
| binary | lowercase hex, no prefix | `deadbeef` |

A value with no form is an error naming the column, never a best guess.

**`present[i]` false means absent, not empty.** A JSONL object that omits a
field and one that sets it to `""` say different things, and so do SQL NULL
and `''`. Downstream those are a NULL and an empty string. A source with no
concept of absence reports `present[i]` true throughout.

**Errors are final, and so is the end.** After an error other than `io.EOF`,
`Next` keeps returning an error; after `io.EOF`, it keeps returning `io.EOF`.
A platform that retries must never get the rows before a failure twice, or a
truncated read that looks whole.

**The context given to `Open` is the read's lifetime.** A platform keeps it
alive until `Close` and stops a read by cancelling it; `Next` then fails
promptly. A Source is used by one goroutine, and `Close` is never called while
`Next` is running. `Open`, `Tables` and `Keys` may be called concurrently,
each with its own `Config`.

## Discovery

`Registration.Tables` and `Registration.Keys` are optional. A connector that
offers them lets a person pick a table from a list and lets a load merge on
the source's own keys:

```go
Tables: func(ctx context.Context, cfg connect.Config, req connect.TablesRequest) ([]connect.Table, error)
Keys:   func(ctx context.Context, cfg connect.Config, req connect.KeysRequest) ([]connect.TableKeys, error)
```

`TablesRequest.Schema` narrows a listing to one schema; `KeysRequest` names a
schema and, optionally, the tables wanted. `Table.Kind` is `KindTable` or
`KindView`. Names are exactly as the source spells them, and a connector's
`Open` accepts them back.

## Credentials

`Config.Credential` is a function, so a connector that does not need a secret
never causes one to be fetched. A nil `Credential`, or one that returns
`("", nil)`, means there is none; `Config.ResolveCredential` reports both as
`ErrNoCredential`. `Options` never carry a secret. A connector must not log
the secret, put it in an error, or keep it after `Close` — and the suite
checks the error half with a sentinel.

## Running a connector as its own program

A connector compiled into a platform is chosen when the platform is built. To
add one to a platform that is already released — without rebuilding it — make
the connector a program of its own. The connector's code does not change: it
is the same package that calls `connect.Register`. Its program is four lines:

```go
package main

import (
    "github.com/xogtatech/artio-connect/process"

    _ "example.com/yourorg/yourconnector" // registers "yourkind"
)

func main() { process.Serve() }
```

**Name** the executable `artio-connector-<name>` — for example
`artio-connector-mongodb`; a module whose path ends in that name gives it
from `go install` — and **put it in the platform's connectors directory**. On
Artio that is `$ARTIO_CONNECTORS_DIR`, by default `~/.artio/connectors`; the
platform never looks on `PATH`. One executable may provide several kinds:
every kind registered in it is served.

**What the platform passes.** Each `Open`, `Tables` and `Keys` runs the
program once, with one argument (`open`, `tables`, `keys`, or `describe` when
the platform starts). The kind, location, options and credential arrive as one
JSON request on stdin — never in the arguments or the environment. The
environment is a short list (`PATH`, `HOME`, `TMPDIR`, `TZ`, the locale, the
system certificate and proxy variables) plus every variable starting with
`ARTIO_CONNECTOR_`; the platform's own environment, which holds its other
credentials, is not passed on. The working directory is an empty temporary
one, so give the connector absolute paths.

**What it sends back.** `Serve` writes the rows to stdout as JSON Lines and
ends the stream with an explicit end line, which the platform requires: a
program that crashes, is killed or is cut off produces a failed read, never a
short one. Anything the connector writes to **stderr** is its log; the
platform forwards it with the kind in front and the credential removed — and
fails the read if the credential was there, since logging it breaks the
contract. Do not write to stdout yourself.

**Stopping.** The platform stops a read with SIGTERM, which `Serve` turns into
the cancellation of the connector's context, and kills the program five
seconds later if it is still running. On Windows the stop is the kill.

**The platform side** is one call at startup:

```go
if _, err := process.RegisterDir(dir); err != nil {
    return err // a broken or refused executable, or a kind registered twice
}
```

`RegisterDir` reads the signature and sandbox settings below from the
environment (`process.OptionsFromEnv`); `RegisterDirWith` takes them as
`process.Options`.

after which `connect.Lookup` finds the external kinds beside the compiled-in
ones, and their Sources keep the contract whatever the program does.

### Signatures and the sandbox

A platform that runs a connector program it did not build should know who
built it, and limit what it can do. `process` does both; the design, and
what it deliberately does not do, is
[`docs/design/connector-trust.md`](docs/design/connector-trust.md).

**Signatures (every OS).** A publisher, or an operator for their own builds,
signs a small manifest — the connector's name and version, the executable's
SHA-256, and the network it needs — with an Ed25519 key, using
[`cmd/artio-connect-sign`](cmd/artio-connect-sign/):

```sh
go run github.com/xogtatech/artio-connect/cmd/artio-connect-sign@latest keygen -out ./mykey
artio-connect-sign sign -key mykey.key -version 0.3.0 \
    -network tcp-ports -tcp-port 27017 artio-connector-mongodb   # writes artio-connector-mongodb.sig
artio-connect-sign verify -keys mykey.pub artio-connector-mongodb
```

Install the `.sig` next to the executable. A platform with
`ARTIO_CONNECTORS_TRUSTED_KEYS` set (a file of public keys, or a directory of
`*.pub` files) **refuses** a connector that is unsigned, signed by another
key, altered after signing, or whose manifest names another connector or
another file — before running it at all — and checks the file's digest again
before each run. Without that variable nothing is checked, as before, and the
platform says so once.

**Sandbox (Linux only).** By default each run of a connector is confined by
whatever of the following the kernel offers, and the platform logs one line
per connector saying exactly what was applied:

- **Landlock** (kernel 5.13+): the connector reads and executes only its own
  executable (not the rest of the connectors directory) and the system's
  program and library directories; reads only the name-resolution,
  certificate and time-zone files under `/etc`, its own `/proc/self`, and
  paths listed in `ARTIO_CONNECTORS_SANDBOX_READ`; and writes only to a
  private temporary directory, which is also its `HOME`, `TMPDIR` and
  working directory. Not another process's `/proc` entry. Newer kernels add
  more (below).
- **Network**, if a *signed* manifest restricts it:
  - `none` means no network: seccomp refuses `socket()` for every address
    family but `AF_UNIX`, so no TCP, UDP, raw, packet or netlink socket can
    be made (and Landlock ABI 4, kernel 6.7+, also denies TCP connect and
    bind). Unix-domain sockets still work, limited by path where Landlock
    handles that, and not at all in strict mode on kernels before 7.1.
  - `tcp-ports` limits TCP connections to the listed ports (Landlock ABI 4,
    kernel 6.7+). By port, not host; **UDP is not restricted**, so that DNS
    keeps working.

  **An unsigned connector's network is not restricted at all** (there is no
  signed manifest to say what it needs), nor is one whose signed manifest
  says `any`; the log line says which. A platform that must limit the network
  trusts keys and runs strict.
- **seccomp, as a deny-list** (amd64, arm64): `ptrace`, `process_vm_*`,
  mounting, namespaces, `bpf`, kernel modules, keyrings, `io_uring` and other
  calls that reach into another process or the kernel fail. Everything else
  is allowed; this is not a full syscall sandbox.
- **no_new_privs**, **no core dumps**.

**What each kernel gets.** Landlock's rights arrived over several kernel
releases, and a right the kernel does not have is simply not restricted. The
log line names each missing one and what it leaves open:

| Landlock ABI (Linux) | adds | without it, a connector can |
|---|---|---|
| 1 (5.13) | filesystem read, write, execute | read, write and run anything the account can |
| 3 (6.2) | truncation | truncate any file the account can write |
| 4 (6.7) | TCP connect and bind by port | ignore a `tcp-ports` manifest |
| 5 (6.10) | device `ioctl` | use any `ioctl` on the devices it may open |
| 6 (6.12) | signal and abstract-socket scoping | signal any process of the account, the platform included; reach abstract Unix sockets outside the sandbox |
| 9 (7.1) | Unix sockets by path | connect to any Unix socket the account can reach (a Docker socket, say) |

**`ARTIO_CONNECTORS_SANDBOX=strict` needs Linux 6.12 or later (Landlock ABI
6) with seccomp**, and refuses to run a connector otherwise, naming the
kernel's Landlock ABI, the ABI it needs and each right that would be left
unrestricted. On 6.12 up to 7.1, whose Landlock cannot limit Unix sockets by
path, strict takes them away with seccomp instead: `socket(AF_UNIX)` and a
datagram `socketpair()` fail with `EPERM` (a connected stream `socketpair`
still works), and the log line says `no Unix sockets`. From 7.1 Landlock
limits them by path.

**`ARTIO_CONNECTORS_SANDBOX=strict-degraded`** is strict for an older kernel,
and only ever chosen by the operator. It needs Landlock and seccomp (and
Landlock's network rules, ABI 4, for a `tcp-ports` manifest), applies every
Landlock right the kernel has, and has seccomp stand in for what it can of
the rest:

| kernel lacks | seccomp instead | covered? |
|---|---|---|
| truncation (ABI 3) | `truncate(2)` fails with `EPERM`; `ftruncate` and `O_TRUNC` need a descriptor open for writing, which Landlock already confines to the private directory | yes |
| device `ioctl` (ABI 5) | nothing: seccomp cannot tell a device's descriptor from any other | **no** |
| signal scoping (ABI 6) | `kill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo` only to the connector's own pid; `tkill`, `pidfd_send_signal` refused | yes, and narrower: a connector cannot signal its own child processes, nor a child itself (seccomp cannot see the process tree) |
| abstract-socket scoping (ABI 6), Unix sockets by path (ABI 9) | no Unix socket at all, as in strict | yes, and narrower |

The platform logs one `WARNING:` line, at the first load, naming the
kernel's Landlock ABI and only the rights that ABI leaves unenforced or to
seccomp (on ABI 6 to 8, `RESOLVE_UNIX` alone, as strict does; from ABI 9
none, and no warning), and `Connector.Sandbox`
(`process.SandboxReport`) records the mode, the ABI and the same lists for a
platform's run evidence. On Landlock ABI 6 or later it is the same as strict.

`on`, the default, applies what the kernel has and logs the rest, without the
stand-ins. `=off` turns the sandbox off. Outside the strict modes a `none`
manifest on a kernel without seccomp gets Landlock's TCP denial only, and the
log line says UDP was not restricted.

**Which level each distribution can use:**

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


**On macOS, Windows and the BSDs there is no sandbox**: signatures are
checked, the environment is minimal and the credential travels on stdin, and
that is all.

**A verified connector runs the bytes that were checked**, on every OS and
with the sandbox on or off: on Linux the descriptor the file was hashed
through is executed; elsewhere a copy in the run's private 0700 directory is
hashed and executed. A signed `#!` script runs as a verified copy under the
interpreter its signed first line names, resolved to an absolute path at
load (`#!/usr/bin/env NAME` included); on Linux that copy is a sealed memfd
nothing can change, of at most `process.Options.MaxScriptBytes` (16 MiB when
0; a negative value is refused with `process.ErrNegativeLimit`; a larger script is refused with `process.ErrScriptTooLarge`, at load
and by the copy, which never holds more than the limit). Replacing or renaming the file after the check changes
nothing. What remains is a process that can **write** the installed file:
on Linux the executed descriptor is that file, so such a process could
rewrite it in place between the check and the exec (and, elsewhere, could
rewrite the private copy, which belongs to the same account). Install
connectors so that the platform's account can read but not write them
(owned by root, say); at the least, writable only by the platform's account.
See [connector-trust.md](docs/design/connector-trust.md).

**Writing a connector that runs sandboxed.** Read files only from paths the
operator grants (`ARTIO_CONNECTORS_SANDBOX_READ`), write only under
`TMPDIR`, and if you sign with `tcp-ports`, list every port you connect to
(DNS over UDP keeps working). The connector may read its own executable but
not the directory it is in: a file it ships beside itself (a shared library,
a jar) is granted with `ARTIO_CONNECTORS_SANDBOX_READ`. Don't rely on Unix
sockets, which strict mode may take away. A Go, C or Python program that
does this needs nothing else.

**Testing.** `Verify` and `VerifyRegistration` work unchanged on a kind
`RegisterDir` registered. Build the program into a temporary directory in
your test, register that directory, and run the suite: it catches a program
that dies part way, hangs when stopped, corrupts its output or logs its
credential, as well as everything it checks in process.

[`PROTOCOL.md`](PROTOCOL.md) is the protocol, written for implementing either
side in another language.

## Contract v2

[`connectv2`](connectv2/) is the next contract, added beside v1 rather than
replacing it. A v2 connector declares what it can do and hands over typed
columnar batches:

```go
type Source interface {
    Schema() connectv2.Schema               // typed columns: bool, int64, float64,
                                            // decimal(p,s), string, bytes, date, time,
                                            // timestamp with and without zone
    NextBatch(max int) (*connectv2.Batch, error) // 1..max rows, or io.EOF
    Close() error
}

connectv2.Register(connectv2.Registration{
    Kind: "mykind", Describe: "...",
    Capabilities: connectv2.Capabilities{Projection: true, Filter: true, Partitions: true, Resume: true},
    Plan: plan, // columns + filter + max splits in; schema, splits, which filters it applied out
    Open: open, // one split, optionally from a resume token
})
```

A platform reads through `connectv2.Prepare`, which plans the read, lets the
connector do what it declared, and does the rest itself — so the rows are
exactly what was asked for, whatever the connector can push down. The splits
of a plan are independent and can be read in parallel.

- **Both versions, one registry.** `connectv2.Register` also registers the
  connector with package `connect`, adapted to v1 text rows, so a v1 platform
  reads it unchanged. `connectv2.Lookup` finds v1 connectors too, adapted to
  v2 with no capabilities and every column a string.
- **Typed, exactly.** Decimals up to 18 digits are unscaled `int64`, larger
  ones canonical text; timestamps keep nanoseconds, years 1–9999 and their
  offset. `FormatText` and `ParseText` convert to and from the v1 text forms
  above, exactly.
- **Conformance.** `connectv2.Verify` holds every declared capability to its
  rules and every undeclared one to staying unused: a filter reported applied
  must select exactly what the platform would; splits must cover the read
  with no overlap; a resume token must give no gap and no repeat.
  [`connectv2/memory`](connectv2/memory/) is a reference connector with every
  capability, and the suite's own test breaks it in 22 ways.
- **As its own program.** `process.Serve` speaks process protocol 2
  ([`PROTOCOL-2.md`](PROTOCOL-2.md)) for v2 kinds: binary frames of typed
  batches, about 2.7 times protocol 1's rows per second on the repository's
  benchmark. It is negotiated per executable and per kind, so v1 platforms
  and v1 executables keep speaking protocol 1 with each other and with it.

The design, the compatibility matrix and the plan for moving Artio and its
connectors to v2 are in
[`docs/design/contract-v2.md`](docs/design/contract-v2.md).

## Versioning and stability

The module follows semantic versioning, and the module version is the
contract version: there is no separate contract number to declare or check.
[STABILITY.md](STABILITY.md) is the full policy; in short:

**Breaking — never within v1** (it would need a `/v2` module path that
bridges to the v1 registry):

- adding a method to `Source`, or changing what one of its three methods
  means — the text forms, absence, `io.EOF`, sticky errors, cancellation,
  `Close`;
- removing or retyping any exported identifier, field or signature;
- changing a documented text form;
- making the conformance suite enforce a rule the documentation does not
  already state;
- changing process protocol 1 beyond the growth `PROTOCOL.md` section 9
  allows, or widening what a platform passes to a connector program.

**Allowed in a minor release:** new optional interfaces a `Source` may also
implement, new optional fields whose zero value means what v1.0.0 did, new
functions, a text form for a type the list does not yet name, and a stricter
suite where it was passing a connector that breaks an already-documented
rule — each such tightening named in [CHANGELOG.md](CHANGELOG.md). Raising
the Go floor also takes a minor release.

**Patch releases:** bug fixes, error wording, documentation that clarifies
without changing meaning.

A connector written against v1.0.0 compiles and behaves correctly against
every later v1 release without being touched.

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Security reports:
[SECURITY.md](SECURITY.md).
