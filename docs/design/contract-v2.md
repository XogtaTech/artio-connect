# Connector contract v2

Status: **implemented, stable.** The code is `connectv2/`,
`connectv2/memory/` and protocol 2 in `process/`; the normative wire
description is [`PROTOCOL-2.md`](../../PROTOCOL-2.md). The stabilisation
criterion (section 6) is met, and `STABILITY.md` covers all of it from the
first release after v1.4.0.

## 1. Where v1 stops

The v1 contract is three methods: `Columns()`, `Next() ([]string, []bool,
error)`, `Close()`. It was made small on purpose, and the smallness costs:

| v1 property | what it costs |
|---|---|
| one row per call | a function call, two slice headers and a string per value, per row; no way for a connector to hand over a page at once |
| every value is text | a database that holds `DECIMAL(10,2)` as a scaled integer formats it, the platform parses it back; timestamps and floats likewise. The text forms are exact, so nothing is lost — but the work is done twice and the type is not carried |
| no projection | a 200-column table read for 6 columns transfers 200 |
| no filter | an incremental read of yesterday's rows reads every row |
| one stream | a 2-billion-row table is read by one goroutine, however many cores and however partitioned the source |
| no position | a read that fails at row 1.9 billion starts again at 0 |
| nothing declared | a platform cannot tell what a connector could do for it |

Over process protocol 1 the costs compound: every value is JSON-escaped text
on a pipe. On this repository's synthetic source (five columns: an integer, a
string, a decimal, a timestamp, a nullable string) protocol 1 delivers about
3.9M rows/s and the same source in-process about 13M rows/s (Apple M-series,
`TestThroughput`).

## 2. Goals

1. **Throughput.** Batches, not rows; columns, not maps; no text round trip
   for values that are not text; a binary process protocol.
2. **Type fidelity.** A connector says what each column is and hands values
   over in that type: bool, int64, float64, decimal(p,s), string, bytes,
   date, time, timestamp without zone, timestamp with zone, and null. The v1
   text forms stay the canonical way to *write* each one.
3. **Pushdown.** The platform says which columns and which rows it wants; the
   connector does what it can and says exactly what it did; the platform does
   the rest. The answer is the same whatever the connector can do.
4. **Parallelism.** A connector can split a read into independent splits the
   platform reads at once.
5. **Incremental reads.** A watermark column for "rows since last time", and
   opaque resume tokens for "carry on from where the failed read stopped".
6. **Honesty, tested.** Each of the above is a capability the connector
   declares, and the conformance suite holds it to the declaration in both
   directions — claimed and not done, or done and not claimed, both fail.

Constraints, from `STABILITY.md`: no v1 connector or host changes behaviour or
needs touching; no new module path; no dependency outside the standard
library; one registry.

## 3. Shape of the change

### 3.1 Where it lives: package `connectv2`, same module

A `github.com/xogtatech/artio-connect/v2` *module* would be a new import path
for everything, and `STABILITY.md` says such a module must bridge to the v1
registry before it can exist. A *package* named `v2` inside the v1 module is
worse: its import path would collide with that future module path. So v2 is
the package `github.com/xogtatech/artio-connect/connectv2` in the existing
module. Package `connect` is not modified at all; `process` gains additive
members only (section 6).

### 3.2 One registry, bridged both ways

- `connectv2.Register(r)` registers `r` natively **and** registers
  `connectv2.ToV1(r)` with package `connect`. A v1 platform calling
  `connect.Lookup` reads a v2 connector as v1 text rows; a kind is never
  registered twice under two versions (it panics, as v1 does).
- `connectv2.Lookup(kind)` returns the native v2 registration when there is
  one, otherwise `connectv2.FromV1` of the v1 registration — no capabilities,
  every column `string`, values exactly the v1 text. A v2 platform therefore
  reads every connector a build has.
- `connectv2.Upgrade(r)` attaches a v2 side to a kind already registered with
  `connect` without registering it again. `process.RegisterDir` uses it for an
  executable that speaks protocol 2.
- `connectv2.Native(kind)` says which case applies.

### 3.3 The contract

```go
type Registration struct {
    Kind, Describe string
    Capabilities   Capabilities
    Plan   func(ctx, cfg connect.Config, req ReadRequest) (Plan, error)  // optional
    Open   func(ctx, cfg connect.Config, req OpenRequest) (Source, error)
    Tables, Keys   // v1's, unchanged
}

type Capabilities struct{ Projection, Filter, Partitions, Resume, Watermark, Snapshot bool }

type ReadRequest struct {
    Columns     []string    // nil: all
    Filter      []Expr      // a conjunction
    MaxSplits   int         // 0: connector's choice
    Consistency Consistency // "snapshot": required; "": best effort (section 3.8)
    Snapshot    string      // a snapshot to read at again, or ""
}

type Plan struct {
    Schema      Schema      // empty: learned when a split is opened
    Splits      []Split     // >= 1, independent, union = the read
    Applied     []bool      // parallel to Filter
    Watermark   string      // a column, or ""
    Consistency Consistency // "snapshot" or "best_effort"
    Snapshot    string      // the snapshot a snapshot read reads at
}

type Split struct{ ID string; Token []byte }
type OpenRequest struct{ Read ReadRequest; Split Split; Resume []byte }

type Source interface {
    Schema() Schema
    NextBatch(max int) (*Batch, error) // 1..max rows, or io.EOF
    Close() error
}
```

Every lifecycle rule of `connect.Source` carries over unchanged and is
restated on `connectv2.Source`: one goroutine per Source, `Close` never during
`NextBatch`, `io.EOF` unwrapped and final, errors final, prompt failure on a
cancelled context, `NextBatch` after `Close` an error, `Close` idempotent. The
context given to `Open` is the Source's lifetime. `Plan` and `Open` may run
concurrently; Sources of different splits are read concurrently.

`Plan` is optional so the smallest v2 connector is `Open` plus a Source: one
split, no pushdown, every column. Declaring `Filter`, `Partitions` or
`Watermark` without a `Plan` is refused at registration.

### 3.4 Types and values

| kind | parameters | held in `Vector` as | v1 text form |
|---|---|---|---|
| `bool` | | `Bools` | `true` |
| `int64` | | `Ints` | `-42` |
| `float64` | | `Floats` (NaN, ±Inf are values) | `0.1`, `NaN`, `-Infinity` |
| `decimal` | precision 1–18, scale | `Ints`, **unscaled** (`1234.50` → `123450`) | `1234.50` |
| `decimal` | precision 0 (undeclared) or > 18 | `Strs`, canonical text | `12345678901234567890.123` |
| `string` | | `Strs`, valid UTF-8 | as is |
| `bytes` | | `Bytes` | `deadbeef` |
| `date` | | `Ints`, days since 1970-01-01 | `2026-09-11` |
| `time` | | `Ints`, ns since midnight | `14:30:05.1234567` |
| `timestamp` (no zone) | | `Times`, in `time.UTC` as a container for the wall clock | `2026-09-11T14:30:05` |
| `timestamptz` | | `Times`, with the source's offset | `2026-09-11T14:30:05+01:00` |
| null | | `Vector.Valid[i] == false` (nil `Valid`: no nulls) | absent field |

Decisions worth defending:

- **Decimal representation is decided by the type, never the value.** A
  reader knows from the schema which slice to read. Up to 18 digits is an
  `int64` — no `math/big`, which Artio's own profiling of a decimal-heavy
  unload found dominating its CPU; above 18 the canonical text is exact and
  needs no dependency.
- **Columnar, row-aligned.** One slice per column with one element per row,
  nulls holding the zero value, so row `i` is index `i` in every column and
  a null bitmap is one `[]bool`. A dense (nulls-skipped) layout saves memory
  on sparse columns and costs every consumer an index translation; the wire
  format is dense instead (section 5.3), where it saves bytes.
- **`time.Time` for timestamps,** because it carries nanoseconds over years 1
  to 9999 and an offset, which no single `int64` does (Unix nanoseconds stop
  at 2262; SQL `DATETIME2`, HANA `SECONDDATE` and BSON dates go to 9999).
- **Absent and null are the same thing in v2.** v1 says a downstream absent
  field becomes NULL; v2 says so directly.
- **Text stays canonical.** `FormatText` and `ParseText` are exact inverses of
  the v1 forms, and `ParseText` refuses any other spelling (`01`, `1.5` for a
  `DECIMAL(10,2)`, `+00:00` for UTC). The adapters and the suite compare
  through them.
- `CheckBatch(schema, batch)` is the one definition of a valid batch: shape,
  the right slice for each type and no other, `NotNull` honoured, UTF-8,
  canonical decimals within precision, times within the day, zone-less
  timestamps in UTC, offsets under a day. The host wrapper, `process.Serve`,
  the protocol 2 decoder and the suite all run it.

### 3.5 Projection and filters

The request carries the wanted columns and a filter: a **conjunction** of
`Expr` trees built from `eq ne lt le gt ge in is_null is_not_null and or`
over one column and literals. There is deliberately no `NOT`: without it
every predicate is monotone, so SQL's three-valued logic collapses to
"unknown is false" at every level and still gives SQL's answer — a connector
translates a filter without a truth table. The pinned-down semantics, in
`Expr`'s documentation and implemented by `Eval`/`Compile`:

- any comparison or `IN` with a null column value is false (`ne` included);
- numbers by value, decimals numerically across scales, floats by IEEE 754
  (NaN unordered; `ne` with NaN true);
- strings by UTF-8 bytes — a **binary collation**. A source whose comparison
  differs (case-insensitive, linguistic) must report a string ordering or
  equality as *not applied*;
- `timestamptz` by instant, whatever the offsets.

The connector answers with `Plan.Applied[i]` per conjunct. `true` is a
precise promise: the split rows satisfy that conjunct, and no row that
satisfies it is dropped. Rough narrowing (a coarser index range, another
collation) is reported `false` and still saves work, because the platform
re-evaluates it. Partial pushdown of an OR inside one conjunct is expressible
by the connector narrowing and reporting false.

`connectv2.Prepare` is the platform side. It widens the requested columns by
the columns the filter reads, plans, checks the plan against the declared
capabilities (`CheckPlan`), and its `Open` wraps each split so that the
platform receives *exactly* the requested columns and only rows that satisfy
the whole filter, every batch checked. So a platform's result never depends
on what a connector could push down — only its cost does.

### 3.6 Partitions

`Plan.Splits` are independent: read in any order and at once, together they
produce every row exactly once. `Split.ID` is stable across re-planning of the
same read (for checkpoints and messages); `Split.Token` is the connector's own
description (a key range, a file and offset), opaque to the platform.
`MaxSplits` bounds the count. Within one split the order is the connector's;
across splits there is none.

### 3.7 Incremental reads

Two mechanisms, because they answer different questions:

- **Watermark** ("what changed since my last run?"): `Plan.Watermark` names
  a never-null column such that a row added or changed after a read never has
  a value at or below the largest value that read saw (an `updated_at`, a
  sequence). The platform stores the maximum it read and next time sends
  `Gt(watermark, max)` — an ordinary filter, pushed down or not.
- **Resume tokens** ("where did the failed read stop?"): with `Resume`,
  batches may carry `Batch.Resume`, an opaque position after that batch.
  Reopening the same split with `OpenRequest.Resume` set to it yields exactly
  the rows after that batch. Tokens are per split; a platform checkpoints the
  last token per split ID.

Not every batch must carry a token (a connector may only be able to resume at
page boundaries, and the process protocol slices large frames), but a
connector that declares `Resume` must produce some, and every token it gives
must be exact.

### 3.8 Read consistency

A resume token answers "where does this split carry on?"; it does not say
which state of the source the rows represent. On a table that changes while
it is read, splits read one after another, or a split resumed an hour later,
can each see a different state. The contract therefore makes consistency a
declared, recorded property of the read:

- `Capabilities.Snapshot`: the connector can give a **snapshot read** —
  every split, every reopen at a resume token, and every later plan pinned to
  the same snapshot read one point-in-time state of the source.
- `ReadRequest.Consistency`: `"snapshot"` **requires** one. `Prepare` refuses
  the request before planning when the connector does not declare
  `Snapshot`, and `CheckPlan` refuses a plan that is not the snapshot asked
  for, so a read that must be coherent is never started as one that is not.
  Empty requires nothing, and the plan is `best_effort`. A connector gives a
  snapshot only when asked, because holding one can cost the source (history
  retained; a read that must finish before it expires).
- `Plan.Consistency` is what the read gives — `"snapshot"` or
  `"best_effort"` — and `Plan.Snapshot` names the state of a snapshot read.
  The platform records both as the read's evidence. `Read.Open` gives the
  snapshot to every split (as `ReadRequest.Snapshot` in the `OpenRequest`);
  a later process that retries or resumes the read plans again with
  `ReadRequest.Snapshot` set to it and gets the same state, or a failure if
  the source no longer keeps it — never a later state in its place.
- `best_effort` promises nothing across statements: each split and each
  resume reads what the source holds when it reads, so a row changed during
  the read may be seen old, new, not at all or twice.

The reference connector's `memory.Store` keeps every version a `Put` makes
and names a snapshot by its version.

### 3.9 Transport

A connector to a networked source chooses how it reaches it — TLS with the
server's certificate verified, or something weaker because a setting said
so. That choice belongs in the read's evidence beside its consistency, not
only in a log line, so a connector can report it on its plan:

- `Plan.Transport` (`*Transport`, optional): `Value` names the transport —
  `tls-verified`, `tls-verified-ocsp-endpoints-not-contacted`,
  `tls-verified-revocation-unchecked`, `tls-unverified`, `plaintext`, or a
  connector's own short name for one these do not describe; `Settings` are
  the connector's settings that chose it, as its documentation names them
  (`options.tls_skip_verify`); `Note` is a sentence for a person, never a
  credential.
- `Plan.ReportedTransport()` is what the platform records. A plan without a
  transport — a connector that does not report one, one without `Plan`, a
  v1 connector read through `FromV1` — reads as `unreported`, never as
  verified. `Transport.Verified()` is true for `tls-verified` only.
- `CheckPlan` refuses a reported transport with no value, with the value
  `unreported` (the platform's word for none), with spaces in its value, or
  naming an empty setting. Nothing else about it is checked: it is the
  connector's report of its own settings.
- Out of process it is the plan reply's `transport` member (`PROTOCOL-2.md`
  section 3), so a connector program reports it exactly as one compiled in.

It was added after v2 became stable, as `STABILITY.md` allows: a new
optional field whose zero value (nil) means what a plan meant before —
nothing reported. A connector that ignores it keeps working; a platform
built before it ignores the member on the wire.

## 4. What a connector author writes

The reference connector, `connectv2/memory`, is about 300 lines and uses every
capability. The minimal one is `Open` and a Source. A v1 connector keeps
working with no change at all; moving it to v2 means writing a Source over its
existing reader and registering with `connectv2.Register` instead of
`connect.Register` — at which point a v1 platform still reads it, through
`ToV1`.

## 5. Process protocol 2

### 5.1 Negotiation

Protocol 2 is negotiated per executable and per kind, inside the growth rules
of protocol 1 (`PROTOCOL.md` section 9), so neither side's v1 behaviour
changes:

- `describe` keeps `"protocol": 1` — a v1 platform refuses anything else — and
  adds `"protocols": [1, 2]` and, for each kind with a native v2 side, a
  `"v2": {"plan": bool, "capabilities": {...}}` member. A v1 platform ignores
  both.
- A platform that speaks 2 uses it for a kind only when both are present.
  Otherwise it uses protocol 1 and adapts with `FromV1` on its own side.
- The request carries `"protocol": 2` and protocol 2's members (`read`,
  `split`, `resume`, `batch_rows`). A v1 executable never receives one, because
  it never offered 2.
- One new verb, `plan`, used only for a kind whose `v2` entry says `plan`.
  `tables` and `keys` are identical in both versions.
- A kind with no v2 side of its own (a v1 connector in an executable built
  with this SDK) is not offered over protocol 2: protocol 1 flushes its rows as
  they come, and adapting it to batches on the connector side would hold rows
  of a slow source back.

| platform \ executable | built before v2 | built with this SDK, v1 kind | built with this SDK, v2 kind |
|---|---|---|---|
| v1 (`connect.Lookup`) | protocol 1 | protocol 1 | protocol 1, values via `ToV1` text |
| v2 (`connectv2.Lookup`) | protocol 1 + `FromV1` | protocol 1 + `FromV1` | **protocol 2**, native |

### 5.2 Framing

An `open` stream in protocol 2 is a sequence of frames: a type byte, a 4-byte
big-endian length, the payload. `S` (schema, JSON, first), `B` (batch,
binary), `Z` (end, empty) or `E` (error, UTF-8 message). Every rule of
protocol 1's stream carries over: only `Z` followed by a clean exit is the end;
a crash, a kill, a truncated or unknown frame, bytes after `Z`, a non-zero exit
or a credential in the log is a failed read. Cancellation, environment,
working directory and credential handling are protocol 1's, unchanged.
Control messages (`describe`, the request, `plan`'s reply, the schema frame)
stay JSON: they are small, rare, and worth being able to read by eye.

### 5.3 Batch encoding

```
uvarint rows, uvarint columns
per column: kind code (1 byte); 0, or 1 + null bitmap (ceil(rows/8) bytes)
            then each non-null value:
              bool 1 byte | int64/date/time/decimal<=18: 8 bytes LE
              float64: 8 bytes LE bits | string/decimal text/bytes: uvarint length + bytes
              timestamp: 8 bytes LE seconds + 4 bytes LE nanoseconds (+ 4 bytes LE offset for timestamptz)
uvarint token length, token
```

The decoder trusts nothing: kind codes are checked against the schema, row
counts against the payload size before allocating, every length against what
remains, and the decoded batch goes through `CheckBatch`. A fuzz-style test
cuts a frame at every byte and flips every byte; each must be an error, never
a panic.

### 5.4 Why binary frames rather than JSON lines with base64

Measured, not assumed (`TestThroughputV2`, 3M rows of the five-column
synthetic source, same machine, same run, both protocols with full
validation on both sides):

| | rows/s |
|---|---|
| protocol 1, hand-written JSON Lines of text | ~4.0M |
| protocol 2, binary frames of typed values | ~11.1M (2.7x) |

and protocol 2's rows arrive typed, where protocol 1's still need parsing
downstream. JSON lines with base64 for bytes would cost at least what protocol
1 costs — protocol 1's encoder and decoder are already hand-written for speed,
avoiding `encoding/json` reflection — plus base64's third more bytes and a
`strconv` format and parse of every number and timestamp. Fixed-width
little-endian integers and floats are a copy; strings and bytes are a length
and a copy, with one string allocation per frame on the platform side. The
cost of the choice is that a frame cannot be read with `cat`; the control
messages that a person might want to read remain JSON.

## 6. Compatibility guarantees

- **Package `connect` is byte-for-byte unchanged.** Every v1 connector and
  host compiles and behaves as before; `connect.Verify` is unchanged.
- **`process` changes are additive:** a `Protocol2` constant, a `V2` field on
  `Connector` (nil unless offered), new optional members in `describe` and the
  request (omitted from every protocol 1 request, so a v1 request is the same
  JSON as before), a `plan` verb. `Protocol` is still 1. `RegisterDir`
  registers exactly what it did with `connect`, and additionally gives
  protocol 2 kinds their v2 side.
- **Protocol 1 on the wire is unchanged** in both directions. A v1 platform
  reads a protocol-2-capable executable over protocol 1; a v2 platform reads a
  v1-only executable over protocol 1. The one observable difference for a
  v1-era executable built with this SDK is that it now *accepts* a request
  with `"protocol": 2` for a kind it offered over 2; before, it refused
  every protocol other than 1, and only a platform that read `protocols` sends
  one.
- **`connectv2` and protocol 2 are stable** from the first release after
  v1.4.0. The stabilisation criterion was phase 2: the ingest host reading
  through `connectv2`, and both published connectors passing
  `connectv2.Verify`. It is met: the ingest host reads through `connectv2` (artio-extract `connect
  -contract=v2`, shipped in artio-ingest v1.7.x), and both published
  connectors pass `connectv2.Verify` in their CI (artio-hana in process and
  against HANA Express; artio-connector-mongodb in process, out of process
  over protocol 2, and against MongoDB 8.0).
  What phase 2 still lists for the host (typed Parquet columns, per-split
  resume) is host work that needs nothing new from the contract.

## 7. Conformance suite v2

`connectv2.Verify(t, reg, fixtures)` takes the same `connect.TB` as v1 and a
`Fixture` whose expected rows are written as v1 text (`[]connect.Row`) with an
optional expected `Schema` and extra filters. Per fixture:

- a full read of every split, concurrently: rows equal the fixture (ordered
  when there is one split), schema equals the fixture's, every batch passes
  `CheckBatch`, is within `max`, and carries no token unless `Resume` is
  declared; every plan passes `CheckPlan`;
- batches of 1 and 3 rows give the same rows;
- projections (one column, all reversed, first and last): with `Projection`,
  exactly the requested columns in order; without it, all columns; through
  `Prepare`, the full read projected;
- filters derived from the data — `eq ne lt ge in is_null is_not_null` on up
  to four columns, a two-conjunct filter, an `OR`, a nested `AND`/`OR` — plus
  the fixture's own: every conjunct reported applied holds on every raw row,
  and through `Prepare` the rows equal the full read filtered by `Eval`. A
  filter applied too loosely and one applied too strictly both fail;
- partitions: the full read's multiset check is the union check (overlap and
  gaps both fail); `MaxSplits: 1` gives one split; more than one split without
  `Partitions` fails `CheckPlan`;
- resume: tokens exist, and reopening each split at up to eight sampled
  tokens gives exactly the rows after, in order;
- watermark: an existing, never-null, non-bool column, and a read above its
  median equals the full read filtered;
- consistency: every plan is `best_effort` unless a snapshot was asked for,
  a snapshot only from a connector that declares it, always named, and the
  pinned one when one was pinned. A fixture's `Change` — inserts and updates
  applied while every split of a read is open and part-read — makes the
  stronger check: a snapshot read gives exactly the state before the change,
  and gives it again, after the change, to each split reread, each split
  resumed at a token, and a plan pinned to the snapshot; a connector without
  `Snapshot` is refused a snapshot by `Prepare` before its `Plan` is called
  and plans `best_effort`; either way a new read afterwards sees the change,
  so the change was real;
- lifecycle: sticky `io.EOF`, `Close` twice and after the end, `NextBatch`
  after `Close`, a sentinel secret absent from errors of `Plan`, `Open`,
  `NextBatch` and `Close`, no panic with a nil credential; with the first
  fixture, two reads at once (for `-race`), cancelled `Plan`/`Open` return
  promptly, and a cancelled read fails within five seconds and keeps failing.

Its own test, `connectv2/conformance_test.go`, breaks the reference connector
in 22 ways — false pushdown claims, pushdown too strict, overlapping or
missing splits, more splits than `MaxSplits`, undeclared partitions or
projection or filter or tokens,
projection claimed and not done, off-by-one resume, missing tokens, oversize
and empty batches, wrong vector, non-canonical decimals, restart after the
end, wrapped `io.EOF`, a leaked credential, ignored cancellation, a nullable
watermark, a schema that is not the plan's — and asserts each is caught for
its stated reason. `connectv2/consistency_test.go` does the same for
consistency: a snapshot named but not read, a pinned snapshot ignored, a
best-effort plan when a snapshot was required, a snapshot unnamed, unasked
for or undeclared, and a change no read could see. Adapter tests run a v1 connector through `FromV1` under the
v2 suite and a v2 connector through `ToV1` under the unchanged v1 suite.
`process/v2_test.go` runs the v2 suite through protocol 2 against a real
executable, and checks crashes, corrupt frames and credential leaks fail the
read.

## 8. Phase 2: moving the consumers

Order matters: the host first, so that a connector's v2 work is exercised the
day it lands.

### 8.1 artio-ingest (artio-extract `connect`)

Today `artio-extract connect` opens a v1 Source and hands it to
`fileextract.ConvertRows`, which writes every column as text into Parquet
shards; `-drop` marks fields skipped after they have been read; the manifest's
fields are untyped.

1. Read through `connectv2.Lookup` + `Prepare` behind a flag
   (`-contract=v2`), default v1, so a regression is one flag away.
2. Projection: send the kept columns (`-drop` becomes a projection), so
   dropped columns are never read or transferred.
3. Types: map `connectv2.Schema` to manifest field types and write typed
   Parquet columns (int64, decimal as fixed-precision, timestamps as
   TIMESTAMP with the right `isAdjustedToUTC`), replacing text-then-cast.
   Text-typed columns from `FromV1` stay strings, as today.
4. Parallelism: read `Plan.Splits` concurrently into separate shard writers,
   bounded by the pipeline's existing worker and tokenization budget, so that
   splits share it rather than multiply it.
5. Incremental: store the watermark column and maximum in the manifest; the
   next run with `-prev` sends `Gt(watermark, max)`.
6. Resume: checkpoint the last token per split ID next to the shards; a
   restarted run reopens each unfinished split at its token.
7. Measure against the v1 path, with a no-tokenization control run first so
   the connector's share is visible; acceptance is no regression on any
   published benchmark and parity of row counts and checksums.

### 8.2 artio-hana (compiled in)

1. `Register` through `connectv2` (v1 platforms keep reading it via `ToV1`).
2. Types from the driver's column types: `DECIMAL(p<=18,s)` straight to
   unscaled `int64` (no `big.Int`, no text), `DECIMAL(>18)` and HANA's
   unbounded `DECIMAL` as canonical text, `SECONDDATE`/`TIMESTAMP` as
   zone-less timestamps, `VARBINARY` as bytes.
3. Projection and filters to SQL: column list and a `WHERE` with bound
   parameters. String comparisons are reported applied only where HANA's
   comparison is verified to be binary for the column; otherwise unapplied,
   and still sent as a narrowing where that is safe.
4. Partitions from the table's own partitions (HANA's partition catalog)
   when it has them, else primary-key ranges from sampled boundaries;
   `MaxSplits` respected.
5. Resume: ordered by primary key within a split, token = last key seen.
   Watermark: an option naming the column (`UPDATED_AT`), verified by the
   suite's never-null rule.
6. Pass `connectv2.Verify` against HANA Express in its live tests, keep
   `connect.Verify` passing through the bridge.

### 8.3 artio-connector-mongodb (own program)

1. Register through `connectv2`; rebuild against this SDK, and the executable
   offers protocol 2 automatically for that kind.
2. Types: a schema per collection from sampling (as the column union is
   today), with a column typed only when every sampled value has one BSON
   type; mixed fields stay `string` in v1 text form. `ObjectId` as string,
   `Decimal128` as canonical decimal text, dates as `timestamptz` UTC, binary
   as bytes.
3. Projection as a `$project`; filters as a query document only where BSON
   comparison matches `Eval` — same-type comparisons on a typed column, the
   simple (binary) collation; anything else unapplied. (MongoDB orders across
   types, so a mixed column must never be reported applied.)
4. Partitions by `_id` ranges from `$bucketAuto` or `splitVector`; resume
   token = last `_id` in a split read in `_id` order (already the read order
   when the index exists). Watermark: an option naming the field.
5. Pass `connectv2.Verify` through `process.RegisterDir` in its e2e tests.

### 8.4 Then

When the host has shipped the v2 path and both connectors pass the v2 suite,
release a minor version that drops "experimental" from `connectv2` and
protocol 2 and brings them under `STABILITY.md`. Done: the release after
v1.4.0.

## 9. Out of scope, deliberately

- **Writing.** v2 is a source contract; sinks are a separate design.
- **NOT, LIKE, functions, arithmetic, casts** in filters. Each brings
  per-source semantics (collation, pattern dialects, overflow) that make
  "applied" hard to promise and hard to test. The conjunction-of-monotone-
  predicates subset is what incremental reads and partition pruning need.
- **Aggregation, ORDER BY and LIMIT pushdown.** A platform that needs a sample
  reads the first batch and closes.
- **Nested types** (struct, array, map, JSON), and intervals, UUIDs as a
  kind, geometry. Each is a later kind with its own text form, added the way
  v1 adds forms: optionally.
- **Change data capture** (log-based streams, deletes). Watermarks give
  insert/update increments; a CDC contract is its own design.
- **Arrow compatibility.** Apache Arrow's IPC format is the obvious
  industrial choice and needs a dependency this module promises not to take;
  the frame format is small enough to translate at the platform if Arrow is
  ever wanted there.
- **Many splits per process run.** Each split is one run of the executable,
  as each v1 open is; multiplexing would save process start-up on very many
  small splits and is a later optimisation if measurements ask for it.
- **Schema change during a read.** A Source's schema is fixed for its life,
  as v1's columns are.

## 10. Open questions

- Whether `Batch` should offer an arena or pooled vectors for platforms that
  keep batches; today a platform that retains rows clones them.
- Whether `Plan` should report an estimated row count per split, for
  scheduling; left out until a platform's scheduler wants it.
- Whether the frame limit (64 MiB, protocol 1's line limit) should be
  negotiable; `batch_rows` already lets a platform bound it.
