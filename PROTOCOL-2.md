# artio-connect process protocol, version 2

Protocol 2 carries the v2 contract ([`connectv2/`](connectv2/)) — typed
columnar batches, plans with pushdown, splits and resume tokens — between a
platform and a connector executable. It is an extension of
[protocol 1](PROTOCOL.md), negotiated inside protocol 1's own growth rules
(its section 9), so that an executable and a platform that speak only
protocol 1 are untouched by it. Everything protocol 1 says about discovery,
invocation, the environment and working directory, cancellation and secrets
holds here unchanged; this document says only what differs. The Go
implementation is `process/wire2.go`, `serve2.go` and `source2.go`. The key
words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

**Stable** from the first release after v1.4.0, under `STABILITY.md`: it
grows only as section 6 allows. Protocol 1 does not change.

## 1. Negotiation

An executable that speaks protocol 2 answers `describe` with protocol 1's
reply plus two members a protocol 1 platform ignores:

```json
{"protocol":1,"protocols":[1,2],"connectors":[
  {"kind":"mongodb","describe":"MongoDB collection","tables":true,"keys":true,
   "v2":{"plan":true,"capabilities":{"projection":true,"filter":true,"partitions":true,"resume":true}}},
  {"kind":"legacy","describe":"a v1 kind in the same program"}
]}
```

| member | meaning |
|---|---|
| `protocol` | stays `1`: a protocol 1 platform refuses any other value. |
| `protocols` | every version the executable speaks. |
| `v2` | present for a kind with a native v2 side. `plan`: the kind answers the `plan` verb. `capabilities`: `connectv2.Capabilities` (`projection`, `filter`, `partitions`, `resume`, `watermark`, `snapshot`), each absent member false. |

A platform that speaks protocol 2 MUST use it for a kind only when
`protocols` contains `2` **and** the kind's entry has `v2`. For every other
kind it uses protocol 1. An executable SHOULD NOT give `v2` to a kind whose
connector has no v2 side of its own: protocol 1 delivers such a connector's
rows as they come, which batching it on the executable's side would not.

## 2. The request

Protocol 1's request, with `"protocol": 2` and these members:

| member | meaning |
|---|---|
| `read` | `connectv2.ReadRequest`: `columns` (array of strings, absent for all), `filter` (array of expressions, section 5), `max_splits` (integer, absent for no limit), `consistency` (`"snapshot"` to require a snapshot read; absent for best effort) and `snapshot` (for `plan`, a snapshot an earlier plan named, to read at again; for `open`, the snapshot of the plan the split came from). For `plan` and `open`. |
| `split` | for `open`: `{"id": "...", "token": "<base64>"}`, a split from the plan, or `{"id":"all"}` for a kind without `plan`. |
| `resume` | for `open`: base64 of a resume token from an earlier batch of the same split. Absent: from the start. |
| `batch_rows` | for `open`: the most rows a batch frame may hold, 1 to 1048576. Absent: 8192. |

A connector MUST refuse a protocol 2 `plan` or `open` for a kind it did not
offer `v2` for, with an error. `tables` and `keys` with `"protocol": 2` are
answered exactly as in protocol 1.

## 3. `plan`

A new verb, run only for a kind whose `v2.plan` is true. Prints one JSON
object and exits 0:

```json
{"plan":{"schema":{"columns":[{"name":"_id","type":{"kind":"string"},"not_null":true},
                              {"name":"amount","type":{"kind":"decimal","precision":10,"scale":2}}]},
         "splits":[{"id":"0","token":"AAE="},{"id":"1","token":"AQI="}],
         "applied":[true,false],
         "watermark":"updated",
         "consistency":"snapshot","snapshot":"7489123456789012481"}}
```

`consistency` is `"snapshot"` exactly when the request asked for one, and
`snapshot` then names it; otherwise `consistency` is `"best_effort"` or
absent (read as `"best_effort"`) and there is no `snapshot`. A kind asked for
a snapshot it cannot give fails the plan; one pinned to a snapshot it no
longer keeps fails too, and never reads a later state instead.

`transport`, optional, is how the read reaches the source
(`connectv2.Transport`): `value` (`"tls-verified"`,
`"tls-verified-ocsp-endpoints-not-contacted"`,
`"tls-verified-revocation-unchecked"`, `"tls-unverified"`, `"plaintext"`, or
another short name), `settings` (the connector's settings that chose it,
absent for its default) and `note` (a sentence for a person, never a
credential):

```json
"transport":{"value":"tls-unverified","settings":["options.tls_skip_verify"],
             "note":"TLS to db.example:30015 without verifying the server's certificate"}
```

Absent, the platform records the read's transport as `unreported`, never as
verified. A platform built before the member ignores it (section 6).

`schema` may be `{"columns":[]}` or absent when the connector learns its
schema only by reading. Failure is `{"error":"..."}` and a non-zero exit, as
for `tables`. The platform checks the plan against the declared capabilities
(`connectv2.CheckPlan`) and refuses one that breaks them.

## 4. `open`: the frame stream

Standard output is a sequence of **frames**: one type byte, the payload's
length as a 4-byte big-endian unsigned integer, then the payload.

| type | payload | when |
|---|---|---|
| `S` (0x53) | JSON `{"schema": {...}}` | first, exactly once |
| `B` (0x42) | one batch, binary (section 4.1) | zero or more |
| `Z` (0x5A) | empty | last, when the source ended and closed cleanly |
| `E` (0x45) | the error message, UTF-8 | last, when anything failed — MAY replace `S` |

A platform MUST report the read complete only when it read `Z`, nothing
follows it, the executable exited 0, and its log did not carry the
credential. Everything else is a failed read: output ending before `Z` or `E`
or inside a frame, an unknown frame type, a second `S`, a `Z` with a payload,
a frame longer than the platform's limit (64 MiB in the Go implementation), a
batch frame of more rows than `batch_rows`, a batch that would decode to more
memory than the platform allows (in the Go implementation 512 MiB, counted
from the schema and the row count before anything is allocated: per row and
column a validity entry and the type's value, plus the payload), a batch that
does not decode or does not fit the schema, bytes after `Z`, or a non-zero
exit after `Z`.

An executable MUST NOT write a frame whose payload is longer than the
platform's limit; the 4-byte length could not describe a payload of 4 GiB or
more in any case. The Go implementation refuses such a payload rather than
writing it: an over-long schema or batch fails the read with an error frame
saying so, and an over-long error message is replaced by one that gives its
length and its first 4 KiB.

An executable SHOULD flush after each frame: a frame is a batch, and the
connector decides how long to wait before returning one.

### 4.1 A batch frame

All integers little-endian unless said otherwise; `uvarint` is Go's
`encoding/binary` unsigned varint (LEB128).

```
uvarint  rows            at least 1
uvarint  columns         equal to the schema's
per column, in schema order:
  byte   kind code       1 bool, 2 int64, 3 float64, 4 decimal, 5 string,
                         6 bytes, 7 date, 8 time, 9 timestamp, 10 timestamptz
  byte   null flag       0: no nulls; 1: a bitmap follows
  [ceil(rows/8) bytes]   bitmap: bit (i % 8) of byte (i / 8) set when row i is not null
  then, for each row that is not null:
    bool                       1 byte, 0 or 1
    int64, date, time,
    decimal of precision 1-18  8 bytes, two's complement (date: days since
                               1970-01-01; time: ns since midnight; decimal:
                               the unscaled value)
    float64                    8 bytes, IEEE 754 binary64 bits
    string, decimal of
    precision 0 or > 18        uvarint length, then UTF-8 bytes (a decimal in
                               its canonical text form)
    bytes                      uvarint length, then the bytes
    timestamp                  8 bytes seconds since 1970-01-01T00:00:00 of the
                               wall clock read as UTC, then 4 bytes nanoseconds
    timestamptz                8 bytes Unix seconds, 4 bytes nanoseconds, then
                               4 bytes offset east of UTC in seconds, signed
uvarint  token length    0: the batch carries no resume token
[bytes]  token
```

Nothing may follow the token. Every value MUST be valid for its type as
`connectv2.CheckBatch` defines it — UTF-8 strings, canonical decimals within
the precision, times within the day, nanoseconds below 10⁹, offsets under a
day, no null in a `not_null` column — and a platform MUST check.

## 5. Values and expressions in JSON

A literal is `{"kind": "<kind>", "text": "<canonical text>"}` with the text
in the v1 contract's canonical form for the kind (a decimal with the fewest
digits that are exact); `null` is not a literal. An expression is

```json
{"op":"and","args":[
  {"op":"gt","column":"updated","value":{"kind":"timestamptz","text":"2026-09-11T00:00:00Z"}},
  {"op":"in","column":"region","values":[{"kind":"string","text":"eu"},{"kind":"string","text":"us"}]},
  {"op":"or","args":[{"op":"is_null","column":"closed"},{"op":"ge","column":"amount","value":{"kind":"decimal","text":"100"}}]}
]}
```

with `op` one of `eq ne lt le gt ge in is_null is_not_null and or`, meaning
exactly what `connectv2.Expr` documents. A receiver MUST refuse a filter
deeper than 32 levels or with more than 10,000 nodes.

## 6. Versions

Protocol 2 grows the way protocol 1 does: new members that receivers ignore,
new verbs used only when `describe` offers them. A new frame type is a change
to protocol 2 and is offered through a new `v2` member before use. A platform
that meets an executable offering a protocol it does not know uses the
highest one both speak.
