# artio-connect process protocol, version 1

This is how a platform runs a connector that is a program of its own rather
than a package compiled into the platform. It is normative: the Go
implementation in [`process/`](process/) follows it, and a connector or a
platform written in any other language that follows it interoperates with
both. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

The protocol carries the contract in [`connect.go`](connect.go) — `Source`,
`Config`, `Registration` — across a process boundary, and nothing more. Every
rule of that contract (text forms, absence, final errors, cancellation, the
credential) still holds; this document says how each crosses the boundary.

## 1. Executables and discovery

A **connector executable** is a file whose name is `artio-connector-` followed
by one or more of `a`–`z`, `0`–`9`, `_` and `-`, starting with a letter or
digit (on Windows, followed by `.exe`). One executable MAY provide several
kinds.

A platform looks for connector executables in **one directory it is
configured with**, never on `PATH`. Artio uses `$ARTIO_CONNECTORS_DIR`,
by default `~/.artio/connectors`. In that directory a platform:

- MUST ignore every file whose name does not match the pattern above (a
  README, `artio-connector-x.sha256`, macOS `._*` files);
- MUST treat a matching name that is not an executable regular file as an
  error naming it (an installation missing its execute bit should not look
  like a missing connector);
- runs each matching executable as `<exe> describe` (section 3) and refuses
  the executable — with an error naming it — if it does not answer within
  ten seconds, exits non-zero, prints anything but the reply, or reports a
  protocol version other than 1;
- MUST refuse a kind that two executables both provide, and a kind that is
  already registered (compiled into the platform, or from another directory),
  naming both, rather than choosing one.

A directory that does not exist holds no connectors.

## 2. Invocation

Every interaction is one run of the executable:

    <exe> <verb>

where `<verb>` is `describe`, `open`, `tables` or `keys`. There are no other
arguments. A platform MUST NOT put anything else on the command line — the
command line of a process is readable by every user of the machine.

For `open`, `tables` and `keys` the platform writes **one JSON object**, the
request (section 4), to the executable's standard input, then closes it. For
`describe` standard input is empty.

**Standard output** carries the reply, and only the reply. It is UTF-8.

**Standard error** is the connector's log, for people. A platform forwards it
to its own log, each line prefixed with the kind (or, for `describe`, the
executable's name), and MUST NOT parse it. See section 8 for the one thing a
platform looks for in it.

**Exit status**: 0 when the reply reports success, non-zero when it reports an
error (`1` for a failure, `2` for a request the executable could not
understand). A platform MUST treat any non-zero exit as a failure, even if the
reply on stdout looked complete.

### Environment and working directory

A platform MUST NOT pass its own environment to a connector: it holds the
platform's other credentials. It passes:

- `PATH`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `TZ`, `LANG`, `LANGUAGE` and
  every `LC_*` variable;
- `SSL_CERT_FILE` and `SSL_CERT_DIR`, so the system's trust store is found;
- `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` and their lower-case spellings, so
  a connector can leave a network that requires a proxy;
- on Windows also `SYSTEMROOT`, `WINDIR`, `SYSTEMDRIVE`, `TEMP`, `TMP`,
  `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `PROGRAMDATA`, `PATHEXT`,
  `COMSPEC` and `NUMBER_OF_PROCESSORS`;
- every variable whose name starts with `ARTIO_CONNECTOR_`. An operator sets
  these for a connector that needs something more.

Only variables the platform's own environment has are passed; none is
invented. The working directory is a new, empty, private temporary directory,
removed when the executable has exited. A connector SHOULD therefore be given
absolute paths in its `Location` and options.

## 3. `describe`

Prints one JSON object and exits 0:

```json
{"protocol":1,"connectors":[
  {"kind":"mongodb","describe":"MongoDB collection, over the native protocol","tables":true,"keys":true}
]}
```

| member | meaning |
|---|---|
| `protocol` | the protocol's major version: `1`. Required. |
| `connectors` | one entry per kind, at least one. |
| `kind` | as `Registration.Kind`: `^[a-z][a-z0-9_-]*$`, unique in the list. |
| `describe` | as `Registration.Describe`: one line, non-empty. |
| `tables`, `keys` | whether the kind answers `tables` and `keys`. Absent means `false`. |

## 4. The request

```json
{
  "protocol": 1,
  "kind": "mongodb",
  "location": "emr.patients",
  "options": {"uri": "127.0.0.1:27017", "user": "reader"},
  "credential": "the password",
  "request": {"schema": "emr", "tables": ["patients"]}
}
```

| member | meaning |
|---|---|
| `protocol` | `1`. A connector MUST refuse another value with an error. |
| `kind` | which of the executable's kinds. |
| `location`, `options` | `Config.Location` and `Config.Options`. `options` is an object of strings, possibly empty. |
| `credential` | the secret `Config.Credential` resolved to. **Present only when the platform has one**; absent means `ErrNoCredential`. |
| `request` | for `tables`: `schema` (`TablesRequest.Schema`). For `keys`: `schema` and `tables` (`KeysRequest`). Absent members are empty. Ignored by `open`. |

**The credential travels only here** — on standard input, never in the
arguments or the environment. Because a request is the only message from the
platform, a platform resolves the credential before starting the executable
whenever it has one; unlike a compiled-in connector, an external one cannot
decline to have it fetched.

Both sides MUST ignore members they do not know (section 9).

## 5. `open`: the row stream

Standard output is **JSON Lines**: each line one JSON value, terminated by a
single `\n` (no `\r`). In order:

1. **The columns line**, exactly once, first:
   `{"columns":["_id","name","age"]}` — `Source.Columns()`.
2. **Row lines**, zero or more: a JSON **array** with one element per column,
   each a **string** (the value, present) or **null** (absent):
   `["1","Ann",null]`. A row MUST have exactly as many elements as there are
   columns. Values are in the contract's canonical text forms; a value that is
   not valid UTF-8 cannot be carried and MUST be reported as an error instead
   (binary values have a text form: lowercase hex).
3. **The terminal line**, exactly once, last: `{"eof":true}` when the source
   returned `io.EOF` and then closed cleanly, or `{"error":"message"}` when
   anything failed — opening, a row, or closing after the last row. Then the
   executable exits: 0 after `eof`, non-zero after `error`.

An `{"error":...}` line MAY replace the columns line, when opening fails.

Example:

```
{"columns":["_id","name","age"]}
["1","Ann","42"]
["2","",null]
{"eof":true}
```

Row lines are arrays and every other line is an object, so a reader can tell
them apart by the first byte. Whitespace between JSON tokens is allowed; Serve
writes none. JSON escapes are allowed anywhere JSON allows them; a `\u`
escape that is half a surrogate pair is malformed (it would decode to a
character the connector never sent).

### The end is explicit

A platform MUST report the read as **complete** only when all of these hold:
it read `{"eof":true}`; nothing follows it on stdout; the executable then
exited with status 0; and its log did not carry the credential (section 8).

Everything else is a **failed read**, never a short one: stdout ending without
a terminal line (a crash, a kill, an `exit` anywhere), a line that is not
valid JSON or not one of the forms above, a row of the wrong width, a second
columns line, `{"eof":false}`, a line with both `eof` and `error`, bytes after
the terminal line, a final line without its newline, a line longer than the
platform's limit (64 MiB in the Go implementation), or a non-zero exit after
`eof`. Truncation must be impossible to mistake for completion.

## 6. `tables` and `keys`

Print one JSON object and exit 0:

```json
{"tables":[{"schema":"emr","name":"patients","kind":"table"},
           {"schema":"emr","name":"active_patients","kind":"view"}]}
```

```json
{"keys":[{"schema":"emr","name":"patients","primary_key":["_id"],"not_null":["_id","name"]}]}
```

The members are `Table` and `TableKeys`, in snake case. On failure: print
`{"error":"message"}` and exit non-zero. As with `open`, a platform accepts a
reply only when the exit status is 0, and treats an `error` member as a
failure whatever the status.

A platform MUST NOT run `tables` or `keys` for a kind whose `describe` entry
did not say it answers them.

## 7. Cancellation

To stop a connector — its read's context was cancelled, or the platform
closed the source before the end — the platform sends **SIGTERM**, then
**SIGKILL** if the executable has not exited within a **grace period** (5
seconds in the Go implementation). A connector SHOULD treat SIGTERM as the
cancellation of the context it was opened with: stop, write
`{"error":"..."}`, release what it holds (a server-side cursor, a session) and
exit non-zero. `process.Serve` does exactly that, as long as the connector
honours its context as the contract requires.

A connector that has to be killed is reported as one, so that the hang is
seen: the Go implementation's `Next` returns no sooner than the grace period
for such a connector, and its `Close` returns an error naming the kill, both
of which `connect.Verify` reports.

On **Windows** there is no signal a parent can send a console-less child that
the child can catch, so stopping is the kill straight away: the connector
writes no error line and releases nothing, and the platform reports the read
as cancelled. A connector that holds server-side state on Windows relies on
the server's own timeout to release it.

A connector whose platform disappears finds its stdout closed; its next write
fails (on Unix it receives SIGPIPE) and it ends.

## 8. Secrets

- The credential is sent only in the request (section 4).
- A connector MUST NOT write the credential to stdout or stderr, and MUST NOT
  put it in an error message.
- A platform MUST remove the credential from everything it builds from the
  connector's output — the forwarded log, the error messages it makes from
  `{"error":...}` lines, exit descriptions — in its plain form and its
  URL-query, URL-path, URL-userinfo, JSON and quoted forms.
- A connector whose **log** carried the credential has broken the contract.
  The platform forwards the line with the credential removed **and fails the
  read** (or the `tables`/`keys` call), saying why. This is how a platform
  holds an executable to the rule `connect.Verify` holds a compiled-in
  connector to.
- A platform SHOULD discard its copy of the request once the executable has
  exited.

Values in rows are data and are not scrubbed.

## 9. Versions

This is protocol **1**. Its version is independent of the module's: it
changes only when the wire changes.

Within version 1, the protocol grows only in ways an implementation of
v1.0.0 already tolerates:

- **New members** in the request, the `describe` reply and the `tables`/`keys`
  replies. Receivers ignore members they do not know.
- **New object lines** in an `open` stream, with members other than
  `columns`, `eof` and `error`. A v1 platform ignores an object line with none
  of those members. Such a line can never end a stream, so ignoring it can
  never hide a truncation; a connector MUST NOT rely on a v1 platform acting
  on one.
- **New verbs.** A platform uses one only when the executable's `describe`
  says it answers it; an executable that predates the verb is never asked.

Anything else — a change to the meaning of a line, a member or a status —
is protocol 2. `describe` reports the version, a v1 platform refuses an
executable that reports another, and the request carries it so a connector
can refuse a platform that sends another. A platform that supports two
versions decides per executable from `describe`.

Protocol 2 ([`PROTOCOL-2.md`](PROTOCOL-2.md), experimental) is negotiated
within these rules, so nothing above changes for either side: `describe`
keeps `"protocol": 1` and offers 2 through new members a v1 platform
ignores, and a platform sends a protocol 2 request only to an executable
that offered it, for a kind it offered it for.
