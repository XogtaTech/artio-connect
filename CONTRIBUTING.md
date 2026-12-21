# Contributing to artio-connect

## Sign-off

Every commit needs a Developer Certificate of Origin 1.1 sign-off. Read
<https://developercertificate.org/>, then commit with `git commit -s` so the
`Signed-off-by:` trailer is there. A commit without one cannot be merged —
not as a formality, but because it is the only record that the person who
wrote the code had the right to contribute it.

## Before you open a pull request

Run the gate:

```
sh ci/check.sh
```

`ci/check.sh` needs network access to the Go module proxy (the modules
`go.mod` pins); for an air-gapped run, fill the module cache first and run
it with `GOPROXY=off`. govulncheck is fetched and run too; set
`GOVULNCHECK=skip` without network.

## What a good change looks like here

This package is an interface other people implement, which makes every
change to it a change to somebody else's code. `STABILITY.md` is the rule:
`Source` never gains a method; new capability is an optional interface a
Source may also satisfy, a new optional field, or a new function.

The conformance suite is the other half of the contract. A rule that is
written in the documentation and not checked by `Verify` is a rule connector
authors will break without being told — and a check in `Verify` for a rule
the documentation does not state is a change to the contract in disguise.
A new check comes with a connector in `conformance_test.go` broken in exactly
the way it catches, and an assertion that it is caught for the stated reason.

- **One thing per pull request.** A fix and a refactor in the same diff means
  the fix cannot be reverted without the refactor.
- **A test that fails without the change.** If you cannot write one, say so in
  the description and explain why; that is a conversation, not a refusal.
- **Say why in the commit message, not what.** The diff already says what.
- **No dependencies.** The module imports the standard library only.

## Reporting a vulnerability

Privately, to `security@xogtatech.com`. Please do not open a public issue for
anything exploitable — see `SECURITY.md`.

## Licence

Contributions are accepted under the Apache License 2.0, the licence this
project is released under. You keep the copyright in what you wrote.
