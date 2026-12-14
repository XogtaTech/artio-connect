# Releasing artio-connect

## Gate

In the checkout that will be tagged:

```sh
CI=1 sh ci/check.sh       # gofmt, vet, build, race tests, mod verify, govulncheck
GOTOOLCHAIN=go1.22.0 go test ./...   # the oldest supported toolchain, which CI also runs
```

Before tagging:

1. `go.mod` has no `replace`, and requires nothing but `golang.org/x/sys`
   (the process package's Linux sandbox); the contract packages import the
   standard library only.
2. Review the exported API (`go doc -all ./...`) against `STABILITY.md`.
   Within v1 a change that breaks a connector written against an earlier v1
   is not allowed; anything new is an optional interface, field or function.
3. A change to the wire protocol follows `PROTOCOL.md`, section 9.
4. Every Go file carries `SPDX-License-Identifier: Apache-2.0`.
5. `CHANGELOG.md` has the entry for the version being tagged.

## Tag

On `main`, with CI passing on GitHub:

```sh
git tag -a vX.Y.Z -m "artio-connect vX.Y.Z"      # -s instead of -a with a signing key
git push origin vX.Y.Z
GOPROXY=https://proxy.golang.org GOFLAGS=-mod=mod go list -m github.com/xogtatech/artio-connect@vX.Y.Z
```

The last command confirms the module proxy and checksum database have it.
