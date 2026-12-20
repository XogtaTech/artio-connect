#!/bin/sh
# Everything artio-connect claims, checked in one command.
#
#   ci/check.sh
#
# The claims are that the contract compiles as documented, that the
# conformance suite catches each broken connector its own test builds, that
# the example connector passes it, and that the module has nothing a
# vulnerability database knows about. GOVULNCHECK=skip leaves the last out,
# for a machine with no network.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
	echo "gofmt would rewrite:" >&2
	echo "$unformatted" >&2
	exit 1
fi
go vet ./...
go build ./...
go test ./... -race -count=1 -timeout=300s
go mod verify
if [ "${GOVULNCHECK:-}" != skip ]; then
	go run "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION:-latest}" ./...
fi

cat <<'GAPS'

== passed. what this gate does not cover:

  - Connectors other than the example and the v2 reference connector
    (connectv2/memory). Each suite's strength is measured against connectors
    broken on purpose in its conformance_test.go; a way of breaking one that
    nobody has thought of yet passes until it is added.
  - The connector sandbox on anything but this runner's Linux kernel and
    architecture. It is Linux only; the tests prove its denials here (and
    fail rather than skip when ARTIO_REQUIRE_SANDBOX is set). Older kernels
    get less of it, which the platform logs; strict mode refuses them.
  - Windows. The process package builds and vets for it, but CI runs on
    Linux only and the protocol tests written as shell scripts are Unix
    only; on Windows stopping a connector is a kill, so a connector that
    ignores cancellation is not caught there.
  - The Go versions between the go.mod floor and the toolchain CI runs.
    CI builds with the newest; a change that needs a newer language
    version than go.mod states is caught only by `go vet` refusing it.
GAPS
