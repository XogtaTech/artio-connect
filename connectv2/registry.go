// SPDX-License-Identifier: Apache-2.0

package connectv2

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	connect "github.com/xogtatech/artio-connect"
)

// There is one registry, v1's. A v2 connector is registered there too, as
// its v1 adaptation, so that a kind is never registered twice under two
// versions and a v1 platform sees every connector. This map only remembers
// which kinds have a native v2 side.
var (
	mu     sync.RWMutex
	native = map[string]Registration{}

	validKind = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
)

// Register makes a v2 connector available by kind, natively to a v2
// platform and adapted (ToV1) to a v1 one. Call it from the connector
// package's init function. Like connect.Register it panics on a duplicate
// kind — under either version — or a malformed registration.
func Register(r Registration) {
	if err := check(r); err != nil {
		panic("connectv2: " + err.Error())
	}
	mu.Lock()
	defer mu.Unlock()
	if _, dup := native[r.Kind]; dup {
		panic("connectv2: two connectors registered as " + r.Kind)
	}
	connect.Register(ToV1(r)) // panics if v1 already has the kind
	native[r.Kind] = r
}

// Upgrade gives a kind that is already registered with package connect a
// native v2 side, without registering it with connect again. It is for a
// platform that registered the kind itself — process.RegisterDir does this
// for a connector program that speaks protocol 2 — and is an error for a
// kind connect does not have, or one that already has a v2 side.
func Upgrade(r Registration) error {
	if err := check(r); err != nil {
		return err
	}
	if _, err := connect.Lookup(r.Kind); err != nil {
		return fmt.Errorf("connectv2: %s is not registered with package connect: %w", r.Kind, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if _, dup := native[r.Kind]; dup {
		return fmt.Errorf("connectv2: %s already has a v2 registration", r.Kind)
	}
	native[r.Kind] = r

	return nil
}

// Lookup finds a connector by kind: its own v2 registration when it has
// one, otherwise its v1 registration adapted by FromV1.
func Lookup(kind string) (Registration, error) {
	mu.RLock()
	r, ok := native[kind]
	mu.RUnlock()
	if ok {
		return r, nil
	}
	v1, err := connect.Lookup(kind)
	if err != nil {
		return Registration{}, err
	}

	return FromV1(v1), nil
}

// Native reports whether kind has a v2 registration of its own, rather
// than one Lookup adapts from v1.
func Native(kind string) bool {
	mu.RLock()
	defer mu.RUnlock()
	_, ok := native[kind]

	return ok
}

// Kinds lists every kind a build can read, through either version, sorted.
func Kinds() []string { return connect.Kinds() }

// check holds a registration to what the platform relies on.
func check(r Registration) error {
	switch {
	case !validKind.MatchString(r.Kind):
		return fmt.Errorf("connector kind %q is not a lowercase letter followed by "+
			"lowercase letters, digits, '-' or '_'", r.Kind)
	case r.Open == nil:
		return errors.New("connector " + r.Kind + " registered with no Open")
	case strings.TrimSpace(r.Describe) == "":
		return errors.New("connector " + r.Kind + " registered with no Describe; " +
			"a person choosing a source sees it beside the kind")
	}
	if r.Plan == nil {
		c := r.Capabilities
		if c.Filter || c.Partitions || c.Watermark || c.Snapshot {
			return errors.New("connector " + r.Kind + " declares filter, partitions, watermark or snapshot " +
				"and has no Plan, which is where they are reported")
		}
	}

	return nil
}
