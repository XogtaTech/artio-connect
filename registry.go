// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"sync"
)

// A Registration is what a connector tells the platform about itself.
type Registration struct {
	// Kind is the name a contract uses to ask for this connector: a
	// lowercase letter, then lowercase letters, digits, '-' and '_'. It
	// appears in contracts people read and diff, so it is plain.
	Kind string

	// Open builds a Source. Required.
	Open Opener

	// Describe is one line for a person choosing a source, shown beside the
	// kind. Required.
	Describe string

	// Tables and Keys are optional, and only for authoring: what the source
	// holds, so a person onboarding it picks a table from a list instead of
	// typing a name and learning whether it was right when the first run
	// fails; and which columns identify a row, so a load can merge on them.
	// A connector that cannot answer leaves them nil; reading is unaffected
	// and the platform asks for a table by name instead.
	//
	// Each is called with its own Config and context, possibly at the same
	// time as other calls, and returns promptly when the context is
	// cancelled.
	Tables func(ctx context.Context, cfg Config, req TablesRequest) ([]Table, error)
	Keys   func(ctx context.Context, cfg Config, req KeysRequest) ([]TableKeys, error)
}

// TablesRequest narrows what Tables lists. A request struct rather than
// arguments so that a later v1 can add a field without changing the
// signature.
type TablesRequest struct {
	// Schema, when set, lists only that schema's objects. When empty the
	// connector lists everything a person could onboard, which for a
	// database means leaving out the system's own schemas.
	Schema string
}

// KeysRequest says whose keys Keys reports.
type KeysRequest struct {
	// Schema is the schema to describe; empty where the source has none.
	Schema string

	// Tables, when set, limits the answer to these tables of Schema, named
	// as Tables reported them. Empty means every table in Schema.
	Tables []string
}

// The values of Table.Kind.
const (
	KindTable = "table"
	KindView  = "view"
)

// A Table is one readable object a source holds.
type Table struct {
	Schema string // empty where the source has no schemas
	Name   string // exactly as the source spells it
	Kind   string // KindTable or KindView
}

// TableKeys is what identifies a row of one table, as the source declares it.
type TableKeys struct {
	Schema     string
	Name       string
	PrimaryKey []string // in key order; empty when there is none
	NotNull    []string // columns declared NOT NULL, in column order
}

var (
	mu         sync.RWMutex
	registered = map[string]Registration{}

	validKind = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
)

// Register makes a connector available by kind. Call it from the connector
// package's init function.
//
// It panics on a duplicate kind or a malformed registration, and does so at
// init time on purpose: a platform that silently ignored a bad connector
// would start, run, and refuse contracts naming it with a message about an
// unknown kind — which sends whoever wrote it looking at their contract
// rather than at their connector.
func Register(r Registration) {
	if !validKind.MatchString(r.Kind) {
		panic(fmt.Sprintf("connect: connector kind %q is not a lowercase letter followed by "+
			"lowercase letters, digits, '-' or '_'", r.Kind))
	}
	if r.Open == nil {
		panic("connect: connector " + r.Kind + " registered with no Open")
	}
	if r.Describe == "" {
		panic("connect: connector " + r.Kind + " registered with no Describe; " +
			"a person choosing a source sees it beside the kind")
	}
	mu.Lock()
	defer mu.Unlock()
	if _, dup := registered[r.Kind]; dup {
		panic("connect: two connectors registered as " + r.Kind)
	}
	registered[r.Kind] = r
}

// Lookup finds a connector by kind.
func Lookup(kind string) (Registration, error) {
	mu.RLock()
	defer mu.RUnlock()
	r, ok := registered[kind]
	if !ok {
		return Registration{}, fmt.Errorf(
			"connect: no connector for %q; this build has %v", kind, kindsLocked())
	}

	return r, nil
}

// Kinds lists the kinds this build can read, sorted.
func Kinds() []string {
	mu.RLock()
	defer mu.RUnlock()

	return kindsLocked()
}

// Registered returns every registration in this build, sorted by kind, for a
// platform that lists them or checks them at startup.
func Registered() []Registration {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Registration, 0, len(registered))
	for _, k := range kindsLocked() {
		out = append(out, registered[k])
	}

	return out
}

func kindsLocked() []string {
	out := make([]string, 0, len(registered))
	for k := range registered {
		out = append(out, k)
	}
	sort.Strings(out)

	return out
}
