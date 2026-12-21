// SPDX-License-Identifier: Apache-2.0

// Package connectv2 is version 2 of the connector contract: typed values in
// columnar batches, projection and filter pushdown, partitioned reads and
// resumable ones, each declared by the connector and checked by the
// conformance suite. It is stable under STABILITY.md: Artio's ingest host
// reads through it and both published connectors pass its suite; see
// docs/design/contract-v2.md.
//
// It lives beside version 1 in the same module and changes nothing about it.
// The two share one registry: a connector registered here is also registered
// with package connect, adapted to v1's text rows, so a v1 platform reads it
// unchanged; and Lookup here finds a v1 connector too, adapted to v2 with no
// capabilities, so a v2 platform reads every connector a build has.
//
// # The shape of a read
//
// A platform asks a connector to Plan a ReadRequest — the columns it wants,
// a filter, how many splits it could use — and gets back a Plan: the schema,
// the splits, and which parts of the filter the connector applied. It opens
// each split, perhaps in parallel, and reads batches until io.EOF. Whatever
// the connector did not apply, the platform applies; Prepare does that for
// it, so that the rows a platform gets are the same whatever a connector can
// push down.
//
//	read, err := connectv2.Prepare(ctx, reg, cfg, connectv2.ReadRequest{
//		Columns: []string{"id", "amount"},
//		Filter:  []connectv2.Expr{connectv2.Gt("updated", connectv2.TimestampValue(since))},
//	})
//	for i := range read.Plan.Splits { // independent: run them in parallel
//		src, err := read.Open(ctx, i, nil)
//		for {
//			b, err := src.NextBatch(4096)
//			if err == io.EOF {
//				break
//			}
//			// b.Columns[c] is column c of read.Schema(src), typed
//		}
//		src.Close()
//	}
package connectv2

import (
	"context"

	connect "github.com/xogtatech/artio-connect"
)

// Source is one split being read: the v2 counterpart of connect.Source.
//
// Every rule of connect.Source carries over, restated for batches: one
// goroutine at a time; Close never while NextBatch runs; io.EOF itself,
// unwrapped, and again on every later call; any other error final; a
// cancelled context makes NextBatch return promptly with an error that is
// not io.EOF, and keep returning one; NextBatch after Close is an error that
// is not io.EOF; Close safe after the end and safe twice.
type Source interface {
	// Schema is the columns every batch carries, in order. It is answered
	// before the first NextBatch and does not change. When the Plan named a
	// schema, it is that schema.
	Schema() Schema

	// NextBatch returns between 1 and max rows, or io.EOF. max is at least
	// one. A connector should return what it has rather than wait to fill
	// a batch when waiting means waiting on the source — a queue, a cursor
	// that trickles — so that rows are not held back for want of company.
	//
	// The batch is the connector's until the next call (see Batch).
	NextBatch(max int) (*Batch, error)

	// Close releases what the source holds, as connect.Source.Close.
	Close() error
}

// Capabilities is what a connector can do beyond reading everything as one
// stream. Each is a promise the conformance suite tests, in both directions:
// a capability declared is held to its rules, and one not declared must not
// be exercised (a connector without Projection returns every column).
type Capabilities struct {
	// Projection: the connector returns exactly ReadRequest.Columns, in that
	// order, when they are given. Without it, every column, always.
	Projection bool `json:"projection,omitempty"`

	// Filter: the connector may apply some of ReadRequest.Filter itself and
	// says which in Plan.Applied. Without it, Applied is all false.
	Filter bool `json:"filter,omitempty"`

	// Partitions: Plan may return more than one split. Without it, exactly
	// one.
	Partitions bool `json:"partitions,omitempty"`

	// Resume: batches carry Batch.Resume, and Open honours
	// OpenRequest.Resume. Without it, neither.
	Resume bool `json:"resume,omitempty"`

	// Watermark: Plan may name a Watermark column.
	Watermark bool `json:"watermark,omitempty"`

	// Snapshot: asked for ConsistencySnapshot, Plan can answer with a
	// snapshot read — every split, every reopen of a split at a resume
	// token, and every later plan pinned to the same Plan.Snapshot read one
	// point-in-time state of the source. Without it, every plan is
	// ConsistencyBestEffort and a request for a snapshot is refused before
	// the connector is asked.
	Snapshot bool `json:"snapshot,omitempty"`
}

// Consistency is which state of the source the rows of a read represent,
// taken together: every split, and every split reopened at a resume token.
// A resume token says where a split carries on; the consistency says what
// it carries on reading.
type Consistency string

const (
	// ConsistencySnapshot: one point-in-time state, named by Plan.Snapshot.
	// Every split, every reopen at a resume token and every plan pinned to
	// that snapshot reads that state and no other; a change committed to
	// the source after it is not seen, and none committed before it is
	// missed. When the source can no longer serve the state — its history
	// has expired — Plan or Open or NextBatch fails; it never reads a later
	// state instead.
	ConsistencySnapshot Consistency = "snapshot"

	// ConsistencyBestEffort: no shared state. Each split, and each reopen
	// at a resume token, reads whatever the source holds when it reads; a
	// row changed during the read may be seen in its old form, its new form,
	// or (when the change moves it between splits or behind a resume
	// position) not at all or twice. A connector may still be coherent
	// within one statement; it promises nothing across them.
	ConsistencyBestEffort Consistency = "best_effort"
)

// ReadRequest is what a platform wants from a read.
type ReadRequest struct {
	// Columns, when not nil, are the columns wanted, in order, each once.
	// Nil means all of them.
	Columns []string `json:"columns,omitempty"`

	// Filter is a conjunction: a row is wanted when it satisfies every
	// element. Each element may be any Expr, including an OR.
	Filter []Expr `json:"filter,omitempty"`

	// MaxSplits, when above zero, is the most splits the platform can use;
	// a connector returns no more. Zero leaves it to the connector.
	MaxSplits int `json:"max_splits,omitempty"`

	// Consistency, when ConsistencySnapshot, requires a snapshot read: the
	// Plan is ConsistencySnapshot or Plan fails. Prepare refuses the request
	// before asking a connector that does not declare Capabilities.Snapshot.
	// Empty requires nothing, and the plan is ConsistencyBestEffort: a
	// connector gives a snapshot only when asked, because holding one can
	// cost the source (history kept, a read that must finish in time).
	Consistency Consistency `json:"consistency,omitempty"`

	// Snapshot, given to Plan, pins the read to a Plan.Snapshot an earlier
	// plan of the same source returned — a read retried, or resumed by a
	// later process — and Plan returns that snapshot or fails. Given to
	// Open, it is the snapshot of the plan the split came from; Read.Open
	// fills it in. Only with ConsistencySnapshot.
	Snapshot string `json:"snapshot,omitempty"`
}

// Plan is a connector's answer to a ReadRequest.
type Plan struct {
	// Schema is what every split's Source will produce: the requested
	// columns when the connector projects, every column otherwise. A
	// connector that learns its columns only by reading leaves it empty, and
	// each Source's Schema is then the answer — the same for every split.
	Schema Schema `json:"schema"`

	// Splits are independent parts of the read: reading every one of them,
	// in any order and at the same time, produces every row of the read
	// exactly once. At least one.
	Splits []Split `json:"splits"`

	// Applied is parallel to ReadRequest.Filter: Applied[i] true means every
	// row the splits produce satisfies Filter[i] and no row that satisfies
	// it (and the other applied elements) is left out — exactly as Eval
	// decides. A connector that can narrow a read only roughly, or under a
	// different collation, reports false; the platform then evaluates the
	// element itself, and a row the connector let through costs only time.
	Applied []bool `json:"applied"`

	// Watermark, when not empty, names a column suitable for incremental
	// reads: never null, and a row added or changed later than a read never
	// has a value at or below the largest one that read saw. A platform
	// remembers that largest value and asks next time for Gt(Watermark, it).
	// Only with Capabilities.Watermark.
	Watermark string `json:"watermark,omitempty"`

	// Consistency is what the read gives: ConsistencySnapshot exactly when
	// the request asked for it, ConsistencyBestEffort otherwise. Empty is
	// read as ConsistencyBestEffort; Prepare fills it in.
	Consistency Consistency `json:"consistency,omitempty"`

	// Snapshot names the point-in-time state a ConsistencySnapshot plan
	// reads: non-empty, opaque to the platform, and enough — given back as
	// ReadRequest.Snapshot — for any process to read that state again while
	// the source keeps it. A platform records it as the read's evidence.
	// Empty for ConsistencyBestEffort.
	Snapshot string `json:"snapshot,omitempty"`

	// Transport, when not nil, is how the read reaches the source and the
	// settings that chose it (see Transport). A platform records it with
	// Consistency and Snapshot as the read's evidence; nil — a connector
	// that does not report it, or has no Plan — is recorded as
	// TransportUnreported, never as verified (Plan.ReportedTransport).
	Transport *Transport `json:"transport,omitempty"`
}

// Split is one independently readable part of a read.
type Split struct {
	// ID names the split in messages and checkpoints: non-empty, unique in
	// its Plan, and the same for the same part of the same read when it is
	// planned again.
	ID string `json:"id"`

	// Token is the connector's own description of the split — a key range,
	// a file and an offset — opaque to the platform, which gives it back to
	// Open.
	Token []byte `json:"token,omitempty"`
}

// OpenRequest is what Open is given: the request that was planned, the
// split to read, and where to resume.
type OpenRequest struct {
	Read  ReadRequest
	Split Split

	// Resume, when not nil, is a Batch.Resume an earlier read of the same
	// split produced; the Source starts after that batch.
	Resume []byte
}

// Registration is what a v2 connector tells the platform about itself.
type Registration struct {
	// Kind and Describe are as in connect.Registration.
	Kind     string
	Describe string

	// Capabilities says what Plan and Open can do.
	Capabilities Capabilities

	// Plan answers a ReadRequest. Optional: a connector without it has
	// one split, applies no filter, and returns every column, and needs no
	// capability but Resume.
	Plan func(ctx context.Context, cfg connect.Config, req ReadRequest) (Plan, error)

	// Open reads one split. Required. The context bounds the Source's life,
	// as for connect.Opener; Open and Plan may be called from many
	// goroutines at once.
	Open func(ctx context.Context, cfg connect.Config, req OpenRequest) (Source, error)

	// Tables and Keys are v1's, unchanged.
	Tables func(ctx context.Context, cfg connect.Config, req connect.TablesRequest) ([]connect.Table, error)
	Keys   func(ctx context.Context, cfg connect.Config, req connect.KeysRequest) ([]connect.TableKeys, error)
}

// clone copies a request deeply, so that a connector which modifies the one
// it was given cannot change what the platform asks of the next split.
func (r ReadRequest) clone() ReadRequest {
	out := r
	if r.Columns != nil {
		out.Columns = append([]string(nil), r.Columns...)
	}
	if r.Filter != nil {
		out.Filter = make([]Expr, len(r.Filter))
		for i, e := range r.Filter {
			out.Filter[i] = e.clone()
		}
	}

	return out
}

func (e Expr) clone() Expr {
	out := e
	if e.Values != nil {
		out.Values = append([]Value(nil), e.Values...)
	}
	if e.Args != nil {
		out.Args = make([]Expr, len(e.Args))
		for i, a := range e.Args {
			out.Args[i] = a.clone()
		}
	}

	return out
}
