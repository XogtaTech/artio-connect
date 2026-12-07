// SPDX-License-Identifier: Apache-2.0

// Package connect is the contract a source connector implements, and the
// suite that decides whether it has.
//
// A connector is a Go package that reads one kind of source — a file format,
// a database, a queue — and hands its rows to a platform as text. It
// registers itself by kind from an init function; a platform compiles it in
// with a blank import and finds it with Lookup. Nothing is loaded at run
// time: which connectors a build has is decided when it is built.
//
//	import _ "example.com/yourorg/yourconnector" // registers "yourkind"
//
//	reg, err := connect.Lookup("yourkind")
//	src, err := reg.Open(ctx, connect.Config{Kind: "yourkind", Location: "..."})
//	defer src.Close()
//	cols := src.Columns()
//	for {
//		values, present, err := src.Next()
//		if err == io.EOF {
//			break
//		}
//		if err != nil {
//			return err
//		}
//		// values[i] is column cols[i] as text; present[i] false means absent.
//	}
//
// The contract is three methods on Source, a Config, and a Registration. It
// is small on purpose: a connector author should be able to hold all of it in
// their head, and a platform running somebody else's connector should have a
// small surface to be suspicious of. Verify and VerifyRegistration check a
// connector against everything written here, and a connector's own tests
// should call them.
//
// # Versioning
//
// The module version is the contract version. Within v1, Source, Opener,
// Config and Registration keep their meaning and their signatures; anything
// new arrives as an optional interface a Source may also satisfy, or as a new
// optional field or function, so that a connector written against v1.0.0
// works with every later v1 release. See STABILITY.md in the repository.
package connect

import (
	"context"
	"errors"
)

// Source is one readable thing: a file, a table, a topic, a query's result.
//
// # Concurrency
//
// A Source is used by one goroutine at a time. The platform never calls
// Close while a Next is running: to interrupt a Next that is waiting on the
// source it cancels the context the Source was opened with, waits for Next
// to return, and then calls Close. A Source therefore needs no locking of its
// own. Separate Sources — two opened from the same connector — may be used
// from different goroutines at the same time, and must not share mutable
// state.
//
// # Text forms
//
// Every value is text. Not because text is convenient but because the
// alternative is worse: a CSV declares no types, and inferring them from a
// sample makes a column of digits an integer until the day a row arrives with
// a leading zero and an account number loses it. Typing happens downstream,
// from a schema a person agreed to.
//
// A source whose values are text already — a CSV, a JSON string — passes them
// through unchanged. A source that holds typed values writes each in exactly
// one form, so that the same value read through two connectors is the same
// string:
//
//	integer       optional '-', decimal digits, no leading zeros or '+':
//	              -42, 0, 1234
//	decimal       plain notation, never an exponent, '-' when negative, a
//	              leading "0" before the point; at the column's declared scale
//	              when the source declares one (DECIMAL(10,2) 1234.5 is
//	              "1234.50"), otherwise the fewest digits that are exact:
//	              1234.50, -0.99, 12000
//	float         the shortest digits that parse back to the same value at
//	              the column's precision (32 or 64 bit), in plain notation —
//	              never an exponent, so 1e21 is "1000000000000000000000";
//	              special values are "NaN", "Infinity" and "-Infinity"
//	bool          true or false
//	date          YYYY-MM-DD
//	time          HH:MM:SS, then '.' and 1-9 fractional digits only when
//	              the fraction is not zero, trailing zeros removed:
//	              14:30:05, 14:30:05.1234567
//	timestamp     YYYY-MM-DDTHH:MM:SS[.fffffffff], fraction as for time, and
//	(no zone)     NO zone designator — not even Z, because a zone-less value
//	              is not a UTC one: 2026-09-11T14:30:05.1234567
//	timestamp     RFC 3339 with the offset the value carries, Z for UTC,
//	(with zone)   fraction as for time: 2026-09-11T14:30:05+01:00
//	binary        lowercase hexadecimal, two digits a byte, no prefix:
//	              deadbeef
//
// A value the connector has no form for is an error naming the column, never
// a best guess: a wrong value is worse than a failed read, because nothing
// downstream can tell.
type Source interface {
	// Columns names the fields every row will carry, in order.
	//
	// It is answered before the first Next and does not change afterwards.
	// Names are non-empty and unique. A source whose shape varies row to row
	// — a JSONL file with different keys per object — reports the union it
	// will produce and uses the present slice to say which are absent from
	// a given row.
	Columns() []string

	// Next returns one row, or io.EOF when there are no more.
	//
	// values and present are parallel to Columns and the same length as it.
	// The caller retains neither beyond the next call, so a connector may
	// reuse its buffers.
	//
	// present[i] false means the field was ABSENT from this row. That is
	// not the same as values[i] being "": a JSONL object that omits a field
	// and one that sets it empty say different things, and so do SQL NULL
	// and ''. Downstream an absent field becomes a NULL and an empty one an
	// empty string. A source with no concept of absence reports present[i]
	// true throughout. When present[i] is false, values[i] is "".
	//
	// The end of the data is io.EOF itself, returned unwrapped, so that
	// err == io.EOF is the whole test. Once returned it is returned again on
	// every later call.
	//
	// Any other error is final too: after Next has returned an error that is
	// not io.EOF, every later call returns a non-nil error that is not
	// io.EOF. A source never resumes after a failure and never reports a
	// clean end after one, because a platform that retries would otherwise
	// load the rows before the failure twice, or a truncated read as whole.
	//
	// When the context given to Open is cancelled, Next returns promptly
	// with an error that is not io.EOF — including a Next that was already
	// waiting on the source — and keeps returning one.
	//
	// After Close, Next returns an error that is not io.EOF: reading a
	// closed source is a bug in the caller, and a clean end would hide it.
	Next() (values []string, present []bool, err error)

	// Close releases what the source holds. It is safe to call after Next
	// has returned io.EOF or an error, and safe to call twice — the second
	// call returns nil — because a platform closes on the error path as
	// well as the happy one and those overlap.
	Close() error
}

// Opener builds a Source from the configuration a contract gave it.
//
// The context bounds the Source's whole life, not only the opening: the
// platform keeps it alive until it calls Close, and cancels a read by
// cancelling it. A connector may hold it (in a database query, a request, or
// a field the Source checks in Next) for as long as the Source is open.
//
// Open on a context that is already cancelled returns promptly — with an
// error, or with a Source whose Next fails.
//
// Open, and a Registration's Tables and Keys, may be called from different
// goroutines at the same time, each with its own Config.
type Opener func(ctx context.Context, cfg Config) (Source, error)

// Config is what a contract says about one source.
//
// Deliberately not a struct of named fields: a platform cannot know what a
// third-party connector needs, and a connector should not need a change here
// to accept a new option.
type Config struct {
	// Kind is the connector's registered kind.
	Kind string

	// Location is the source's address in whatever terms the connector
	// uses: a path, a URI, a table name.
	Location string

	// Options are the connector's own settings. They are never credentials:
	// a platform passes those through Credential. A connector should refuse
	// an option it does not know, so that a misspelt one is an error rather
	// than a setting silently not applied.
	Options map[string]string

	// Credential returns the secret the source needs — a password, a token
	// — resolved by the platform from a reference the contract named.
	//
	// It is a function rather than a string so that a connector which does
	// not need one never causes it to be fetched, and so that a platform can
	// decline to supply one to a connector that should not have it.
	//
	// A nil Credential means the platform has none, exactly as if it had
	// returned ErrNoCredential; so does a call that returns ("", nil). Use
	// ResolveCredential rather than calling it directly and both cases
	// arrive as ErrNoCredential.
	//
	// A connector must not log the secret, must not put it in an error, and
	// must not retain it after Close. Verify checks the first two with a
	// sentinel credential.
	Credential func(ctx context.Context) (string, error)
}

// ErrNoCredential means the platform has no credential to give. A connector
// that needs one should say which kind of reference the contract should
// carry, rather than failing later with a driver error.
var ErrNoCredential = errors.New("connect: no credential was supplied")

// ResolveCredential calls c.Credential, treating a nil Credential, and an
// empty secret returned without an error, as ErrNoCredential. An error from
// the platform is returned as it is, and may wrap ErrNoCredential.
func (c Config) ResolveCredential(ctx context.Context) (string, error) {
	if c.Credential == nil {
		return "", ErrNoCredential
	}
	secret, err := c.Credential(ctx)
	if err != nil {
		return "", err
	}
	if secret == "" {
		return "", ErrNoCredential
	}

	return secret, nil
}
