// SPDX-License-Identifier: Apache-2.0

package process

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	connect "github.com/xogtatech/artio-connect"
)

// external is one kind an executable provides; its methods are the
// Registration's Open, Tables and Keys.
type external struct {
	x    *executable
	kind string
}

// request builds the stdin request for cfg. The credential is resolved here,
// before the connector starts, because once it is running there is no way to
// ask for it: the protocol is one request, then the answer. So, unlike a
// compiled-in connector, an external one is handed the credential whenever
// the platform has one, whether or not it needs it.
//
// base carries what differs between verbs and versions: the detail of a
// tables or keys request, and protocol 2's members. Its Protocol is 1 when
// left zero.
func (e external) request(ctx context.Context, cfg connect.Config, base request) ([]byte, scrubber, error) {
	req := base
	if req.Protocol == 0 {
		req.Protocol = Protocol
	}
	req.Kind, req.Location, req.Options = e.kind, cfg.Location, cfg.Options
	if req.Options == nil {
		req.Options = map[string]string{}
	}
	secret, err := cfg.ResolveCredential(ctx)
	switch {
	case errors.Is(err, connect.ErrNoCredential):
	case err != nil:
		return nil, scrubber{}, fmt.Errorf("connector %s: resolving its credential: %w", e.kind, err)
	default:
		req.Credential = &secret
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, scrubber{}, err
	}

	return body, newScrubber(secret), nil
}

func (e external) open(ctx context.Context, cfg connect.Config) (connect.Source, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("connector %s: %w", e.kind, err)
	}
	body, scrub, err := e.request(ctx, cfg, request{})
	if err != nil {
		return nil, err
	}
	c, err := start(ctx, e.x, "open", e.kind, body, scrub)
	if err != nil {
		clear(body)
		return nil, fmt.Errorf("connector %s: starting %s: %w", e.kind, e.x.path, err)
	}
	s := &source{kind: e.kind, ctx: ctx, c: c, scrub: scrub, in: bufio.NewReaderSize(c.stdout, 1<<20)}

	// The first line is the columns, or the reason there are none.
	for {
		line, err := s.readLine()
		if err != nil {
			return nil, s.broken(err)
		}
		if len(line) == 0 || line[0] != '{' {
			return nil, s.malformed("its first line is not the columns")
		}
		var m control
		if err := json.Unmarshal(line, &m); err != nil {
			return nil, s.malformed(err.Error())
		}
		switch {
		case m.Error != nil && m.Columns == nil && m.EOF == nil:
			return nil, s.reported(*m.Error)
		case m.Columns != nil && m.Error == nil && m.EOF == nil:
			s.cols = *m.Columns
			return s, nil
		case m.Columns == nil && m.Error == nil && m.EOF == nil:
			continue // a line a later v1 defines; this platform ignores it
		default:
			return nil, s.malformed("its first line is not the columns")
		}
	}
}

func (e external) tables(ctx context.Context, cfg connect.Config, req connect.TablesRequest) ([]connect.Table, error) {
	var reply struct {
		Tables *[]wireTable `json:"tables"`
	}
	if err := e.call(ctx, cfg, "tables", request{Request: requestDetail{Schema: req.Schema}}, &reply); err != nil {
		return nil, err
	}
	if reply.Tables == nil {
		return nil, fmt.Errorf("connector %s: tables printed no \"tables\" list", e.kind)
	}

	return fromWireTables(*reply.Tables), nil
}

func (e external) keys(ctx context.Context, cfg connect.Config, req connect.KeysRequest) ([]connect.TableKeys, error) {
	var reply struct {
		Keys *[]wireKeys `json:"keys"`
	}
	if err := e.call(ctx, cfg, "keys", request{Request: requestDetail{Schema: req.Schema, Tables: req.Tables}}, &reply); err != nil {
		return nil, err
	}
	if reply.Keys == nil {
		return nil, fmt.Errorf("connector %s: keys printed no \"keys\" list", e.kind)
	}

	return fromWireKeys(*reply.Keys), nil
}

func (e external) call(ctx context.Context, cfg connect.Config, verb string, base request, reply any) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("connector %s: %w", e.kind, err)
	}
	body, scrub, err := e.request(ctx, cfg, base)
	if err != nil {
		return err
	}
	out, err := runOnce(ctx, e.x, verb, e.kind, body, scrub)
	clear(body) // runOnce has reaped the connector; this is for a start that failed
	if err != nil {
		msg, _ := scrub.scrub(err.Error())
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("connector %s: %s: %w", e.kind, verb, ctxErr(ctx, err))
		}
		return fmt.Errorf("connector %s: %s: %s", e.kind, verb, msg)
	}
	if err := json.Unmarshal(out, reply); err != nil {
		return fmt.Errorf("connector %s: %s printed something other than protocol JSON: %v", e.kind, verb, err)
	}

	return nil
}

// ctxErr is the context's own error when it has one, so errors.Is finds it.
func ctxErr(ctx context.Context, fallback error) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	return fallback
}

// source is the platform's side of an open stream. It holds the connector
// to the contract the connector's Go code was held to in-process, whatever
// the executable actually does: errors are final, io.EOF is returned
// unwrapped and only after the connector said the stream was complete and
// exited cleanly, Next after Close is an error, Close is safe twice.
//
// The rule underneath all of it: only an explicit end line, followed by a
// clean exit, is an end. A connector that crashes, is killed, is cut off by
// a full disk or a dropped pipe, writes a line that does not parse, or writes
// anything after its end line, has produced a failed read — never a short
// one that looks whole.
type source struct {
	kind  string
	ctx   context.Context
	c     *child
	scrub scrubber
	in    *bufio.Reader
	cols  []string

	values  []string
	present []bool
	long    []byte // a line longer than the reader's buffer, put together
	lines   int    // lines read, for messages

	err    error // sticky: io.EOF once complete, or the failure
	done   bool  // the connector has been reaped
	closed bool
}

func (s *source) Columns() []string { return s.cols }

func (s *source) Next() ([]string, []bool, error) {
	switch {
	case s.closed:
		return nil, nil, fmt.Errorf("connector %s: Next after Close", s.kind)
	case s.err != nil:
		return nil, nil, s.err
	case s.ctx.Err() != nil:
		// Checked before reading: rows the connector wrote before it was
		// stopped are still in the pipe, and handing one out now would be a
		// cancelled read carrying on.
		return nil, nil, s.cancelled()
	case s.c.logs.leaked.Load():
		return nil, nil, s.fail(errLeak)
	}
	for {
		line, err := s.readLine()
		if err != nil {
			return nil, nil, s.broken(err)
		}
		if len(line) > 0 && line[0] == '[' {
			s.values, s.present, err = decodeRow(string(line), s.values, s.present)
			if err != nil {
				return nil, nil, s.malformed(err.Error())
			}
			if len(s.values) != len(s.cols) {
				return nil, nil, s.malformed(fmt.Sprintf("a row of %d values for %d columns",
					len(s.values), len(s.cols)))
			}
			return s.values, s.present, nil
		}
		if len(line) == 0 || line[0] != '{' {
			return nil, nil, s.malformed("neither a row nor an object")
		}
		var m control
		if err := json.Unmarshal(line, &m); err != nil {
			return nil, nil, s.malformed(err.Error())
		}
		switch {
		case m.EOF != nil && m.Error == nil && m.Columns == nil:
			if !*m.EOF {
				return nil, nil, s.malformed(`"eof" is false`)
			}
			return nil, nil, s.end()
		case m.Error != nil && m.EOF == nil && m.Columns == nil:
			return nil, nil, s.reported(*m.Error)
		case m.Columns != nil:
			return nil, nil, s.malformed("columns a second time")
		case m.EOF != nil || m.Error != nil:
			return nil, nil, s.malformed(`both "eof" and "error"`)
		}
		// An object with none of the members this platform knows: a line a
		// later v1 defines, which PROTOCOL.md says a v1 platform ignores. It
		// can never end a stream, so ignoring it cannot hide a truncation.
	}
}

// Close stops the connector if it is still running, waits for it, and
// forgets the credential. A connector that has to be killed because it did
// not stop within the grace period is reported, because a connector that
// ignores being stopped is broken in a way nobody would otherwise see.
func (s *source) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	var err error
	if !s.done {
		s.c.stop()
		s.reap()
		if s.c.killed.Load() {
			err = fmt.Errorf("connector %s: %s", s.kind, s.c.exitProblem())
		}
	}
	s.scrub = scrubber{}
	s.values, s.present, s.long = nil, nil, nil

	return err
}

func (s *source) reap() int64 {
	s.done = true
	return s.c.reap()
}

// readLine returns the next line without its newline. The slice is valid
// until the next call.
func (s *source) readLine() ([]byte, error) {
	line, err := s.in.ReadSlice('\n')
	if err == nil {
		s.lines++
		return line[:len(line)-1], nil
	}
	if !errors.Is(err, bufio.ErrBufferFull) {
		if len(line) > 0 {
			return nil, errPartialLine
		}
		return nil, err
	}
	s.long = append(s.long[:0], line...)
	for {
		line, err = s.in.ReadSlice('\n')
		s.long = append(s.long, line...)
		if len(s.long) > maxLine {
			return nil, fmt.Errorf("a line is longer than %d bytes", maxLine)
		}
		switch {
		case err == nil:
			s.lines++
			return s.long[:len(s.long)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return nil, errPartialLine
		}
	}
}

var errPartialLine = errors.New("its output ended part way through a line")

// The ways a stream ends. Each reaps the connector first — so that its exit
// status and the whole of its log are known — and makes its answer final.

// end is the eof line: the end, provided the connector then exits cleanly,
// writes nothing more and kept its credential out of its log.
func (s *source) end() error {
	// What the reader has already pulled from the pipe counts as written
	// after the end too; reap sees only what is still in the pipe.
	extra := int64(s.in.Buffered())
	extra += s.reap()
	switch {
	case s.c.logs.leaked.Load():
		return s.setErr(errors.New(leakNote))
	case extra > 0:
		return s.setErr(fmt.Errorf("it wrote %d bytes after its eof line", extra))
	case s.c.exitProblem() != "":
		return s.setErr(fmt.Errorf("it reported the end and then %s", s.c.exitProblem()))
	}
	s.err = io.EOF

	return io.EOF
}

// reported is an error line: the connector's own account of its failure.
func (s *source) reported(msg string) error {
	s.reap()
	if s.ctx.Err() != nil {
		return s.cancelled()
	}
	clean, found := s.scrub.scrub(msg)
	if clean == "" {
		clean = "the connector reported an error with no message"
	}
	if found || s.c.logs.leaked.Load() {
		clean += "; " + leakNote
	}

	return s.setErr(errors.New(clean))
}

// broken is a stream that stopped without an end line, or could not be
// read. The connector is not stopped first: its output has ended, so it is
// exiting, and how it exits — a status, a signal — is the best clue to why.
func (s *source) broken(err error) error {
	if s.ctx.Err() != nil {
		return s.cancelled()
	}
	if errors.Is(err, io.EOF) {
		err = errors.New("its output ended without an eof or error line, so the read is incomplete")
	}
	if !s.done {
		s.reap()
	}
	msg := err.Error()
	if p := s.c.exitProblem(); p != "" {
		msg += " (it " + p + ")"
	}

	return s.withLeak(msg, err)
}

func (s *source) malformed(why string) error {
	return s.fail(fmt.Errorf("line %d is not protocol v1 (%s)", s.lines, why))
}

// fail stops the connector, since a stream that went wrong part way is not
// worth reading further, and records why. Its exit status is not reported:
// having been stopped here, "exit status 1" would be this platform's doing.
func (s *source) fail(err error) error {
	if !s.done {
		s.c.stop()
		s.reap()
	}
	msg := err.Error()
	if s.c.killed.Load() {
		msg += " (it " + s.c.exitProblem() + ")"
	}

	return s.withLeak(msg, err)
}

func (s *source) withLeak(msg string, err error) error {
	if s.c.logs.leaked.Load() && !errors.Is(err, errLeak) {
		msg += "; " + leakNote
	}

	return s.setErr(errors.New(msg))
}

var errLeak = errors.New(leakNote)

// cancelled is the error for a read stopped by its context: the context's
// own error, wrapped, so that errors.Is(err, context.Canceled) holds.
func (s *source) cancelled() error {
	if !s.done {
		s.c.stop()
		s.reap()
	}
	how := "it stopped"
	if s.c.killed.Load() {
		how = "it " + s.c.exitProblem()
	}
	err := fmt.Errorf("connector %s: read stopped: %w (%s)", s.kind, s.ctx.Err(), how)
	s.err = err

	return err
}

// setErr makes err the source's final answer, with the connector's name in
// front and the credential out of it.
func (s *source) setErr(err error) error {
	msg, _ := s.scrub.scrub(err.Error())
	s.err = fmt.Errorf("connector %s: %s", s.kind, msg)

	return s.err
}
