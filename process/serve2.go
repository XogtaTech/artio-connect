// SPDX-License-Identifier: Apache-2.0

package process

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/connectv2"
)

// defaultBatchRows is how many rows a batch frame holds when the request
// does not say, and maxBatchRows the most a request may ask for.
const (
	defaultBatchRows = 8192
	maxBatchRows     = 1 << 20
)

// serve2 answers plan and open in protocol 2.
func serve2(ctx context.Context, verb string, req request, cfg connect.Config, stdout io.Writer, scrub scrubber) int {
	if !connectv2.Native(req.Kind) {
		writeFailure(stdout, fmt.Errorf("the %s connector has no v2 side; read it with protocol 1", req.Kind), scrub)
		return exitUsage
	}
	reg, err := connectv2.Lookup(req.Kind)
	if err != nil {
		writeFailure(stdout, err, scrub)
		return exitUsage
	}
	read := connectv2.ReadRequest{}
	if req.Read != nil {
		read = *req.Read
	}
	nodes := 0
	for _, f := range read.Filter {
		if !filterFits(f, 0, &nodes) {
			writeFailure(stdout, errors.New("the filter is deeper than 32 levels or larger than 10000 nodes"), scrub)
			return exitUsage
		}
	}
	if verb == "plan" {
		if reg.Plan == nil {
			writeFailure(stdout, fmt.Errorf("the %s connector has no plan", reg.Kind), scrub)
			return exitError
		}
		plan, err := reg.Plan(ctx, cfg, read)
		if err != nil {
			writeFailure(stdout, err, scrub)
			return exitError
		}
		if plan.Applied == nil {
			plan.Applied = []bool{}
		}
		return writeReply(stdout, map[string]any{"plan": plan})
	}
	if req.Split == nil {
		writeFailure(stdout, errors.New("a protocol 2 open names no split"), scrub)
		return exitUsage
	}
	rows := req.BatchRows
	switch {
	case rows == 0:
		rows = defaultBatchRows
	case rows < 0 || rows > maxBatchRows:
		writeFailure(stdout, fmt.Errorf("batch_rows %d is outside 1 to %d", rows, maxBatchRows), scrub)
		return exitUsage
	}

	return serveOpen2(ctx, reg, cfg, connectv2.OpenRequest{Read: read, Split: *req.Split, Resume: req.Resume},
		rows, stdout, scrub)
}

// serveOpen2 streams one split as frames: the schema, a frame a batch, and
// the end — or an error frame, at any point. Each batch is held to the
// schema (CheckBatch) before it is written, so a broken connector fails here,
// with its own name on the message, rather than as a frame the platform
// cannot read.
func serveOpen2(ctx context.Context, reg connectv2.Registration, cfg connect.Config, req connectv2.OpenRequest,
	max int, stdout io.Writer, scrub scrubber) int {
	out := bufio.NewWriterSize(stdout, 256<<10)
	var frame []byte
	fail := func(err error) int {
		msg, _ := scrub.scrub(err.Error())
		if msg == "" {
			msg = "the connector failed without saying why"
		}
		var err2 error
		if frame, err2 = appendFrame(frame[:0], frameError, []byte(msg)); err2 != nil {
			// Refused, not cut silently: the frame says what happened and
			// carries the message's start.
			msg = fmt.Sprintf("the connector's error message is %d bytes, over the frame limit; it begins: %s",
				len(msg), strings.ToValidUTF8(msg[:4096], ""))
			frame, _ = appendFrame(frame[:0], frameError, []byte(msg)) // a few KiB: cannot be refused
		}
		_, _ = out.Write(frame)
		_ = out.Flush()
		return exitError
	}
	write := func(typ byte, payload []byte) bool {
		var err error
		if frame, err = appendFrame(frame[:0], typ, payload); err != nil {
			return false // unreachable: every payload written is checked against maxLine first
		}
		if _, err := out.Write(frame); err != nil {
			return false
		}
		return out.Flush() == nil
	}

	src, err := reg.Open(ctx, cfg, req)
	if err != nil {
		return fail(err)
	}
	if src == nil {
		return fail(errors.New("Open returned neither a Source nor an error"))
	}
	closed := false
	defer func() {
		if !closed {
			_ = src.Close()
		}
	}()
	schema := src.Schema()
	if err := schema.Check(); err != nil {
		return fail(err)
	}
	head, err := json.Marshal(map[string]connectv2.Schema{"schema": schema})
	if err != nil {
		return fail(err)
	}
	if len(head) > maxLine {
		return fail(fmt.Errorf("the schema is %d bytes as JSON, over the %d-byte frame limit", len(head), maxLine))
	}
	if !write(frameSchema, head) {
		return exitError
	}

	var body []byte
	for n := 0; ; n++ {
		b, err := src.NextBatch(max)
		if err == io.EOF {
			break
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = fmt.Errorf("NextBatch returned an error wrapping io.EOF rather than io.EOF itself: %w", err)
			}
			return fail(err)
		}
		if err := connectv2.CheckBatch(schema, b); err != nil {
			return fail(fmt.Errorf("batch %d: %w", n, err))
		}
		if b.Rows > max {
			return fail(fmt.Errorf("batch %d has %d rows; at most %d were asked for", n, b.Rows, max))
		}
		body = encodeBatch(body[:0], schema, b)
		if len(body) > maxLine {
			return fail(fmt.Errorf("batch %d is %d bytes encoded, over the %d-byte frame limit; "+
				"return smaller batches", n, len(body), maxLine))
		}
		if size := decodedSize(schema, b.Rows, len(body)); size > maxDecoded {
			return fail(fmt.Errorf("batch %d would take %d bytes decoded, over the platform's %d-byte limit; "+
				"return smaller batches", n, size, maxDecoded))
		}
		if !write(frameBatch, body) {
			return exitError // the platform has gone; there is nobody to tell
		}
	}
	closed = true
	if err := src.Close(); err != nil {
		return fail(fmt.Errorf("closing after the last batch: %w", err))
	}
	if !write(frameEnd, nil) {
		return exitError
	}

	return exitOK
}

// filterFits bounds a filter from the wire before a connector walks it, as
// PROTOCOL-2.md section 5 requires.
func filterFits(e connectv2.Expr, depth int, nodes *int) bool {
	*nodes += 1 + len(e.Values)
	if depth > 32 || *nodes > 10_000 {
		return false
	}
	for _, a := range e.Args {
		if !filterFits(a, depth+1, nodes) {
			return false
		}
	}

	return true
}
