// SPDX-License-Identifier: Apache-2.0

package process

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/connectv2"
)

// Serve runs this program as a connector executable: it answers the platform
// for every kind registered in the program, then exits. Call it from main,
// after the connector's package has registered itself:
//
//	package main
//
//	import (
//		"github.com/xogtatech/artio-connect/process"
//
//		_ "example.com/yourorg/yourconnector" // registers "yourkind"
//	)
//
//	func main() { process.Serve() }
//
// The first argument says what the platform wants — describe, open, tables or
// keys — and the request arrives on stdin; PROTOCOL.md says exactly what
// each is. Serve turns SIGTERM (and Ctrl-C) into the cancellation of the
// context the connector was opened with, so a connector that honours its
// context, as the contract requires, stops when the platform stops it.
//
// Anything the connector writes to stderr is its log: the platform forwards
// it to its own and reads none of it. Stdout belongs to Serve, and a
// connector that writes to it corrupts the stream; the platform then fails
// the read.
//
// Serve does not return.
func Serve() {
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals...)
	code := serve(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// Exit statuses. The platform reads only zero and non-zero; the difference
// between 1 and 2 is for a person running the program by hand.
const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

// maxRequest bounds what Serve reads from stdin. A request is a kind, a
// location and some options; 16 MiB is far beyond any real one, and a bound
// means a platform bug cannot make a connector buffer without limit.
const maxRequest = 16 << 20

const usage = `This program is an Artio connector. A platform runs it; a person
normally does not. It speaks artio-connect process protocols 1 and 2:

  %[1]s describe    print the connectors this program has, as JSON
  %[1]s open        read the request on stdin, stream its rows (protocol 1:
                    JSON Lines; protocol 2: binary batch frames)
  %[1]s plan        protocol 2: read the request on stdin, print the read's plan
  %[1]s tables      read the request on stdin, print what the source holds
  %[1]s keys        read the request on stdin, print the tables' keys

Install it into the platform's connectors directory (on Artio,
$ARTIO_CONNECTORS_DIR, by default ~/.artio/connectors) under its own name.
`

func serve(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintf(stderr, usage, programName())
		return exitUsage
	}
	switch args[0] {
	case "describe":
		return serveDescribe(stdout, stderr)
	case "open", "tables", "keys", "plan":
	case "-h", "-help", "--help", "help":
		fmt.Fprintf(stderr, usage, programName())
		return exitOK
	default:
		fmt.Fprintf(stderr, "%s: %q is not a command of protocol 1 or 2\n\n", programName(), args[0])
		fmt.Fprintf(stderr, usage, programName())
		return exitUsage
	}

	req, reg, err := readRequest(stdin)
	if err != nil {
		writeFailure(stdout, err, scrubber{})
		return exitUsage
	}
	scrub := scrubber{}
	cfg := connect.Config{Kind: req.Kind, Location: req.Location, Options: req.Options}
	if req.Credential != nil {
		secret := *req.Credential
		scrub = newScrubber(secret)
		cfg.Credential = func(context.Context) (string, error) { return secret, nil }
	}
	if cfg.Options == nil {
		cfg.Options = map[string]string{}
	}

	if req.Protocol == Protocol2 && (args[0] == "open" || args[0] == "plan") {
		return serve2(ctx, args[0], req, cfg, stdout, scrub)
	}
	switch args[0] {
	case "plan":
		writeFailure(stdout, errors.New("plan is a command of protocol 2, and the request is protocol 1"), scrub)
		return exitUsage
	case "tables":
		if reg.Tables == nil {
			writeFailure(stdout, fmt.Errorf("the %s connector cannot list its tables", reg.Kind), scrub)
			return exitError
		}
		tables, err := reg.Tables(ctx, cfg, connect.TablesRequest{Schema: req.Request.Schema})
		if err != nil {
			writeFailure(stdout, err, scrub)
			return exitError
		}
		return writeReply(stdout, map[string]any{"tables": toWireTables(tables)})
	case "keys":
		if reg.Keys == nil {
			writeFailure(stdout, fmt.Errorf("the %s connector cannot describe keys", reg.Kind), scrub)
			return exitError
		}
		keys, err := reg.Keys(ctx, cfg, connect.KeysRequest{Schema: req.Request.Schema, Tables: req.Request.Tables})
		if err != nil {
			writeFailure(stdout, err, scrub)
			return exitError
		}
		return writeReply(stdout, map[string]any{"keys": toWireKeys(keys)})
	}

	return serveOpen(ctx, reg, cfg, stdout, scrub)
}

func programName() string {
	if len(os.Args) > 0 && os.Args[0] != "" {
		name := os.Args[0]
		if i := strings.LastIndexAny(name, `/\`); i >= 0 {
			name = name[i+1:]
		}
		return name
	}
	return "connector"
}

func serveDescribe(stdout, stderr io.Writer) int {
	regs := connect.Registered()
	if len(regs) == 0 {
		fmt.Fprintf(stderr, "%s: no connector registered itself; import the connector's package "+
			"in the program that calls process.Serve\n", programName())
		return exitError
	}
	entries := make([]describeEntry, len(regs))
	for i, r := range regs {
		entries[i] = describeEntry{Kind: r.Kind, Describe: r.Describe, Tables: r.Tables != nil, Keys: r.Keys != nil}
		// Only a kind with a v2 side of its own is offered over protocol 2.
		// A v1 kind stays on protocol 1, where its rows are flushed as they
		// come; the platform adapts it to v2 on its own side.
		if connectv2.Native(r.Kind) {
			r2, err := connectv2.Lookup(r.Kind)
			if err == nil {
				entries[i].V2 = &describeV2{Plan: r2.Plan != nil, Capabilities: r2.Capabilities}
			}
		}
	}
	version := Protocol

	return writeReply(stdout, describeReply{Protocol: &version, Protocols: []int{Protocol, Protocol2},
		Connectors: entries})
}

func readRequest(stdin io.Reader) (request, connect.Registration, error) {
	var req request
	body, err := io.ReadAll(io.LimitReader(stdin, maxRequest+1))
	if err != nil {
		return req, connect.Registration{}, fmt.Errorf("reading the request: %w", err)
	}
	if len(body) > maxRequest {
		return req, connect.Registration{}, fmt.Errorf("the request is over %d bytes", maxRequest)
	}
	// Not DisallowUnknownFields: a later v1 platform may send a field this
	// program predates, and the protocol says it is ignored.
	if err := json.Unmarshal(body, &req); err != nil {
		return req, connect.Registration{}, fmt.Errorf("the request is not protocol JSON: %w", err)
	}
	if req.Protocol != Protocol && req.Protocol != Protocol2 {
		return req, connect.Registration{}, fmt.Errorf("the platform speaks protocol %d; this "+
			"connector speaks %d and %d", req.Protocol, Protocol, Protocol2)
	}
	reg, err := connect.Lookup(req.Kind)
	if err != nil {
		return req, connect.Registration{}, err
	}

	return req, reg, nil
}

func writeReply(stdout io.Writer, v any) int {
	body, err := json.Marshal(v)
	if err != nil {
		writeFailure(stdout, err, scrubber{})
		return exitError
	}
	if _, err := stdout.Write(append(body, '\n')); err != nil {
		return exitError
	}

	return exitOK
}

// writeFailure writes the error line. The credential is removed from it
// here as well as by the platform: neither side trusts the other to have
// done it.
func writeFailure(stdout io.Writer, err error, scrub scrubber) {
	msg, _ := scrub.scrub(err.Error())
	if msg == "" {
		msg = "the connector failed without saying why"
	}
	body, _ := json.Marshal(map[string]string{"error": msg})
	_, _ = stdout.Write(append(body, '\n'))
}

// flushEvery is how long a row may wait in Serve's buffer. Rows are written
// through a large buffer, because a pipe write a row would cost more than
// encoding it; but a source that produces a row and then waits — a queue, a
// slow cursor — must not leave the row sitting there unseen.
const flushEvery = 50 * time.Millisecond

// lockedWriter is the stream's buffer, shared between the loop that writes
// rows and the ticker that flushes them.
type lockedWriter struct {
	mu    sync.Mutex
	w     *bufio.Writer
	dirty bool
}

func (l *lockedWriter) write(p []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err := l.w.Write(p)
	l.dirty = true

	return err
}

func (l *lockedWriter) flush() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dirty = false

	return l.w.Flush()
}

func (l *lockedWriter) flushIfDirty() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dirty {
		l.dirty = false
		_ = l.w.Flush()
	}
}

func serveOpen(ctx context.Context, reg connect.Registration, cfg connect.Config, stdout io.Writer, scrub scrubber) int {
	out := &lockedWriter{w: bufio.NewWriterSize(stdout, 256<<10)}
	fail := func(err error) int {
		_ = out.flush()
		writeFailure(stdout, err, scrub)
		return exitError
	}

	src, err := reg.Open(ctx, cfg)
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

	cols := append([]string(nil), src.Columns()...)
	head, err := json.Marshal(map[string][]string{"columns": nonNil(cols)})
	if err != nil {
		return fail(err)
	}
	if err := out.write(append(head, '\n')); err != nil {
		return exitError
	}
	// The columns go at once: the platform's Open is waiting for them.
	if err := out.flush(); err != nil {
		return exitError
	}

	done := make(chan struct{})
	ticker := time.NewTicker(flushEvery)
	var flusher sync.WaitGroup
	flusher.Add(1)
	go func() {
		defer flusher.Done()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				out.flushIfDirty()
			}
		}
	}()
	stopFlusher := func() {
		ticker.Stop()
		close(done)
		flusher.Wait()
	}

	var line []byte
	for row := 0; ; row++ {
		values, present, err := src.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			stopFlusher()
			if errors.Is(err, io.EOF) {
				err = fmt.Errorf("Next returned an error wrapping io.EOF rather than io.EOF itself: %w", err)
			}
			return fail(err)
		}
		if len(values) != len(cols) || len(present) != len(cols) {
			stopFlusher()
			return fail(fmt.Errorf("row %d has %d values and %d present flags for %d columns",
				row, len(values), len(present), len(cols)))
		}
		line, err = appendRow(line[:0], cols, values, present)
		if err != nil {
			stopFlusher()
			return fail(fmt.Errorf("row %d: %w", row, err))
		}
		if err := out.write(line); err != nil {
			// The platform has gone; there is nobody to tell.
			stopFlusher()
			return exitError
		}
	}
	stopFlusher()

	// The end is declared only once the source has let go of everything:
	// a Close that fails after the last row is a read that did not finish
	// cleanly, and the platform hears about it rather than an end.
	closed = true
	if err := src.Close(); err != nil {
		return fail(fmt.Errorf("closing after the last row: %w", err))
	}
	if err := out.write([]byte("{\"eof\":true}\n")); err != nil {
		return exitError
	}
	if err := out.flush(); err != nil {
		return exitError
	}

	return exitOK
}
