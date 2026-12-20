// SPDX-License-Identifier: Apache-2.0

package process

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"
)

// grace is how long a connector has to stop after it is asked to — by the
// read's context being cancelled, or by Close — before it is killed. Long
// enough for a connector to tell its server it is going; short enough that a
// stopped run stops. A variable for the package's tests.
var grace = 5 * time.Second

// maxReply bounds what tables and keys may print, and maxLine one line of an
// open stream. Generous — a line is one row, and a row may carry a document —
// but bounded, so that a connector that never writes a newline cannot make
// the platform buffer without limit.
const (
	maxReply = 64 << 20
	maxLine  = 64 << 20
)

// beforeStart, when a test sets it, is called with the executable's path
// after the run's command has been made — after the verified executable was
// checked — and before it is started.
var beforeStart func(path string)

// child is one run of a connector executable.
type child struct {
	cmd    *exec.Cmd
	stdout *os.File // the read end of the connector's stdout
	logs   *logWriter
	dir    string // its working directory, removed once it has exited
	req    []byte // the request, which may hold the credential; zeroed once it has exited

	closeStdout sync.Once
	reaped      chan struct{} // closed once Wait has returned
	stopping    atomic.Bool   // it was asked to stop
	killed      atomic.Bool   // it did not stop within grace, and was killed
	waitErr     error

	// grace is the package's grace, read once when the child starts, so
	// that the goroutines which stop and reap it never read the package
	// variable a test may be changing.
	grace time.Duration
}

// start runs `<path> <verb>`, writes req to its stdin and closes it, and
// stops it when ctx is cancelled: terminate first, then a kill if it has not
// exited within grace.
//
// The environment is childEnv's, never the platform's own, and the working
// directory is an empty temporary one of its own. On Linux it runs in the
// sandbox the executable's plan describes (sandbox_linux.go), and an
// executable whose signature was verified is checked again before every run. The request — which may
// carry the credential — goes on stdin only: argv is readable by every user
// of the machine through ps, and a process's environment by anyone who can
// read /proc/<pid>/environ or ask for a crash dump.
func start(ctx context.Context, x *executable, verb, logName string, req []byte, scrub scrubber) (*child, error) {
	dir, err := os.MkdirTemp("", "artio-connector-")
	if err != nil {
		return nil, err
	}
	cmd, started, err := x.command(verb, dir, platformEnv())
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	defer started()
	r, w, err := os.Pipe()
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	c := &child{stdout: r, dir: dir, req: req, reaped: make(chan struct{}), grace: grace,
		logs: newLogWriter("connector "+logName+": ", scrub)}
	c.cmd = cmd
	c.cmd.Dir = dir
	c.cmd.Stdin = bytes.NewReader(req)
	c.cmd.Stdout = w
	c.cmd.Stderr = c.logs
	// A grandchild the connector started could hold its stderr open after
	// it exits; without this, Wait would wait for the grandchild too.
	c.cmd.WaitDelay = c.grace
	if beforeStart != nil {
		beforeStart(x.path)
	}
	if err := c.cmd.Start(); err != nil {
		_ = r.Close()
		_ = w.Close()
		_ = os.RemoveAll(dir)
		return nil, err
	}
	_ = w.Close() // the connector holds the only write end now

	go c.watch(ctx)

	return c, nil
}

// watch stops the connector when ctx is cancelled.
func (c *child) watch(ctx context.Context) {
	select {
	case <-ctx.Done():
		c.stop()
	case <-c.reaped:
	}
}

// stop asks the connector to stop, and kills it if it has not within grace.
// Safe to call more than once and from any goroutine.
func (c *child) stop() {
	if c.stopping.Swap(true) {
		return
	}
	_ = terminate(c.cmd.Process)
	go func() {
		t := time.NewTimer(c.grace)
		defer t.Stop()
		select {
		case <-t.C:
			c.kill()
		case <-c.reaped:
		}
	}()
}

// kill ends the connector now, and closes the platform's end of its stdout so
// that a read blocked on it returns even if something else holds the pipe.
func (c *child) kill() {
	select {
	case <-c.reaped:
		return
	default:
	}
	if c.cmd.Process.Kill() == nil {
		c.killed.Store(true)
	}
	c.closeOut()
}

func (c *child) closeOut() { c.closeStdout.Do(func() { _ = c.stdout.Close() }) }

// reap waits for the connector to exit, discarding whatever it still
// writes, and reports how many bytes that was. A connector that does not exit
// within grace of being reaped is killed: reap is called when the stream is
// over, so nothing it does now can be legitimate work.
func (c *child) reap() (extra int64) {
	t := time.AfterFunc(c.grace, c.kill)
	extra, _ = io.Copy(io.Discard, c.stdout)
	c.waitErr = c.cmd.Wait()
	t.Stop()
	close(c.reaped)
	c.closeOut()
	// Best effort: the bytes the credential was sent in do not outlive the
	// run. (The string it came from is the platform's, and Go cannot wipe
	// a string.)
	clear(c.req)
	c.logs.flush()
	_ = os.RemoveAll(c.dir)

	return extra
}

// exitProblem describes how the connector exited, or "" for a clean exit
// that nobody asked for.
func (c *child) exitProblem() string {
	if c.killed.Load() {
		return fmt.Sprintf("did not stop within %v of being asked to, and was killed", c.grace)
	}
	if c.waitErr == nil {
		return ""
	}
	var exit *exec.ExitError
	if errors.As(c.waitErr, &exit) {
		return "exited with " + exit.ProcessState.String() // "exit status 3", "signal: killed"
	}

	return c.waitErr.Error()
}

// leakNote is what an error says when the connector's log carried the
// credential.
const leakNote = "the connector wrote its credential to its log (removed before it was " +
	"forwarded); a connector must never log its credential, so its output is refused"

// runOnce runs a verb that answers with one JSON value — describe, tables,
// keys — and returns what it printed once it has exited cleanly.
//
// A non-zero exit is an error even when the output parses, and a zero exit is
// not enough when the output carries an error: the protocol asks for both,
// and a platform that trusted either alone would take a crash part way
// through printing for an answer.
func runOnce(ctx context.Context, x *executable, verb, logName string, req []byte, scrub scrubber) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, err := start(ctx, x, verb, logName, req, scrub)
	if err != nil {
		return nil, err
	}
	out, readErr := io.ReadAll(io.LimitReader(c.stdout, maxReply+1))
	c.reap()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w (%s)", err, orDefault(c.exitProblem(), "stopped"))
	}
	if readErr != nil && !c.killed.Load() {
		return nil, readErr
	}
	if len(out) > maxReply {
		return nil, fmt.Errorf("printed more than %d bytes", maxReply)
	}
	if msg := errorLine(out); msg != "" {
		clean, found := scrub.scrub(msg)
		if found || c.logs.leaked.Load() {
			clean += "; " + leakNote
		}
		return nil, errors.New(clean)
	}
	if c.logs.leaked.Load() {
		return nil, errors.New(leakNote)
	}
	if problem := c.exitProblem(); problem != "" {
		return nil, fmt.Errorf("%s without reporting an error (its log above may say why)", problem)
	}

	return out, nil
}

// errorLine returns the message of an {"error": ...} reply, if out is one.
func errorLine(out []byte) string {
	var v struct {
		Error *string `json:"error"`
	}
	if json.Unmarshal(bytes.TrimSpace(out), &v) != nil || v.Error == nil {
		return ""
	}
	if *v.Error == "" {
		return "the connector reported an error with no message"
	}

	return *v.Error
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}

	return s
}
