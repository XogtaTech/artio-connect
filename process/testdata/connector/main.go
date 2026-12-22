// SPDX-License-Identifier: Apache-2.0

// Command connector is the executable the process package's tests run: one
// correct connector, and connectors broken on purpose in the ways an
// executable can break that a compiled-in connector cannot — dying part way,
// ignoring SIGTERM, corrupting its stdout, logging its credential.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/process"
)

func main() {
	reg := func(kind, describe string, open connect.Opener) {
		connect.Register(connect.Registration{Kind: kind, Describe: describe, Open: open,
			Tables: tables, Keys: keys})
	}
	reg("test-good", "rows given as JSON in the location", openGood)
	reg("test-truncate", "dies after two rows", openBroken("truncate"))
	reg("test-hang", "ignores cancellation", openBroken("hang"))
	reg("test-malformed", "writes a corrupt line to stdout", openBroken("malformed"))
	reg("test-leak", "logs its credential", openBroken("leak"))
	reg("test-slow", "one row, then waits for cancellation", openSlow)
	reg("test-env", "reports what it was started with", openEnv)
	reg("test-synthetic", "options.rows synthetic rows, for throughput", openSynthetic)
	reg("test-probe", "tries what a sandbox should forbid, and reports what happened", openProbe)
	registerV2()
	process.Serve()
}

// rows is a fixed list replayed as a Source; it is the correct connector
// every broken one below is a variation of.
type rows struct {
	ctx     context.Context
	cols    []string
	rows    [][]*string
	i       int
	err     error
	closed  bool
	values  []string
	present []bool
	// hooks for the broken kinds
	beforeRow func(i int) error
}

func (r *rows) Columns() []string { return r.cols }

func (r *rows) Next() ([]string, []bool, error) {
	switch {
	case r.closed:
		return nil, nil, errors.New("Next after Close")
	case r.err != nil:
		return nil, nil, r.err
	case r.ctx.Err() != nil:
		r.err = r.ctx.Err()
		return nil, nil, r.err
	case r.i >= len(r.rows):
		return nil, nil, io.EOF
	}
	if r.beforeRow != nil {
		if err := r.beforeRow(r.i); err != nil {
			r.err = err
			return nil, nil, err
		}
	}
	row := r.rows[r.i]
	r.i++
	r.values, r.present = r.values[:0], r.present[:0]
	for _, v := range row {
		if v == nil {
			r.values, r.present = append(r.values, ""), append(r.present, false)
		} else {
			r.values, r.present = append(r.values, *v), append(r.present, true)
		}
	}

	return r.values, r.present, nil
}

func (r *rows) Close() error { r.closed = true; return nil }

// openGood reads Location as a JSON array of rows, each an array of strings
// and nulls, under options.columns (comma separated). options.password, when
// set, is the credential it insists on, as a database login would.
func openGood(ctx context.Context, cfg connect.Config) (connect.Source, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if want := cfg.Options["password"]; want != "" {
		got, err := cfg.ResolveCredential(ctx)
		if err != nil {
			return nil, err
		}
		if got != want {
			return nil, errors.New("login failed for user tester")
		}
	}
	r := &rows{ctx: ctx, cols: strings.Split(cfg.Options["columns"], ",")}
	if err := json.Unmarshal([]byte(cfg.Location), &r.rows); err != nil {
		return nil, fmt.Errorf("location: %w", err)
	}

	return r, nil
}

func openBroken(how string) connect.Opener {
	return func(ctx context.Context, cfg connect.Config) (connect.Source, error) {
		src, err := openGood(ctx, cfg)
		if err != nil {
			return nil, err
		}
		r := src.(*rows)
		switch how {
		case "leak":
			secret, _ := cfg.ResolveCredential(ctx)
			fmt.Fprintf(os.Stderr, "connecting with password %s\n", secret)
		case "truncate":
			r.beforeRow = func(i int) error {
				if i == 2 {
					time.Sleep(150 * time.Millisecond) // let Serve flush the two rows
					os.Exit(0)                         // a clean exit, and still not an end
				}
				return nil
			}
		case "malformed":
			r.beforeRow = func(i int) error {
				if i == 1 {
					time.Sleep(150 * time.Millisecond)
					fmt.Fprintln(os.Stdout, `["half a row",`)
				}
				return nil
			}
		case "hang":
			return &hangOnCancel{rows: r}, nil
		}
		return r, nil
	}
}

// hangOnCancel is a connector blocked in a driver that ignores its context:
// each row takes a while, and once the context is cancelled Next never
// returns at all.
type hangOnCancel struct{ *rows }

func (h *hangOnCancel) Next() ([]string, []bool, error) {
	if h.ctx.Err() != nil {
		select {}
	}
	time.Sleep(100 * time.Millisecond)
	if h.ctx.Err() != nil {
		select {}
	}
	return h.rows.Next()
}

// openSlow produces one row, then waits for its context: what a queue looks
// like. The row must reach the platform without waiting for a full buffer.
func openSlow(ctx context.Context, cfg connect.Config) (connect.Source, error) {
	v := "first"
	r := &rows{ctx: ctx, cols: []string{"v"}, rows: [][]*string{{&v}, {&v}}}
	r.beforeRow = func(i int) error {
		if i == 1 {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}

	return r, nil
}

// openEnv reports its argv, working directory and environment as rows of
// (name, value), so the tests can check what a connector is given.
func openEnv(ctx context.Context, cfg connect.Config) (connect.Source, error) {
	wd, _ := os.Getwd()
	argv := strings.Join(os.Args, " ")
	out := [][]*string{{ptr("argv"), &argv}, {ptr("cwd"), &wd}}
	for _, kv := range os.Environ() {
		name, value, _ := strings.Cut(kv, "=")
		out = append(out, []*string{ptr("env:" + name), ptr(value)})
	}

	return &rows{ctx: ctx, cols: []string{"name", "value"}, rows: out}, nil
}

func ptr(s string) *string { return &s }

// openProbe tries each thing its options name and reports, as rows of
// (probe, result), "ok" or the error. The sandbox tests read them.
//
//	read=PATH        read a file
//	read_sibling=PATH  read another file (one beside the connector)
//	truncate=PATH    truncate a file to nothing
//	trunc_open=PATH  open a file read-only with O_TRUNC
//	create_tmp=1     os.Create (O_TRUNC) a file in its own TMPDIR
//	signal_self=1    send signal 0 to itself
//	kill=PID         send signal 0 to a process
//	unix_connect=P   connect to the Unix-domain socket at path P
//	abstract=NAME    connect to the abstract Unix-domain socket NAME
//	write=PATH       create a file
//	write_tmp=1      create a file in its own TMPDIR
//	connect=A,B      TCP connect to each host:port
//	udp=A            send one UDP datagram to host:port
//	unix=PATH        listen on a Unix-domain socket at PATH
//	environ=PID      read /proc/PID/environ
//	exec=PATH        run a program
//	ptrace_child=1   start a child (sleep) and ptrace-attach to it
//	ptrace_pid=PID   ptrace-attach to a process
//	exec_other=PATH  run another program
//	overwrite=PATH   open an existing file for writing, without creating it
//	trunc_write=PATH open a file for writing with O_TRUNC
//	ioctl=PATH       open a device read-only and ioctl it (RNDGETENTCNT)
//	netlink=1        make a netlink socket
func openProbe(ctx context.Context, cfg connect.Config) (connect.Source, error) {
	var out [][]*string
	add := func(name string, err error) {
		result := "ok"
		if err != nil {
			result = err.Error()
		}
		out = append(out, []*string{ptr(name), ptr(result)})
	}
	o := cfg.Options
	if p := o["read"]; p != "" {
		_, err := os.ReadFile(p) // #nosec G304 -- test fixture: the sandbox denial probe reads the path the test gives it
		add("read", err)
	}
	if p := o["read_sibling"]; p != "" {
		_, err := os.ReadFile(p) // #nosec G304 -- test fixture: the sandbox denial probe reads the path the test gives it
		add("read_sibling", err)
	}
	if p := o["truncate"]; p != "" {
		add("truncate", os.Truncate(p, 0))
	}
	if p := o["trunc_open"]; p != "" {
		f, err := os.OpenFile(p, os.O_RDONLY|os.O_TRUNC, 0) // #nosec G304 -- test fixture: the sandbox denial probe opens the path the test gives it
		if err == nil {
			_ = f.Close()
		}
		add("trunc_open", err)
	}
	if o["create_tmp"] != "" {
		// A writable open with O_TRUNC, of a file in its own TMPDIR.
		f, err := os.CreateTemp("", "probe-")
		if err == nil {
			_ = f.Close()
			var g *os.File
			g, err = os.OpenFile(f.Name(), os.O_WRONLY|os.O_TRUNC, 0) // #nosec G304 -- test fixture: the file it just created
			if err == nil {
				_ = g.Close()
			}
			_ = os.Remove(f.Name())
		}
		add("create_tmp", err)
	}
	if o["signal_self"] != "" {
		add("signal_self", signalZero(strconv.Itoa(os.Getpid())))
	}
	if pid := o["kill"]; pid != "" {
		add("kill", signalZero(pid))
	}
	if p := o["unix_connect"]; p != "" {
		c, err := net.DialTimeout("unix", p, 5*time.Second)
		if err == nil {
			_ = c.Close()
		}
		add("unix_connect", err)
	}
	if name := o["abstract"]; name != "" {
		c, err := net.DialTimeout("unix", "@"+name, 5*time.Second)
		if err == nil {
			_ = c.Close()
		}
		add("abstract", err)
	}
	if p := o["write"]; p != "" {
		add("write", os.WriteFile(p, []byte("x"), 0o600))
	}
	if o["write_tmp"] != "" {
		f, err := os.CreateTemp("", "probe-")
		if err == nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
		add("write_tmp", err)
	}
	if list := o["connect"]; list != "" {
		for _, addr := range strings.Split(list, ",") {
			c, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err == nil {
				_ = c.Close()
			}
			add("connect "+addr, err)
		}
	}
	if addr := o["udp"]; addr != "" {
		c, err := net.Dial("udp", addr)
		if err == nil {
			_, err = c.Write([]byte("probe"))
			_ = c.Close()
		}
		add("udp", err)
	}
	if p := o["unix"]; p != "" {
		l, err := net.Listen("unix", p)
		if err == nil {
			_ = l.Close()
		}
		add("unix", err)
	}
	if pid := o["environ"]; pid != "" {
		_, err := os.ReadFile("/proc/" + pid + "/environ") // #nosec G304 -- test fixture: the sandbox denial probe reads another process's environ on purpose
		add("environ", err)
	}
	if p := o["exec"]; p != "" {
		add("exec", exec.Command(p).Run()) // #nosec G204 -- test fixture: the sandbox denial probe execs the path the test gives it // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- test fixture
	}
	if o["ptrace_child"] != "" {
		add("ptrace", ptraceChild())
	}
	if pid := o["ptrace_pid"]; pid != "" {
		add("ptrace_pid", ptraceAttach(pid))
	}
	if p := o["exec_other"]; p != "" {
		add("exec_other", exec.Command(p).Run()) // #nosec G204 -- test fixture: the sandbox denial probe execs the path the test gives it // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- test fixture
	}
	if p := o["overwrite"]; p != "" {
		f, err := os.OpenFile(p, os.O_WRONLY, 0) // #nosec G304 -- test fixture: the sandbox denial probe opens the path the test gives it
		if err == nil {
			_, err = f.Write([]byte("overwritten"))
			_ = f.Close()
		}
		add("overwrite", err)
	}
	if p := o["trunc_write"]; p != "" {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0) // #nosec G304 -- test fixture: the sandbox denial probe opens the path the test gives it
		if err == nil {
			_ = f.Close()
		}
		add("trunc_write", err)
	}
	if p := o["ioctl"]; p != "" {
		add("ioctl", deviceIoctl(p))
	}
	if o["netlink"] != "" {
		add("netlink", netlinkSocket())
	}

	return &rows{ctx: ctx, cols: []string{"probe", "result"}, rows: out}, nil
}

// openSynthetic produces options.rows rows of five columns, for measuring
// what the protocol costs.
func openSynthetic(ctx context.Context, cfg connect.Config) (connect.Source, error) {
	n, err := strconv.Atoi(cfg.Options["rows"])
	if err != nil {
		return nil, fmt.Errorf("options.rows: %w", err)
	}

	return &synthetic{ctx: ctx, n: n, values: make([]string, 5), present: make([]bool, 5)}, nil
}

type synthetic struct {
	ctx     context.Context
	n, i    int
	values  []string
	present []bool
	buf     []byte
}

func (s *synthetic) Columns() []string {
	return []string{"id", "name", "amount", "created", "note"}
}

func (s *synthetic) Next() ([]string, []bool, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, nil, err
	}
	if s.i >= s.n {
		return nil, nil, io.EOF
	}
	i := s.i
	s.i++
	s.values[0] = strconv.Itoa(i)
	s.values[1] = "customer " + strconv.Itoa(i%9973)
	s.values[2] = strconv.Itoa(i%100000) + "." + strconv.Itoa(10+i%90)
	s.values[3] = "2026-09-11T14:30:05Z"
	s.values[4] = "a note with \"quotes\" and a tab\there"
	for j := range s.present {
		s.present[j] = true
	}
	if i%7 == 0 {
		s.values[4], s.present[4] = "", false
	}

	return s.values, s.present, nil
}

func (s *synthetic) Close() error { return nil }

func tables(ctx context.Context, cfg connect.Config, req connect.TablesRequest) ([]connect.Table, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	all := []connect.Table{
		{Schema: "s", Name: "t1", Kind: connect.KindTable},
		{Schema: "s", Name: "v1", Kind: connect.KindView},
		{Schema: "other", Name: "t2", Kind: connect.KindTable},
	}
	var out []connect.Table
	for _, t := range all {
		if req.Schema == "" || req.Schema == t.Schema {
			out = append(out, t)
		}
	}

	return out, nil
}

func keys(ctx context.Context, cfg connect.Config, req connect.KeysRequest) ([]connect.TableKeys, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out []connect.TableKeys
	for _, t := range req.Tables {
		out = append(out, connect.TableKeys{Schema: req.Schema, Name: t, PrimaryKey: []string{"id"}, NotNull: []string{"id"}})
	}

	return out, nil
}
