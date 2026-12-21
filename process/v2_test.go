// SPDX-License-Identifier: Apache-2.0

package process

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"os/exec"
	"strings"
	"testing"
	"time"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/connectv2"
)

// tableText is testdata/connector's v2 table, as v1 text.
var tableText = [][]*string{
	{s("1"), s("Ann"), s("1234.50"), s("12345678901234567890.123"), s("0.1"), s("1980-02-29"), s("2026-09-11T14:30:05+01:00"), s("2026-09-11T14:30:05.1234567"), s("14:30:05"), s("deadbeef"), s("true")},
	{s("2"), s(""), s("-0.99"), nil, s("NaN"), nil, s("2026-09-11T13:30:05Z"), nil, s("00:00:00"), s(""), s("false")},
	{s("3"), nil, nil, s("-0.001"), nil, s("1969-12-31"), nil, s("1900-01-01T00:00:00"), nil, nil, nil},
	{s("4"), s("line\nbreak \"quoted\""), s("0.00"), s("0.000"), s("-Infinity"), s("0001-01-01"), s("2025-01-01T00:00:00-05:30"), s("9999-12-31T23:59:59.999999999"), s("23:59:59.999999999"), s("00ff"), s("true")},
	{s("5"), s("Zoë"), s("99999999.99"), s("1.500"), s("1000000000000000000000"), s("9999-12-31"), s("2026-09-12T00:00:00.5+14:00"), s("2026-09-11T14:30:05"), s("12:00:00.5"), s("01"), s("false")},
}

var tableSchema = connectv2.Schema{Columns: []connectv2.Column{
	{Name: "id", Type: connectv2.Int64, NotNull: true},
	{Name: "name", Type: connectv2.String},
	{Name: "amount", Type: connectv2.Decimal(10, 2)},
	{Name: "big", Type: connectv2.Decimal(30, 3)},
	{Name: "score", Type: connectv2.Float64},
	{Name: "born", Type: connectv2.Date},
	{Name: "seen", Type: connectv2.TimestampTZ},
	{Name: "wall", Type: connectv2.Timestamp},
	{Name: "at", Type: connectv2.Time},
	{Name: "raw", Type: connectv2.Bytes},
	{Name: "ok", Type: connectv2.Bool},
}}

func tableRows() []connect.Row {
	out := make([]connect.Row, len(tableText))
	for i, r := range tableText {
		out[i] = connect.Row{Values: make([]string, len(r)), Present: make([]bool, len(r))}
		for c, v := range r {
			if v != nil {
				out[i].Values[c], out[i].Present[c] = *v, true
			}
		}
	}
	return out
}

func v2Fixtures(kind string, opts map[string]string) []connectv2.Fixture {
	return []connectv2.Fixture{
		{Name: "t", Config: connect.Config{Kind: kind, Location: "t", Options: opts}, Schema: tableSchema, Want: tableRows()},
		{Name: "empty", Config: connect.Config{Kind: kind, Location: "empty", Options: opts}, Schema: tableSchema},
	}
}

// A connector program that speaks protocol 2 passes the v2 suite through
// the platform side of protocol 2: typed values, pushdown, partitions and
// resume tokens all cross the process boundary intact.
func TestV2ExternalPassesConformance(t *testing.T) {
	registered(t)
	if !connectv2.Native("test-v2-memory") {
		t.Fatal("RegisterDir did not give a protocol 2 kind its v2 side")
	}
	for _, opts := range []map[string]string{
		{},
		{"splits": "3", "watermark": "id"},
		{"password": fixtureSecret},
	} {
		fs := v2Fixtures("test-v2-memory", opts)
		for i := range fs {
			fs[i].Config.Credential = secretCredential
		}
		connectv2.VerifyRegistration(t, "test-v2-memory", fs...)
	}
}

// A v1 platform — connect.Lookup, protocol 1 — reads the same program's
// v2 kind as v1 text rows, exactly the canonical forms.
func TestV1PlatformReadsV2KindOverProtocol1(t *testing.T) {
	registered(t)
	connect.VerifyRegistration(t, "test-v2-memory",
		connect.Fixture{Name: "t", Config: connect.Config{Kind: "test-v2-memory", Location: "t",
			Options: map[string]string{"splits": "2"}}, Want: tableRows()})
}

// A kind with no v2 side in a program that speaks protocol 2 stays on
// protocol 1; a v2 platform reads it through the v1 adapter.
func TestV2PlatformReadsV1KindThroughAdapter(t *testing.T) {
	registered(t)
	if connectv2.Native("test-good") {
		t.Fatal("a v1 kind was given a v2 side")
	}
	f := fixture("awkward", "test-good", "id,v,w", awkward, nil)
	want := f.Want
	connectv2.VerifyRegistration(t, "test-good", connectv2.Fixture{Name: "awkward", Config: f.Config, Want: want})
}

func TestDescribeStillSpeaksProtocol1(t *testing.T) {
	out, err := exec.Command(connectorPath, "describe").Output() // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- test only: runs the test connector it just built
	if err != nil {
		t.Fatal(err)
	}
	var reply struct {
		Protocol   int   `json:"protocol"`
		Protocols  []int `json:"protocols"`
		Connectors []struct {
			Kind string          `json:"kind"`
			V2   json.RawMessage `json:"v2"`
		} `json:"connectors"`
	}
	if err := json.Unmarshal(out, &reply); err != nil {
		t.Fatal(err)
	}
	if reply.Protocol != 1 {
		t.Errorf("describe says protocol %d; a v1 platform refuses anything but 1", reply.Protocol)
	}
	if len(reply.Protocols) != 2 || reply.Protocols[0] != 1 || reply.Protocols[1] != 2 {
		t.Errorf("protocols %v, want [1 2]", reply.Protocols)
	}
	for _, c := range reply.Connectors {
		native := strings.HasPrefix(c.Kind, "test-v2-")
		if native != (len(c.V2) > 0) {
			t.Errorf("kind %s: v2 entry %s", c.Kind, c.V2)
		}
	}
}

// What an executable can do wrong that the v2 suite cannot see in-process:
// die part way, corrupt a frame, log its credential. Each is a failed read,
// never a short one.
func TestV2BrokenExecutablesFailTheRead(t *testing.T) {
	registered(t)
	reg, err := connectv2.Lookup("test-v2-broken")
	if err != nil {
		t.Fatal(err)
	}
	for how, want := range map[string]string{
		"truncate": "ended without",
		"corrupt":  "is not protocol 2",
		"leak":     "wrote its credential to its log",
	} {
		t.Run(how, func(t *testing.T) {
			cfg := connect.Config{Kind: "test-v2-broken", Location: "t", Options: map[string]string{"how": how},
				Credential: secretCredential}
			read, err := connectv2.Prepare(context.Background(), reg, cfg, connectv2.ReadRequest{})
			if err != nil {
				t.Fatal(err)
			}
			src, err := read.Open(context.Background(), 0, nil)
			if err == nil {
				defer src.Close()
				for i := 0; i < 100 && err == nil; i++ {
					_, err = src.NextBatch(100)
				}
			}
			if err == nil || err == io.EOF || !strings.Contains(err.Error(), want) {
				t.Errorf("the read ended with %v; want an error saying %q", err, want)
			}
			if err != nil && strings.Contains(err.Error(), fixtureSecret) {
				t.Errorf("the error carries the credential: %v", err)
			}
			if again, _ := nextAgain(src); again == io.EOF {
				t.Error("after the failure the stream reported a clean end")
			}
		})
	}
}

// A transport a connector program reports on its plan crosses protocol 2
// to the platform's Read, with the setting that chose it; a program that
// reports none reads as unreported.
func TestV2TransportCrossesTheProcessBoundary(t *testing.T) {
	registered(t)
	ctx := context.Background()
	for _, c := range []struct {
		kind     string
		opts     map[string]string
		want     string
		settings string
	}{
		{"test-v2-tls", nil, connectv2.TransportTLSVerified, ""},
		{"test-v2-tls", map[string]string{"tls_skip_verify": "true"}, connectv2.TransportTLSUnverified, "options.tls_skip_verify"},
		{"test-v2-memory", nil, connectv2.TransportUnreported, ""},
	} {
		reg, err := connectv2.Lookup(c.kind)
		if err != nil {
			t.Fatal(err)
		}
		read, err := connectv2.Prepare(ctx, reg, connect.Config{Kind: c.kind, Location: "t", Options: c.opts}, connectv2.ReadRequest{})
		if err != nil {
			t.Fatalf("%s %v: %v", c.kind, c.opts, err)
		}
		got := read.Plan.ReportedTransport()
		if got.Value != c.want || strings.Join(got.Settings, ",") != c.settings {
			t.Errorf("%s %v: the read's transport is %+v; want %s chosen by %q", c.kind, c.opts, got, c.want, c.settings)
		}
	}
	connectv2.VerifyRegistration(t, "test-v2-tls", v2Fixtures("test-v2-tls", map[string]string{"tls_skip_verify": "true"})...)
}

func nextAgain(src connectv2.Source) (error, bool) {
	if src == nil {
		return nil, false
	}
	_, err := src.NextBatch(1)
	return err, true
}

func TestV2CancellationStopsTheProgram(t *testing.T) {
	registered(t)
	reg, _ := connectv2.Lookup("test-v2-synthetic")
	ctx, cancel := context.WithCancel(context.Background())
	src, err := reg.Open(ctx, connect.Config{Kind: "test-v2-synthetic", Options: map[string]string{"rows": "100000000"}},
		connectv2.OpenRequest{Split: connectv2.Split{ID: "all"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.NextBatch(10); err != nil {
		t.Fatal(err)
	}
	cancel()
	start := time.Now()
	_, err = src.NextBatch(10)
	if err == nil || err == io.EOF {
		t.Fatalf("after cancel: %v", err)
	}
	if err := src.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("stopping took %v", d)
	}
}

// Encoding and decoding agree on every kind, every null pattern and a
// resume token; and a frame cut anywhere, or with a byte changed, is an
// error and never a panic.
func TestBatchFrameRoundTrip(t *testing.T) {
	b := connectv2.NewBatch(tableSchema, 0)
	for i, r := range tableText {
		row := make([]connectv2.Value, len(r))
		for c, txt := range r {
			if txt != nil {
				v, err := connectv2.ParseText(*txt, tableSchema.Columns[c].Type)
				if err != nil {
					t.Fatalf("row %d col %d: %v", i, c, err)
				}
				row[c] = v
			}
		}
		if err := b.AppendRow(tableSchema, row); err != nil {
			t.Fatal(err)
		}
	}
	b.Resume = []byte("token-5")
	if err := connectv2.CheckBatch(tableSchema, b); err != nil {
		t.Fatal(err)
	}
	frame := encodeBatch(nil, tableSchema, b)
	d := decoder{schema: tableSchema}
	got, err := d.decode(append([]byte(nil), frame...))
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Resume) != "token-5" || got.Rows != b.Rows {
		t.Fatalf("rows %d token %q", got.Rows, got.Resume)
	}
	for i := 0; i < b.Rows; i++ {
		for c, col := range tableSchema.Columns {
			want, have := b.Value(col.Type, c, i), got.Value(col.Type, c, i)
			wt, _ := formatOrNull(want, col.Type)
			ht, _ := formatOrNull(have, col.Type)
			if wt != ht {
				t.Errorf("row %d column %s: %q became %q", i, col.Name, wt, ht)
			}
		}
	}
	if !math.IsNaN(got.Columns[4].Floats[1]) {
		t.Error("NaN did not survive")
	}
	if _, off := got.Columns[6].Times[3].Zone(); off != -(5*3600 + 30*60) {
		t.Errorf("the offset became %d", off)
	}
	for n := 0; n < len(frame); n++ {
		if _, err := (&decoder{schema: tableSchema}).decode(frame[:n]); err == nil {
			t.Errorf("a frame cut to %d of %d bytes decoded", n, len(frame))
		}
	}
	for n := 0; n < len(frame); n++ {
		bad := append([]byte(nil), frame...)
		bad[n] ^= 0xa5
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("a frame with byte %d changed panicked: %v", n, p)
				}
			}()
			_, _ = (&decoder{schema: tableSchema}).decode(bad)
		}()
	}
	if _, err := (&decoder{schema: tableSchema}).decode(append(frame, 0)); err == nil {
		t.Error("a frame with a byte after it decoded")
	}
}

func formatOrNull(v connectv2.Value, t connectv2.Type) (string, error) {
	if v.IsNull() {
		return "NULL", nil
	}
	return connectv2.FormatText(v, t)
}

// The consistency a read asks for and the snapshot its plan names cross
// protocol 2 both ways: describe carries the snapshot capability, plan the
// snapshot, and open reads at it.
func TestV2SnapshotCrossesTheProcessBoundary(t *testing.T) {
	registered(t)
	reg, err := connectv2.Lookup("test-v2-memory")
	if err != nil {
		t.Fatal(err)
	}
	if !reg.Capabilities.Snapshot {
		t.Fatal("describe did not carry the snapshot capability")
	}
	ctx := context.Background()
	cfg := connect.Config{Kind: "test-v2-memory", Location: "t", Options: map[string]string{"splits": "2"}}
	r, err := connectv2.Prepare(ctx, reg, cfg, connectv2.ReadRequest{Consistency: connectv2.ConsistencySnapshot})
	if err != nil {
		t.Fatal(err)
	}
	if r.Plan.Consistency != connectv2.ConsistencySnapshot || r.Plan.Snapshot != "v0" {
		t.Fatalf("plan is %q at %q, want a snapshot at v0", r.Plan.Consistency, r.Plan.Snapshot)
	}
	for i := range r.Plan.Splits {
		src, err := r.Open(ctx, i, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := src.NextBatch(10); err != nil {
			t.Fatal(err)
		}
		_ = src.Close()
	}
	// A snapshot the program never gave is refused by the program, not
	// read as the current state.
	if _, err := connectv2.Prepare(ctx, reg, cfg, connectv2.ReadRequest{
		Consistency: connectv2.ConsistencySnapshot, Snapshot: "v7"}); err == nil ||
		!strings.Contains(err.Error(), "no snapshot") {
		t.Errorf("a plan pinned to an unknown snapshot: %v", err)
	}
	r, err = connectv2.Prepare(ctx, reg, cfg, connectv2.ReadRequest{})
	if err != nil || r.Plan.Consistency != connectv2.ConsistencyBestEffort || r.Plan.Snapshot != "" {
		t.Errorf("a read that asks nothing: %v, %q %q", err, r.Plan.Consistency, r.Plan.Snapshot)
	}
}
