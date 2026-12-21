// SPDX-License-Identifier: Apache-2.0

package connectv2_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	connect "github.com/xogtatech/artio-connect"
	v2 "github.com/xogtatech/artio-connect/connectv2"
	"github.com/xogtatech/artio-connect/connectv2/memory"
)

// reporting is the memory connector with every plan reporting t.
func reporting(t *v2.Transport) v2.Registration {
	reg := memory.New("memory", map[string]memory.Table{"people": {Schema: peopleSchema}})
	plan := reg.Plan
	reg.Plan = func(ctx context.Context, cfg connect.Config, req v2.ReadRequest) (v2.Plan, error) {
		p, err := plan(ctx, cfg, req)
		p.Transport = t
		return p, err
	}

	return reg
}

// A transport a connector reports reaches the platform's Read with the
// settings that chose it; one it does not report reads as unreported,
// never as verified.
func TestPrepareCarriesTheReportedTransport(t *testing.T) {
	ctx := context.Background()
	cfg := connect.Config{Kind: "memory", Location: "people"}
	weak := &v2.Transport{
		Value:    v2.TransportTLSUnverified,
		Settings: []string{"options.tls_skip_verify"},
		Note:     "TLS to db.example:30015 without verifying the server's certificate",
	}
	r, err := v2.Prepare(ctx, reporting(weak), cfg, v2.ReadRequest{})
	if err != nil {
		t.Fatal(err)
	}
	got := r.Plan.ReportedTransport()
	if got.Value != v2.TransportTLSUnverified || len(got.Settings) != 1 ||
		got.Settings[0] != "options.tls_skip_verify" || got.Note != weak.Note || got.Verified() {
		t.Fatalf("the read's transport is %+v", got)
	}
	got.Settings[0] = "changed"
	if r.Plan.Transport.Settings[0] != "options.tls_skip_verify" {
		t.Fatal("ReportedTransport shares its settings with the plan")
	}

	r, err = v2.Prepare(ctx, reporting(&v2.Transport{Value: v2.TransportTLSVerified}), cfg, v2.ReadRequest{})
	if err != nil || !r.Plan.ReportedTransport().Verified() {
		t.Fatalf("a verified transport: %v, %+v", err, r.Plan.Transport)
	}

	for name, reg := range map[string]v2.Registration{
		"a plan without a transport": reporting(nil),
		"a connector without Plan":   func() v2.Registration { r := reporting(nil); r.Plan = nil; return r }(),
		"a v1 connector": v2.FromV1(connect.Registration{Kind: "memory", Open: func(context.Context, connect.Config) (connect.Source, error) {
			return nil, nil
		}}),
	} {
		r, err := v2.Prepare(ctx, reg, cfg, v2.ReadRequest{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := r.Plan.ReportedTransport(); got.Value != v2.TransportUnreported || got.Verified() {
			t.Errorf("%s: the transport reads as %+v, not unreported", name, got)
		}
	}
}

// CheckPlan holds a reported transport to its documentation, and Prepare
// with it.
func TestCheckPlanRefusesAMalformedTransport(t *testing.T) {
	cfg := connect.Config{Kind: "memory", Location: "people"}
	for _, c := range []struct {
		t    v2.Transport
		want string
	}{
		{v2.Transport{}, "no value"},
		{v2.Transport{Value: v2.TransportUnreported}, "the platform's name for none"},
		{v2.Transport{Value: "tls verified"}, "without spaces"},
		{v2.Transport{Value: v2.TransportPlaintext, Settings: []string{" "}}, "empty setting"},
	} {
		_, err := v2.Prepare(context.Background(), reporting(&c.t), cfg, v2.ReadRequest{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: Prepare said %v, not %q", c.t, err, c.want)
		}
	}
}

// The conformance suite passes a connector that reports its transport.
func TestReportingConnectorPassesConformance(t *testing.T) {
	reg := memory.New("memory", map[string]memory.Table{"people": {Schema: peopleSchema, Rows: peopleRows(t)}})
	plan := reg.Plan
	reg.Plan = func(ctx context.Context, cfg connect.Config, req v2.ReadRequest) (v2.Plan, error) {
		p, err := plan(ctx, cfg, req)
		p.Transport = &v2.Transport{Value: v2.TransportPlaintext, Settings: []string{"options.tls"}}
		return p, err
	}
	v2.Verify(t, reg, []v2.Fixture{{Name: "people", Config: connect.Config{Kind: "memory", Location: "people"},
		Schema: peopleSchema, Want: wantRows()}})
}

// On the wire the transport is an optional member: a plan from a connector
// built before it decodes with none, and one that has it round-trips.
func TestTransportOnTheWire(t *testing.T) {
	var old v2.Plan
	if err := json.Unmarshal([]byte(`{"splits":[{"id":"all"}],"applied":[]}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.Transport != nil || old.ReportedTransport().Value != v2.TransportUnreported {
		t.Fatalf("an old plan decodes with transport %+v", old.Transport)
	}
	b, err := json.Marshal(v2.Plan{Splits: []v2.Split{{ID: "all"}}, Applied: []bool{}})
	if err != nil || strings.Contains(string(b), "transport") {
		t.Fatalf("a plan without a transport encodes as %s (%v)", b, err)
	}
	b, err = json.Marshal(v2.Plan{Splits: []v2.Split{{ID: "all"}}, Applied: []bool{},
		Transport: &v2.Transport{Value: v2.TransportTLSVerifiedRevocationUnchecked, Settings: []string{"options.a", "options.b"}, Note: "n"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"transport":{"value":"tls-verified-revocation-unchecked","settings":["options.a","options.b"],"note":"n"}`) {
		t.Fatalf("the transport encodes as %s", b)
	}
}
