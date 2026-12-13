// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package process

import (
	"context"
	"io"
	"testing"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/connectv2"
)

// An executable that predates protocol 2 is read over protocol 1 by a v2
// platform: no v2 side, and Lookup adapts it.
func TestV1OnlyExecutableHasNoV2Side(t *testing.T) {
	dir := t.TempDir()
	script(t, dir, "artio-connector-old", streamScript("old-kind",
		`printf '%s\n' '{"columns":["a"]}' '["x"]' '{"eof":true}'`))
	found, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].V2 != nil {
		t.Fatalf("Load found %+v", found)
	}
	reg := connectv2.FromV1(found[0].Registration)
	read, err := connectv2.Prepare(context.Background(), reg, connect.Config{Kind: "old-kind"}, connectv2.ReadRequest{})
	if err != nil {
		t.Fatal(err)
	}
	src, err := read.Open(context.Background(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	b, err := src.NextBatch(10)
	if err != nil || b.Rows != 1 || b.Columns[0].Strs[0] != "x" {
		t.Fatalf("got %+v, %v", b, err)
	}
	if _, err := src.NextBatch(10); err != io.EOF {
		t.Fatalf("the end was %v", err)
	}
}
