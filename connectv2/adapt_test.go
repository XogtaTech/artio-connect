// SPDX-License-Identifier: Apache-2.0

package connectv2_test

import (
	"context"
	"errors"
	"io"
	"testing"

	connect "github.com/xogtatech/artio-connect"
	v2 "github.com/xogtatech/artio-connect/connectv2"
)

// deafSource hands out one batch of rows and never looks at its context,
// so whatever stops a cancelled read is the adapter's doing.
type deafSource struct {
	schema v2.Schema
	rows   int
	done   bool
}

func (s *deafSource) Schema() v2.Schema { return s.schema }

func (s *deafSource) NextBatch(max int) (*v2.Batch, error) {
	if s.done {
		return nil, io.EOF
	}
	s.done = true
	b := v2.NewBatch(s.schema, s.rows)
	for i := 0; i < s.rows; i++ {
		if err := b.AppendRow(s.schema, []v2.Value{v2.StringValue("row")}); err != nil {
			return nil, err
		}
	}

	return b, nil
}

func (s *deafSource) Close() error { return nil }

// After the context is cancelled, ToV1 hands out no further rows, not even
// the ones it buffered from a batch read before the cancellation.
func TestToV1StopsBufferedRowsOnCancel(t *testing.T) {
	schema := v2.Schema{Columns: []v2.Column{{Name: "c", Type: v2.String}}}
	reg := v2.ToV1(v2.Registration{
		Kind:     "deaf",
		Describe: "a source that ignores its context",
		Open: func(context.Context, connect.Config, v2.OpenRequest) (v2.Source, error) {
			return &deafSource{schema: schema, rows: 3}, nil
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src, err := reg.Open(ctx, connect.Config{Kind: "deaf"})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, _, err := src.Next(); err != nil {
		t.Fatalf("the first row: %v", err)
	}
	cancel()
	for i := 0; i < 3; i++ {
		values, _, err := src.Next()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Next %d after cancel returned %q, %v; want context.Canceled", i, values, err)
		}
	}
}
