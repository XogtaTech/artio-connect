// SPDX-License-Identifier: Apache-2.0

package process

import (
	"context"
	"io"
	"os"
	"strconv"
	"testing"
	"time"

	connect "github.com/xogtatech/artio-connect"
)

// TestThroughput reads the synthetic connector through the protocol and the
// same source in-process, and reports rows per second for each. It asserts
// only a floor far below what any machine should manage, so that a change
// which makes the protocol path pathologically slow fails here; the numbers
// themselves are for reading.
//
//	ARTIO_PROCESS_ROWS=5000000 go test -run Throughput -v ./process
func TestThroughput(t *testing.T) {
	registered(t)
	n := 300_000
	if v := os.Getenv("ARTIO_PROCESS_ROWS"); v != "" {
		n, _ = strconv.Atoi(v)
	}
	reg, err := connect.Lookup("test-synthetic")
	if err != nil {
		t.Fatal(err)
	}
	cfg := connect.Config{Kind: "test-synthetic", Options: map[string]string{"rows": strconv.Itoa(n)}}

	external := drainCount(t, func() (connect.Source, error) { return reg.Open(context.Background(), cfg) }, n)
	inProcess := drainCount(t, func() (connect.Source, error) {
		return &syntheticSource{n: n, values: make([]string, 5), present: make([]bool, 5)}, nil
	}, n)
	t.Logf("%d rows: out of process %.0f rows/s, in process %.0f rows/s (%.1fx)",
		n, external, inProcess, inProcess/external)
	if external < 50_000 {
		t.Errorf("the protocol path read %.0f rows/s; something is pathologically slow", external)
	}
}

func drainCount(t *testing.T, open func() (connect.Source, error), want int) float64 {
	t.Helper()
	start := time.Now()
	src, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	got := 0
	for {
		_, _, err := src.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got++
	}
	if got != want {
		t.Fatalf("read %d rows, want %d", got, want)
	}

	return float64(got) / time.Since(start).Seconds()
}

// syntheticSource is testdata/connector's synthetic kind, in this process:
// the baseline the protocol's cost is measured against.
type syntheticSource struct {
	n, i    int
	values  []string
	present []bool
}

func (s *syntheticSource) Columns() []string {
	return []string{"id", "name", "amount", "created", "note"}
}

func (s *syntheticSource) Next() ([]string, []bool, error) {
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

func (s *syntheticSource) Close() error { return nil }
