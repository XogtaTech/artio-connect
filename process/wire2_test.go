// SPDX-License-Identifier: Apache-2.0

package process

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"runtime"
	"strconv"
	"strings"
	"testing"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/connectv2"
)

// nullFrame is a batch frame of rows rows in which every column of s is
// null: a bitmap of zero bits per column and no values. It is the smallest
// frame for its row count, and decodes to the most memory per wire byte.
func nullFrame(s connectv2.Schema, rows int) []byte {
	f := binary.AppendUvarint(nil, uint64(rows))
	f = binary.AppendUvarint(f, uint64(len(s.Columns)))
	for _, col := range s.Columns {
		f = append(f, kindCodes[col.Type.Kind], 1)
		f = append(f, make([]byte, (rows+7)/8)...)
	}

	return binary.AppendUvarint(f, 0)
}

func nullableTimestamps(n int) connectv2.Schema {
	s := connectv2.Schema{}
	for i := 0; i < n; i++ {
		s.Columns = append(s.Columns, connectv2.Column{Name: "t" + strconv.Itoa(i), Type: connectv2.TimestampTZ})
	}

	return s
}

// A frame well under the 64 MiB limit, of null bitmaps only, would decode
// to gigabytes (a null costs a bit on the wire and 25 bytes in memory). The
// decoder refuses it from the schema and the row count, before it
// allocates.
func TestDecodeRefusesAFrameThatWouldAmplify(t *testing.T) {
	s := nullableTimestamps(64)
	frame := nullFrame(s, maxBatchRows)
	if len(frame) > maxLine {
		t.Fatalf("the test frame is %d bytes, over the frame limit; it proves nothing", len(frame))
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := (&decoder{schema: s}).decode(frame)
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "would decode to") {
		t.Fatalf("a %d-byte frame of %d rows x %d nullable columns decoded (err %v)", len(frame), maxBatchRows, len(s.Columns), err)
	}
	t.Logf("%d-byte frame refused: %v", len(frame), err)
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 16<<20 {
		t.Errorf("refusing it allocated %d bytes", grew)
	}
}

// The same frame shape within the budget decodes: the bound refuses
// amplification, not ordinary sparse batches.
func TestDecodeAcceptsASparseFrameWithinTheBound(t *testing.T) {
	s := nullableTimestamps(64)
	b, err := (&decoder{schema: s, maxRows: defaultBatchRows}).decode(nullFrame(s, defaultBatchRows))
	if err != nil {
		t.Fatal(err)
	}
	if b.Rows != defaultBatchRows {
		t.Fatalf("%d rows", b.Rows)
	}
}

// A frame of more rows than the platform asked for (batch_rows) breaks the
// protocol and is refused.
func TestDecodeRefusesMoreRowsThanAskedFor(t *testing.T) {
	s := nullableTimestamps(1)
	_, err := (&decoder{schema: s, maxRows: defaultBatchRows}).decode(nullFrame(s, defaultBatchRows+1))
	if err == nil || !strings.Contains(err.Error(), "at most 8192 were asked for") {
		t.Fatalf("a frame of %d rows for batch_rows %d: %v", defaultBatchRows+1, defaultBatchRows, err)
	}
}

// A count that overflows a uvarint is named as such, not reported as a
// short frame.
func TestDecodeNamesAnOverflowingCount(t *testing.T) {
	s := nullableTimestamps(1)
	frame := bytes.Repeat([]byte{0xff}, 11)
	if _, err := (&decoder{schema: s}).decode(frame); !errors.Is(err, errLongVarint) {
		t.Fatalf("got %v", err)
	}
}

// A payload longer than a frame may carry is refused, never written with a
// length prefix that wrapped or that the platform would refuse.
func TestAppendFrameRefusesAnOverlongPayload(t *testing.T) {
	payload := make([]byte, maxLine+1)
	dst, err := appendFrame([]byte("kept"), frameBatch, payload)
	if !errors.Is(err, errFrameTooLong) {
		t.Fatalf("got %v", err)
	}
	if string(dst) != "kept" {
		t.Errorf("a refused frame changed dst to %d bytes", len(dst))
	}
	dst, err = appendFrame(nil, frameBatch, payload[:maxLine])
	if err != nil || len(dst) != frameHeader+maxLine || binary.BigEndian.Uint32(dst[1:5]) != maxLine {
		t.Fatalf("a payload of exactly the limit: %v", err)
	}
}

// A connector whose error message is longer than a frame still ends its
// stream with an error frame the platform reads, saying so.
func TestAnOverlongErrorIsReportedNotTruncated(t *testing.T) {
	huge := strings.Repeat("x", maxLine+1)
	reg := connectv2.Registration{Kind: "huge", Open: func(context.Context, connect.Config, connectv2.OpenRequest) (connectv2.Source, error) {
		return nil, errors.New(huge)
	}}
	var out bytes.Buffer
	if code := serveOpen2(context.Background(), reg, connect.Config{}, connectv2.OpenRequest{}, 1, &out, scrubber{}); code != exitError {
		t.Fatalf("exit %d", code)
	}
	b := out.Bytes()
	if len(b) < frameHeader || b[0] != frameError {
		t.Fatalf("not an error frame: %q", b[:min(len(b), 16)])
	}
	n := binary.BigEndian.Uint32(b[1:5])
	if int(n) != len(b)-frameHeader {
		t.Fatalf("the length prefix says %d and the payload is %d bytes", n, len(b)-frameHeader)
	}
	if msg := string(b[frameHeader:]); !strings.Contains(msg, "over the frame limit") {
		t.Errorf("message %.80q", msg)
	}
}
