// SPDX-License-Identifier: Apache-2.0

package process

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"
	"unsafe"

	"github.com/xogtatech/artio-connect/connectv2"
)

// Protocol2 is the version of the process protocol that carries the v2
// contract: typed columnar batches in length-prefixed binary frames.
// PROTOCOL-2.md describes it. An executable built with this package speaks
// both versions; a platform uses 2 only with an executable whose describe
// offers it, for a kind that has a v2 entry.
const Protocol2 = 2

// The members protocol 2 adds to the messages of protocol 1. A v1 platform
// and a v1 executable ignore every one of them (PROTOCOL.md section 9).

type describeV2 struct {
	Plan         bool                   `json:"plan"`
	Capabilities connectv2.Capabilities `json:"capabilities"`
}

// The frames of a protocol 2 open stream. Each is one type byte, a 4-byte
// big-endian payload length, and the payload.
const (
	frameSchema = 'S' // JSON {"schema": {...}}: first, exactly once
	frameBatch  = 'B' // one batch, binary (encodeBatch)
	frameEnd    = 'Z' // the end; empty payload
	frameError  = 'E' // the failure; the payload is the message, UTF-8
)

const frameHeader = 5

// errFrameTooLong is appendFrame's refusal of a payload over maxLine, which
// the platform would refuse to read. The 4-byte length prefix could carry up
// to 4 GiB; a longer payload's length would wrap, and the frame would be
// misread rather than refused.
var errFrameTooLong = fmt.Errorf("a frame payload is over the %d-byte frame limit", maxLine)

// appendFrame appends one frame, or refuses a payload longer than the
// platform reads (maxLine), so a length prefix is never written that does
// not match the payload.
func appendFrame(dst []byte, typ byte, payload []byte) ([]byte, error) {
	if len(payload) > maxLine {
		return dst, fmt.Errorf("%w (%d bytes)", errFrameTooLong, len(payload))
	}
	dst = append(dst, typ, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(dst[len(dst)-4:], uint32(len(payload))) // #nosec G115 -- len(payload) is at most maxLine (64 MiB), checked above

	return append(dst, payload...), nil
}

// maxDecoded bounds the memory one decoded batch frame may take: 8 times
// the frame limit. A null costs one bit on the wire and a Valid entry and a
// zero value in memory (up to 25 bytes), so without a bound a 64 MiB frame
// of null bitmaps would decode to many gigabytes.
const maxDecoded = 8 * maxLine

// decodedSize is the most memory a batch of rows rows of schema s takes
// decoded: per row and column a Valid entry and the column's value slot,
// plus one copy of the payload, which string values are cut from. It is
// computed from the schema and the row count alone, before anything is
// allocated, and the encoding side holds itself to the same figure.
func decodedSize(s connectv2.Schema, rows, payload int) uint64 {
	var perRow uint64
	for _, col := range s.Columns {
		perRow++ // Valid
		switch slotOf(col.Type) {
		case slotBool:
			perRow++
		case slotInt, slotFloat:
			perRow += 8
		case slotText:
			perRow += uint64(unsafe.Sizeof(""))
		case slotBytes:
			perRow += uint64(unsafe.Sizeof([]byte(nil)))
		default:
			perRow += uint64(unsafe.Sizeof(time.Time{}))
		}
	}

	return uint64(rows)*perRow + uint64(payload) // #nosec G115 -- rows and payload are non-negative
}

// Kind codes in a batch frame: a check that both sides agree on the schema.
var kindCodes = map[connectv2.Kind]byte{
	connectv2.KindBool: 1, connectv2.KindInt64: 2, connectv2.KindFloat64: 3, connectv2.KindDecimal: 4,
	connectv2.KindString: 5, connectv2.KindBytes: 6, connectv2.KindDate: 7, connectv2.KindTime: 8,
	connectv2.KindTimestamp: 9, connectv2.KindTimestampTZ: 10,
}

// slot is how a type's values are laid out in a frame and which Vector
// slice holds them.
type slot int

const (
	slotBool   slot = iota // one byte, 0 or 1
	slotInt                // 8 bytes, little-endian two's complement
	slotFloat              // 8 bytes, little-endian IEEE 754 bits
	slotText               // uvarint length, then UTF-8 bytes
	slotBytes              // uvarint length, then the bytes
	slotTime               // 8 bytes seconds since 1970 UTC, 4 bytes nanoseconds, both little-endian
	slotTimeTZ             // slotTime, then 4 bytes offset east of UTC in seconds, little-endian signed
)

func slotOf(t connectv2.Type) slot {
	switch t.Kind {
	case connectv2.KindBool:
		return slotBool
	case connectv2.KindInt64, connectv2.KindDate, connectv2.KindTime:
		return slotInt
	case connectv2.KindDecimal:
		if t.Unscaled() {
			return slotInt
		}
		return slotText
	case connectv2.KindFloat64:
		return slotFloat
	case connectv2.KindString:
		return slotText
	case connectv2.KindBytes:
		return slotBytes
	case connectv2.KindTimestamp:
		return slotTime
	}

	return slotTimeTZ
}

// encodeBatch appends b's binary form to dst. b must already have passed
// connectv2.CheckBatch against s.
//
//	uvarint rows, uvarint columns
//	per column: kind code; 0, or 1 and a bitmap of ceil(rows/8) bytes with
//	  bit i%8 of byte i/8 set when row i is not null; then the value of each
//	  non-null row, laid out by its slot
//	uvarint resume-token length, then the token (0: none)
func encodeBatch(dst []byte, s connectv2.Schema, b *connectv2.Batch) []byte {
	dst = binary.AppendUvarint(dst, uint64(b.Rows)) // #nosec G115 -- b.Rows is non-negative (CheckBatch)
	dst = binary.AppendUvarint(dst, uint64(len(s.Columns)))
	var u8 [8]byte
	for c, col := range s.Columns {
		v := &b.Columns[c]
		dst = append(dst, kindCodes[col.Type.Kind])
		nulls := false
		for _, ok := range v.Valid {
			if !ok {
				nulls = true
				break
			}
		}
		if nulls {
			dst = append(dst, 1)
			start := len(dst)
			dst = append(dst, make([]byte, (b.Rows+7)/8)...)
			for i, ok := range v.Valid {
				if ok {
					dst[start+i/8] |= 1 << (i % 8)
				}
			}
		} else {
			dst = append(dst, 0)
		}
		for i := 0; i < b.Rows; i++ {
			if nulls && !v.Valid[i] {
				continue
			}
			switch slotOf(col.Type) {
			case slotBool:
				if v.Bools[i] {
					dst = append(dst, 1)
				} else {
					dst = append(dst, 0)
				}
			case slotInt:
				dst = binary.LittleEndian.AppendUint64(dst, uint64(v.Ints[i])) // #nosec G115 -- the int64's two's-complement bits are its wire form
			case slotFloat:
				dst = binary.LittleEndian.AppendUint64(dst, math.Float64bits(v.Floats[i]))
			case slotText:
				dst = binary.AppendUvarint(dst, uint64(len(v.Strs[i])))
				dst = append(dst, v.Strs[i]...)
			case slotBytes:
				dst = binary.AppendUvarint(dst, uint64(len(v.Bytes[i])))
				dst = append(dst, v.Bytes[i]...)
			case slotTime, slotTimeTZ:
				t := v.Times[i]
				binary.LittleEndian.PutUint64(u8[:], uint64(t.Unix())) // #nosec G115 -- the Unix seconds' two's-complement bits are their wire form
				dst = append(dst, u8[:]...)
				dst = binary.LittleEndian.AppendUint32(dst, uint32(t.Nanosecond())) // #nosec G115 -- Nanosecond is in [0, 1e9)
				if col.Type.Kind == connectv2.KindTimestampTZ {
					_, off := t.Zone()
					dst = binary.LittleEndian.AppendUint32(dst, uint32(int32(off))) // #nosec G115 -- CheckBatch, which encodeBatch requires, refuses an offset of a day or more, so it fits an int32; its bits are the wire form
				}
			}
		}
	}
	dst = binary.AppendUvarint(dst, uint64(len(b.Resume)))

	return append(dst, b.Resume...)
}

// decoder reads batch frames into one reused Batch.
type decoder struct {
	schema connectv2.Schema
	batch  *connectv2.Batch
	// maxRows is the batch_rows the platform asked for: a frame of more
	// rows breaks the protocol. 0 means the protocol's ceiling,
	// maxBatchRows.
	maxRows int
}

var (
	errShortFrame = errors.New("the batch frame ends part way through a value")
	errLongVarint = errors.New("the batch frame holds a length or count that overflows 64 bits")
)

// decode parses one batch frame's payload. Strings are substrings of one
// copy of the payload and bytes are slices of data itself, so the batch is
// valid until data is reused — the next frame — which is exactly a Batch's
// lifetime. Everything is checked: the shape against the schema here, and
// every value by connectv2.CheckBatch, because the other end is a program
// the platform did not write.
func (d *decoder) decode(data []byte) (*connectv2.Batch, error) {
	p := 0
	uv := func() (uint64, error) {
		n, k := binary.Uvarint(data[p:])
		if k < 0 {
			return 0, errLongVarint
		}
		if k == 0 {
			return 0, errShortFrame
		}
		p += k
		return n, nil
	}
	take := func(n uint64) ([]byte, error) {
		if n > uint64(len(data)-p) { // #nosec G115 -- p never exceeds len(data)
			return nil, errShortFrame
		}
		out := data[p : p+int(n)] // #nosec G115 -- n is at most len(data)-p, checked above
		p += int(n)               // #nosec G115 -- n is at most len(data)-p, checked above
		return out, nil
	}
	rows64, err := uv()
	if err != nil {
		return nil, err
	}
	cols, err := uv()
	if err != nil {
		return nil, err
	}
	// Every row costs at least a bit of every column, so a row count beyond
	// that is a lie that would allocate without bound.
	if rows64 == 0 || rows64 > uint64(len(data))*8 {
		return nil, fmt.Errorf("a batch frame of %d bytes claims %d rows", len(data), rows64)
	}
	maxRows := d.maxRows
	if maxRows <= 0 {
		maxRows = maxBatchRows
	}
	if rows64 > uint64(maxRows) { // #nosec G115 -- maxRows is positive
		return nil, fmt.Errorf("a batch frame of %d rows; at most %d were asked for", rows64, maxRows)
	}
	if cols != uint64(len(d.schema.Columns)) {
		return nil, fmt.Errorf("a batch of %d columns for a schema of %d", cols, len(d.schema.Columns))
	}
	rows := int(rows64) // #nosec G115 -- rows64 is at most maxRows, checked above
	if size := decodedSize(d.schema, rows, len(data)); size > maxDecoded {
		return nil, fmt.Errorf("a batch frame of %d bytes and %d rows would decode to %d bytes, over the %d-byte limit",
			len(data), rows, size, maxDecoded)
	}
	if d.batch == nil {
		d.batch = &connectv2.Batch{Columns: make([]connectv2.Vector, len(d.schema.Columns))}
	}
	b := d.batch
	b.Rows, b.Resume = rows, nil
	var str string // the payload as one string, made when a column first needs it
	for c, col := range d.schema.Columns {
		v := &b.Columns[c]
		*v = connectv2.Vector{Valid: v.Valid[:0], Bools: v.Bools[:0], Ints: v.Ints[:0],
			Floats: v.Floats[:0], Strs: v.Strs[:0], Bytes: v.Bytes[:0], Times: v.Times[:0]}
		hdr, err := take(2)
		if err != nil {
			return nil, err
		}
		if hdr[0] != kindCodes[col.Type.Kind] {
			return nil, fmt.Errorf("column %q is %s and the frame says kind code %d", col.Name, col.Type, hdr[0])
		}
		var bitmap []byte
		switch hdr[1] {
		case 0:
			v.Valid = nil
		case 1:
			if bitmap, err = take(uint64((rows + 7) / 8)); err != nil {
				return nil, err
			}
			for i := 0; i < rows; i++ {
				v.Valid = append(v.Valid, bitmap[i/8]&(1<<(i%8)) != 0)
			}
		default:
			return nil, fmt.Errorf("column %q: null flag %d is neither 0 nor 1", col.Name, hdr[1])
		}
		sl := slotOf(col.Type)
		for i := 0; i < rows; i++ {
			null := bitmap != nil && !v.Valid[i]
			switch sl {
			case slotBool:
				x := byte(0)
				if !null {
					bs, err := take(1)
					if err != nil {
						return nil, err
					}
					if bs[0] > 1 {
						return nil, fmt.Errorf("column %q: a bool byte of %d", col.Name, bs[0])
					}
					x = bs[0]
				}
				v.Bools = append(v.Bools, x == 1)
			case slotInt, slotFloat:
				var n uint64
				if !null {
					bs, err := take(8)
					if err != nil {
						return nil, err
					}
					n = binary.LittleEndian.Uint64(bs)
				}
				if sl == slotInt {
					v.Ints = append(v.Ints, int64(n))
				} else {
					v.Floats = append(v.Floats, math.Float64frombits(n))
				}
			case slotText:
				var s string
				if !null {
					n, err := uv()
					if err != nil {
						return nil, err
					}
					if n > uint64(len(data)-p) { // #nosec G115 -- p never exceeds len(data)
						return nil, errShortFrame
					}
					if str == "" {
						str = string(data)
					}
					s = str[p : p+int(n)] // #nosec G115 -- n is at most len(data)-p, checked above
					p += int(n)           // #nosec G115 -- n is at most len(data)-p, checked above
				}
				v.Strs = append(v.Strs, s)
			case slotBytes:
				var bs []byte
				if !null {
					n, err := uv()
					if err != nil {
						return nil, err
					}
					if bs, err = take(n); err != nil {
						return nil, err
					}
					bs = bs[:len(bs):len(bs)] // a value appended to must not overwrite the next
				}
				v.Bytes = append(v.Bytes, bs)
			case slotTime, slotTimeTZ:
				var t time.Time
				if !null {
					size := uint64(12)
					if sl == slotTimeTZ {
						size = 16
					}
					bs, err := take(size)
					if err != nil {
						return nil, err
					}
					nsec := binary.LittleEndian.Uint32(bs[8:12])
					if nsec >= 1e9 {
						return nil, fmt.Errorf("column %q: %d nanoseconds", col.Name, nsec)
					}
					t = time.Unix(int64(binary.LittleEndian.Uint64(bs[:8])), int64(nsec)).UTC() // #nosec G115 -- the wire's seconds are an int64's two's-complement bits
					if sl == slotTimeTZ {
						off := int32(binary.LittleEndian.Uint32(bs[12:16])) // #nosec G115 -- the wire's offset is an int32's bits; its range is checked below
						if off <= -86400 || off >= 86400 {
							return nil, fmt.Errorf("column %q: an offset of %ds", col.Name, off)
						}
						t = t.In(connectv2.FixedZone(int(off)))
					}
				}
				v.Times = append(v.Times, t)
			}
		}
	}
	n, err := uv()
	if err != nil {
		return nil, err
	}
	token, err := take(n)
	if err != nil {
		return nil, err
	}
	if n > 0 {
		b.Resume = append([]byte(nil), token...)
	}
	if p != len(data) {
		return nil, fmt.Errorf("%d bytes after the batch", len(data)-p)
	}
	if err := connectv2.CheckBatch(d.schema, b); err != nil {
		return nil, err
	}

	return b, nil
}
