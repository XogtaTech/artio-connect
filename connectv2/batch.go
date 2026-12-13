// SPDX-License-Identifier: Apache-2.0

package connectv2

import (
	"errors"
	"fmt"
	"time"
)

// Vector is one column of a Batch. Exactly one of the value slices is used,
// chosen by the column's type (see Kind), and it has one element per row of
// the batch — a null row included, holding the zero value — so that row i of
// every column is index i.
type Vector struct {
	// Valid marks the rows whose value is not null. Nil means every row is
	// valid, the common case, which costs nothing.
	Valid []bool

	Bools  []bool
	Ints   []int64
	Floats []float64
	Strs   []string
	Bytes  [][]byte
	Times  []time.Time
}

// IsNull reports whether row i is null.
func (v *Vector) IsNull(i int) bool { return v.Valid != nil && !v.Valid[i] }

// Batch is a run of rows, held by column.
//
// A Batch a Source returns is the connector's until the next call to
// NextBatch or Close: a connector may reuse it, and a caller that keeps rows
// copies them (Clone).
type Batch struct {
	// Rows is how many rows the batch holds; at least one.
	Rows int

	// Columns is parallel to the Source's Schema.
	Columns []Vector

	// Resume, when not nil, is the position after this batch: opening the
	// same split again with OpenRequest.Resume set to it produces exactly the
	// rows that followed this batch — none of this batch's, none skipped. A
	// connector sets it only when it declares Capabilities.Resume. It is
	// opaque to the platform, which stores it and gives it back.
	Resume []byte
}

// NewBatch returns an empty batch for schema with room for capacity rows.
func NewBatch(s Schema, capacity int) *Batch {
	b := &Batch{Columns: make([]Vector, len(s.Columns))}
	for i, c := range s.Columns {
		v := &b.Columns[i]
		switch storage(c.Type) {
		case KindBool:
			v.Bools = make([]bool, 0, capacity)
		case KindInt64:
			v.Ints = make([]int64, 0, capacity)
		case KindFloat64:
			v.Floats = make([]float64, 0, capacity)
		case KindString:
			v.Strs = make([]string, 0, capacity)
		case KindBytes:
			v.Bytes = make([][]byte, 0, capacity)
		case KindTimestamp:
			v.Times = make([]time.Time, 0, capacity)
		}
	}

	return b
}

// storage is which slice a type's values live in, named by the kind that
// owns that slice outright.
func storage(t Type) Kind {
	switch t.Kind {
	case KindInt64, KindDate, KindTime:
		return KindInt64
	case KindDecimal:
		if t.Unscaled() {
			return KindInt64
		}
		return KindString
	case KindTimestamp, KindTimestampTZ:
		return KindTimestamp
	}

	return t.Kind
}

// Reset empties b for reuse, keeping its memory.
func (b *Batch) Reset() {
	b.Rows = 0
	b.Resume = nil
	for i := range b.Columns {
		v := &b.Columns[i]
		v.Valid = v.Valid[:0] // still non-nil when it was: rows appended keep a flag each
		v.Bools, v.Ints, v.Floats = v.Bools[:0], v.Ints[:0], v.Floats[:0]
		v.Strs, v.Bytes, v.Times = v.Strs[:0], v.Bytes[:0], v.Times[:0]
	}
}

// AppendRow adds one row of values, one per column of s; a null Value is a
// null. It refuses a value of the wrong kind, or one its type cannot hold.
func (b *Batch) AppendRow(s Schema, row []Value) error {
	if len(row) != len(s.Columns) || len(b.Columns) != len(s.Columns) {
		return fmt.Errorf("a row of %d values for %d columns", len(row), len(s.Columns))
	}
	for i, c := range s.Columns {
		v := &b.Columns[i]
		val := row[i]
		null := val.IsNull()
		if null {
			if c.NotNull {
				return fmt.Errorf("column %q is NOT NULL and the row has no value for it", c.Name)
			}
			if v.Valid == nil {
				v.Valid = make([]bool, b.Rows, max(b.Rows*2, 16))
				for j := range v.Valid {
					v.Valid[j] = true
				}
			}
			v.Valid = append(v.Valid, false)
			val = Value{Kind: c.Type.Kind}
		} else {
			if err := checkValue(val, c.Type); err != nil {
				return fmt.Errorf("column %q: %w", c.Name, err)
			}
			if v.Valid != nil {
				v.Valid = append(v.Valid, true)
			}
		}
		switch storage(c.Type) {
		case KindBool:
			v.Bools = append(v.Bools, val.Bool)
		case KindInt64:
			n := val.Int
			if c.Type.Kind == KindDecimal {
				n = 0
				if !null {
					u, err := DecimalUnscaled(val.Str, c.Type.Scale)
					if err != nil {
						return fmt.Errorf("column %q: %w", c.Name, err)
					}
					n = u
				}
			}
			v.Ints = append(v.Ints, n)
		case KindFloat64:
			v.Floats = append(v.Floats, val.Float)
		case KindString:
			v.Strs = append(v.Strs, val.Str)
		case KindBytes:
			v.Bytes = append(v.Bytes, val.Bytes)
		case KindTimestamp:
			v.Times = append(v.Times, val.Time)
		}
	}
	b.Rows++

	return nil
}

// Value returns row i of column col, whose type is t, as a Value; the null
// Value when it is null.
func (b *Batch) Value(t Type, col, i int) Value {
	v := &b.Columns[col]
	if v.IsNull(i) {
		return Value{}
	}
	out := Value{Kind: t.Kind}
	switch storage(t) {
	case KindBool:
		out.Bool = v.Bools[i]
	case KindInt64:
		if t.Kind == KindDecimal {
			out.Str = DecimalText(v.Ints[i], t.Scale)
		} else {
			out.Int = v.Ints[i]
		}
	case KindFloat64:
		out.Float = v.Floats[i]
	case KindString:
		out.Str = v.Strs[i]
	case KindBytes:
		out.Bytes = v.Bytes[i]
	case KindTimestamp:
		out.Time = v.Times[i]
	}

	return out
}

// Row returns row i as Values, one per column of s.
func (b *Batch) Row(s Schema, i int) []Value {
	out := make([]Value, len(s.Columns))
	for c, col := range s.Columns {
		out[c] = b.Value(col.Type, c, i)
	}

	return out
}

// Select returns a new batch of the given rows of b, in the given order, and
// of the given columns (indexes into b.Columns; nil means all). Values are
// shared with b, not copied: the result lives as long as b does.
func (b *Batch) Select(rows []int, cols []int) *Batch {
	if cols == nil {
		cols = make([]int, len(b.Columns))
		for i := range cols {
			cols[i] = i
		}
	}
	out := &Batch{Rows: len(rows), Columns: make([]Vector, len(cols))}
	for o, c := range cols {
		in := &b.Columns[c]
		v := &out.Columns[o]
		if in.Valid != nil {
			v.Valid = pick(in.Valid, rows)
		}
		v.Bools = pick(in.Bools, rows)
		v.Ints = pick(in.Ints, rows)
		v.Floats = pick(in.Floats, rows)
		v.Strs = pick(in.Strs, rows)
		v.Bytes = pick(in.Bytes, rows)
		v.Times = pick(in.Times, rows)
	}

	return out
}

func pick[T any](in []T, rows []int) []T {
	if len(in) == 0 {
		return nil
	}
	out := make([]T, len(rows))
	for i, r := range rows {
		out[i] = in[r]
	}

	return out
}

// Clone copies b deeply, for a caller that keeps a batch past the next call.
func (b *Batch) Clone() *Batch {
	rows := make([]int, b.Rows)
	for i := range rows {
		rows[i] = i
	}
	out := b.Select(rows, nil)
	for i := range out.Columns {
		for j, by := range out.Columns[i].Bytes {
			out.Columns[i].Bytes[j] = append([]byte(nil), by...)
		}
	}
	if b.Resume != nil {
		out.Resume = append([]byte(nil), b.Resume...)
	}

	return out
}

// CheckBatch holds a batch to the schema it claims: at least one row; one
// vector per column; the vector's own slice exactly Rows long and every other
// empty; Valid nil or Rows long; no null in a NotNull column; and every
// non-null value valid for its type — UTF-8 strings, canonical decimals that
// fit their precision, times within the day, zone-less timestamps in UTC.
//
// Process.Serve runs it on every batch a connector produces, so a broken
// connector's batch fails in the connector rather than as a corrupt frame,
// and the conformance suite runs it on every batch it reads.
func CheckBatch(s Schema, b *Batch) error {
	if b == nil {
		return errors.New("a nil batch")
	}
	if b.Rows < 1 {
		return fmt.Errorf("a batch of %d rows; a batch holds at least one, and the end is io.EOF", b.Rows)
	}
	if len(b.Columns) != len(s.Columns) {
		return fmt.Errorf("a batch of %d columns for a schema of %d", len(b.Columns), len(s.Columns))
	}
	for c, col := range s.Columns {
		if err := checkVector(col, &b.Columns[c], b.Rows); err != nil {
			return fmt.Errorf("column %q: %w", col.Name, err)
		}
	}

	return nil
}

func checkVector(col Column, v *Vector, rows int) error {
	if v.Valid != nil && len(v.Valid) != rows {
		return fmt.Errorf("Valid has %d entries for %d rows", len(v.Valid), rows)
	}
	want := storage(col.Type)
	lens := map[Kind]int{KindBool: len(v.Bools), KindInt64: len(v.Ints), KindFloat64: len(v.Floats),
		KindString: len(v.Strs), KindBytes: len(v.Bytes), KindTimestamp: len(v.Times)}
	for k, n := range lens {
		switch {
		case k == want && n != rows:
			return fmt.Errorf("a %s column holds %d values for %d rows", col.Type, n, rows)
		case k != want && n != 0:
			return fmt.Errorf("a %s column has values in the slice a %s column uses", col.Type, k)
		}
	}
	for i := 0; i < rows; i++ {
		if v.IsNull(i) {
			if col.NotNull {
				return fmt.Errorf("row %d is null in a NOT NULL column", i)
			}
			continue
		}
		if err := checkStored(col.Type, v, i); err != nil {
			return fmt.Errorf("row %d: %w", i, err)
		}
	}

	return nil
}

// checkStored validates the one stored value at row i, without building a
// Value for the kinds that need no conversion.
func checkStored(t Type, v *Vector, i int) error {
	switch t.Kind {
	case KindString:
		if !validUTF8(v.Strs[i]) {
			return errors.New("a string that is not UTF-8; carry binary values as bytes")
		}
	case KindDecimal:
		if t.Unscaled() {
			if lim := pow10(t.Precision); v.Ints[i] >= lim || v.Ints[i] <= -lim {
				return fmt.Errorf("unscaled %d has more than %d digits", v.Ints[i], t.Precision)
			}
			return nil
		}
		return checkDecimalText(v.Strs[i], t)
	case KindTime:
		if v.Ints[i] < 0 || v.Ints[i] >= nanosPerDay {
			return fmt.Errorf("time %d is not between midnight and the end of the day", v.Ints[i])
		}
	case KindTimestamp:
		if v.Times[i].Location() != time.UTC {
			return errors.New("a zone-less timestamp must be held in time.UTC")
		}
	case KindTimestampTZ:
		if _, off := v.Times[i].Zone(); off <= -86400 || off >= 86400 {
			return fmt.Errorf("offset %ds is a day or more", off)
		}
	}

	return nil
}

func pow10(n int) int64 {
	p := int64(1)
	for i := 0; i < n; i++ {
		p *= 10
	}

	return p
}
