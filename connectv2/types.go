// SPDX-License-Identifier: Apache-2.0

package connectv2

import (
	"errors"
	"fmt"
	"time"
)

// Kind is a column's type, without its parameters.
type Kind string

// The kinds a column can have. Every kind has exactly one in-memory
// representation in a Batch (see Vector) and exactly one v1 text form (see
// FormatText), so a value means the same thing whichever side of an adapter
// it is read from.
const (
	KindBool    Kind = "bool"    // Vector.Bools
	KindInt64   Kind = "int64"   // Vector.Ints
	KindFloat64 Kind = "float64" // Vector.Floats; NaN and the infinities are values
	// KindDecimal is an exact decimal. With Type.Precision 1 to 18 the
	// value is the unscaled integer in Vector.Ints (DECIMAL(10,2) 1234.50
	// is 123450); with a precision above 18, or 0 for "not declared", it is
	// the canonical text in Vector.Strs. Which one is decided by the type,
	// never by the value, so a reader knows from the schema.
	KindDecimal Kind = "decimal"
	KindString  Kind = "string" // Vector.Strs; valid UTF-8
	KindBytes   Kind = "bytes"  // Vector.Bytes
	KindDate    Kind = "date"   // Vector.Ints: days since 1970-01-01, proleptic Gregorian
	KindTime    Kind = "time"   // Vector.Ints: nanoseconds since midnight, 0 to 86399999999999
	// KindTimestamp is a date and time with no zone: a wall-clock reading,
	// not an instant. Vector.Times, each in time.UTC, whose fields are the
	// wall clock; the UTC is a container, not a claim.
	KindTimestamp Kind = "timestamp"
	// KindTimestampTZ is an instant together with the offset the source
	// recorded it in. Vector.Times, each in a location whose offset is that
	// offset (time.UTC for an offset of zero).
	KindTimestampTZ Kind = "timestamptz"
)

// AllKinds lists every kind, for a reader that wants to switch exhaustively.
var AllKinds = []Kind{KindBool, KindInt64, KindFloat64, KindDecimal, KindString, KindBytes,
	KindDate, KindTime, KindTimestamp, KindTimestampTZ}

// MaxDecimalPrecision bounds Type.Precision. It is generous — SQL Server
// and Oracle stop at 38, HANA's unbounded DECIMAL is written 0 — and exists so
// that a broken wire cannot declare a precision nothing can allocate for.
const MaxDecimalPrecision = 1000

// Type is a column's kind and, for a decimal, its precision and scale.
type Type struct {
	Kind Kind `json:"kind"`
	// Precision and Scale apply to KindDecimal only and are zero for every
	// other kind. Precision 0 means the source declares none; the scale is
	// then not declared either, Scale is 0, and each value carries the
	// fewest digits that are exact. With a precision, 0 <= Scale <=
	// Precision and every value has exactly Scale fractional digits.
	Precision int `json:"precision,omitempty"`
	Scale     int `json:"scale,omitempty"`
}

// The types without parameters, for brevity.
var (
	Bool        = Type{Kind: KindBool}
	Int64       = Type{Kind: KindInt64}
	Float64     = Type{Kind: KindFloat64}
	String      = Type{Kind: KindString}
	Bytes       = Type{Kind: KindBytes}
	Date        = Type{Kind: KindDate}
	Time        = Type{Kind: KindTime}
	Timestamp   = Type{Kind: KindTimestamp}
	TimestampTZ = Type{Kind: KindTimestampTZ}
)

// Decimal is the type DECIMAL(precision, scale). Decimal(0, 0) is a decimal
// whose precision the source does not declare.
func Decimal(precision, scale int) Type {
	return Type{Kind: KindDecimal, Precision: precision, Scale: scale}
}

// Unscaled reports whether a decimal of this type is held as an unscaled
// int64 in Vector.Ints rather than as text in Vector.Strs.
func (t Type) Unscaled() bool {
	return t.Kind == KindDecimal && t.Precision >= 1 && t.Precision <= 18
}

func (t Type) String() string {
	if t.Kind == KindDecimal && t.Precision > 0 {
		return fmt.Sprintf("decimal(%d,%d)", t.Precision, t.Scale)
	}

	return string(t.Kind)
}

// Check reports what is wrong with a type, or nil.
func (t Type) Check() error {
	switch t.Kind {
	case KindDecimal:
		switch {
		case t.Precision < 0 || t.Precision > MaxDecimalPrecision:
			return fmt.Errorf("decimal precision %d is outside 0 to %d", t.Precision, MaxDecimalPrecision)
		case t.Precision == 0 && t.Scale != 0:
			return errors.New("a decimal with no declared precision has no declared scale either")
		case t.Scale < 0 || t.Scale > t.Precision:
			return fmt.Errorf("decimal(%d,%d): the scale must be between 0 and the precision", t.Precision, t.Scale)
		}
		return nil
	case KindBool, KindInt64, KindFloat64, KindString, KindBytes, KindDate, KindTime,
		KindTimestamp, KindTimestampTZ:
		if t.Precision != 0 || t.Scale != 0 {
			return fmt.Errorf("%s takes no precision or scale", t.Kind)
		}
		return nil
	case "":
		return errors.New("a type has no kind")
	default:
		return fmt.Errorf("%q is not a kind", string(t.Kind))
	}
}

// Column is one field of a Schema.
type Column struct {
	Name string `json:"name"`
	Type Type   `json:"type"`
	// NotNull says no value of this column is ever null. The zero value,
	// false, is the safe claim; true is a promise the conformance suite
	// holds the connector to.
	NotNull bool `json:"not_null,omitempty"`
}

// Schema is the columns a Source produces, in order.
type Schema struct {
	Columns []Column `json:"columns"`
}

// Known reports whether the schema says anything. A Plan's schema is
// unknown when the connector learns its columns only by reading.
func (s Schema) Known() bool { return len(s.Columns) > 0 }

// Names returns the column names, in order.
func (s Schema) Names() []string {
	out := make([]string, len(s.Columns))
	for i, c := range s.Columns {
		out[i] = c.Name
	}

	return out
}

// Index returns the position of the column named name, or -1.
func (s Schema) Index(name string) int {
	for i, c := range s.Columns {
		if c.Name == name {
			return i
		}
	}

	return -1
}

// Check holds a schema to what a platform builds a table from: at least one
// column, every name non-empty and unique, every type valid.
func (s Schema) Check() error {
	if len(s.Columns) == 0 {
		return errors.New("the schema has no columns")
	}
	seen := make(map[string]bool, len(s.Columns))
	for i, c := range s.Columns {
		if c.Name == "" {
			return fmt.Errorf("column %d has no name", i)
		}
		if seen[c.Name] {
			return fmt.Errorf("column %q appears twice", c.Name)
		}
		seen[c.Name] = true
		if err := c.Type.Check(); err != nil {
			return fmt.Errorf("column %q: %w", c.Name, err)
		}
	}

	return nil
}

// Equal reports whether two schemas have the same columns, types and
// nullability, in the same order.
func (s Schema) Equal(o Schema) bool {
	if len(s.Columns) != len(o.Columns) {
		return false
	}
	for i := range s.Columns {
		if s.Columns[i] != o.Columns[i] {
			return false
		}
	}

	return true
}

// Value is one typed scalar: a literal in a filter, or a cell read out of a
// Batch. The zero Value is null.
//
// Exactly one of the payload fields is meaningful, chosen by Kind: Bool for
// KindBool; Int for KindInt64, KindDate (days) and KindTime (nanoseconds);
// Float for KindFloat64; Str for KindString and KindDecimal (canonical text
// — a Value carries a decimal as text whatever its column's precision);
// Bytes for KindBytes; Time for the two timestamp kinds.
type Value struct {
	Kind  Kind
	Bool  bool
	Int   int64
	Float float64
	Str   string
	Bytes []byte
	Time  time.Time
}

// IsNull reports whether v is the null value.
func (v Value) IsNull() bool { return v.Kind == "" }

// Constructors for literals.

// BoolValue is a bool literal.
func BoolValue(b bool) Value { return Value{Kind: KindBool, Bool: b} }

// Int64Value is an int64 literal.
func Int64Value(i int64) Value { return Value{Kind: KindInt64, Int: i} }

// Float64Value is a float64 literal.
func Float64Value(f float64) Value { return Value{Kind: KindFloat64, Float: f} }

// DecimalValue is a decimal literal in the canonical text form: plain
// notation, '-' when negative, a leading "0" before the point. Expr.Check
// refuses one that is not canonical.
func DecimalValue(s string) Value { return Value{Kind: KindDecimal, Str: s} }

// StringValue is a string literal.
func StringValue(s string) Value { return Value{Kind: KindString, Str: s} }

// BytesValue is a bytes literal.
func BytesValue(b []byte) Value { return Value{Kind: KindBytes, Bytes: b} }

// DateValue is the date y-m-d.
func DateValue(y int, m time.Month, d int) Value {
	return Value{Kind: KindDate, Int: DaysFromDate(y, m, d)}
}

// TimeValue is the time of day h:m:s.nsec.
func TimeValue(h, m, s, nsec int) Value {
	return Value{Kind: KindTime, Int: int64(h)*int64(time.Hour) + int64(m)*int64(time.Minute) +
		int64(s)*int64(time.Second) + int64(nsec)}
}

// TimestampValue is a zone-less timestamp: t's wall clock, whatever its
// location.
func TimestampValue(t time.Time) Value { return Value{Kind: KindTimestamp, Time: wallClock(t)} }

// TimestampTZValue is the instant t with the offset t's location gives it.
func TimestampTZValue(t time.Time) Value { return Value{Kind: KindTimestampTZ, Time: withOffset(t)} }

// DaysFromDate is the KindDate representation of y-m-d.
func DaysFromDate(y int, m time.Month, d int) int64 {
	return floorDiv(time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Unix(), 86400)
}

// DateFromDays is the inverse of DaysFromDate, as midnight UTC.
func DateFromDays(days int64) time.Time { return time.Unix(days*86400, 0).UTC() }

func floorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}

	return q
}

// wallClock re-reads t's fields as UTC: the zone-less representation.
func wallClock(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
}

// withOffset keeps the instant and the offset, and drops the zone's name and
// rules, which a value does not carry.
func withOffset(t time.Time) time.Time {
	_, off := t.Zone()
	if off == 0 {
		return t.UTC()
	}

	return t.In(fixedZone(off))
}

const nanosPerDay = int64(24 * time.Hour)

// checkValue holds one non-null value to its type's representation.
func checkValue(v Value, t Type) error {
	if v.Kind != t.Kind {
		return fmt.Errorf("a %s value for a %s column", v.Kind, t)
	}
	switch t.Kind {
	case KindString:
		if !validUTF8(v.Str) {
			return errors.New("a string that is not UTF-8; carry binary values as bytes")
		}
	case KindDecimal:
		return checkDecimalText(v.Str, t)
	case KindTime:
		if v.Int < 0 || v.Int >= nanosPerDay {
			return fmt.Errorf("time %d is not between midnight and the end of the day", v.Int)
		}
	case KindTimestamp:
		if v.Time.Location() != time.UTC {
			return errors.New("a zone-less timestamp must be held in time.UTC")
		}
	case KindTimestampTZ:
		if _, off := v.Time.Zone(); off <= -86400 || off >= 86400 {
			return fmt.Errorf("offset %ds is a day or more", off)
		}
	case KindFloat64, KindBool, KindInt64, KindBytes, KindDate:
	}

	return nil
}
