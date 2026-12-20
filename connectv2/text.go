// SPDX-License-Identifier: Apache-2.0

package connectv2

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// FormatText writes a non-null value in the v1 contract's canonical text
// form for its type — the form documented on connect.Source. It is how a v2
// connector's values reach a v1 platform, and how the conformance suite
// compares typed values with a fixture written as text.
//
// A value with no v1 form — a date outside years 0 to 9999 — is an error,
// never a best guess, as the v1 contract requires.
func FormatText(v Value, t Type) (string, error) {
	if v.IsNull() {
		return "", errors.New("null has no text form; it is an absent field")
	}
	if err := checkValue(v, t); err != nil {
		return "", err
	}
	switch t.Kind {
	case KindBool:
		return strconv.FormatBool(v.Bool), nil
	case KindInt64:
		return strconv.FormatInt(v.Int, 10), nil
	case KindFloat64:
		return formatFloat(v.Float), nil
	case KindDecimal, KindString:
		return v.Str, nil
	case KindBytes:
		return hex.EncodeToString(v.Bytes), nil
	case KindDate:
		d := DateFromDays(v.Int)
		if d.Year() < 0 || d.Year() > 9999 {
			return "", fmt.Errorf("date %d days from 1970 is outside years 0 to 9999", v.Int)
		}
		return d.Format("2006-01-02"), nil
	case KindTime:
		return time.Unix(0, v.Int).UTC().Format("15:04:05.999999999"), nil
	case KindTimestamp:
		if v.Time.Year() < 0 || v.Time.Year() > 9999 {
			return "", fmt.Errorf("timestamp year %d is outside 0 to 9999", v.Time.Year())
		}
		return v.Time.Format("2006-01-02T15:04:05.999999999"), nil
	case KindTimestampTZ:
		if v.Time.Year() < 0 || v.Time.Year() > 9999 {
			return "", fmt.Errorf("timestamp year %d is outside 0 to 9999", v.Time.Year())
		}
		return v.Time.Format(time.RFC3339Nano), nil
	}

	return "", fmt.Errorf("%q is not a kind", string(t.Kind))
}

// formatFloat is the v1 float form: the shortest digits that round-trip,
// never an exponent.
func formatFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}

	return strconv.FormatFloat(f, 'f', -1, 64)
}

// ParseText reads a value of type t from its canonical text form, and
// refuses any other spelling of it: "01" is not an int64, "1.5" is not a
// DECIMAL(10,2). It is the inverse of FormatText.
func ParseText(s string, t Type) (Value, error) {
	if err := t.Check(); err != nil {
		return Value{}, err
	}
	v := Value{Kind: t.Kind}
	var err error
	switch t.Kind {
	case KindBool:
		v.Bool, err = strconv.ParseBool(s)
	case KindInt64:
		v.Int, err = strconv.ParseInt(s, 10, 64)
	case KindFloat64:
		switch s {
		case "NaN":
			v.Float = math.NaN()
		case "Infinity":
			v.Float = math.Inf(1)
		case "-Infinity":
			v.Float = math.Inf(-1)
		default:
			v.Float, err = strconv.ParseFloat(s, 64)
		}
	case KindDecimal, KindString:
		v.Str = s
	case KindBytes:
		v.Bytes, err = hex.DecodeString(s)
	case KindDate:
		var d time.Time
		d, err = time.Parse("2006-01-02", s)
		v.Int = floorDiv(d.Unix(), 86400)
	case KindTime:
		var d time.Time
		d, err = time.Parse("15:04:05.999999999", s)
		v.Int = int64(d.Hour())*int64(time.Hour) + int64(d.Minute())*int64(time.Minute) +
			int64(d.Second())*int64(time.Second) + int64(d.Nanosecond())
	case KindTimestamp:
		v.Time, err = time.Parse("2006-01-02T15:04:05.999999999", s)
	case KindTimestampTZ:
		v.Time, err = time.Parse(time.RFC3339Nano, s)
		v.Time = withOffset(v.Time)
	}
	if err != nil {
		return Value{}, fmt.Errorf("%q is not a %s", s, t)
	}
	back, err := FormatText(v, t)
	if err != nil {
		return Value{}, fmt.Errorf("%q is not a %s: %w", s, t, err)
	}
	if back != s {
		return Value{}, fmt.Errorf("%q is not the canonical form of a %s; that is %q", s, t, back)
	}

	return v, nil
}

// checkDecimalText holds a decimal's text to the canonical form for t:
// plain notation, '-' only when negative, no leading zeros, a "0" before the
// point; exactly t.Scale fractional digits and at most t.Precision digits when
// a precision is declared, otherwise no trailing fractional zeros.
func checkDecimalText(s string, t Type) error {
	bad := func(why string) error {
		return fmt.Errorf("%q is not a canonical %s: %s", s, t, why)
	}
	body := strings.TrimPrefix(s, "-")
	neg := len(body) != len(s)
	intPart, frac, hasPoint := strings.Cut(body, ".")
	if intPart == "" || !allDigits(intPart) || (hasPoint && (frac == "" || !allDigits(frac))) {
		return bad("plain digits, an optional '-' and an optional point")
	}
	if len(intPart) > 1 && intPart[0] == '0' {
		return bad("a leading zero")
	}
	if neg && strings.Trim(intPart+frac, "0") == "" {
		return bad("zero is not negative")
	}
	if t.Precision == 0 {
		if hasPoint && frac[len(frac)-1] == '0' {
			return bad("trailing fractional zeros on a decimal with no declared scale")
		}
		return nil
	}
	if len(frac) != t.Scale {
		return bad(fmt.Sprintf("%d fractional digits, want exactly %d", len(frac), t.Scale))
	}
	intDigits := len(intPart)
	if intPart == "0" {
		intDigits = 0
	}
	if intDigits > t.Precision-t.Scale {
		return bad("more digits than the precision")
	}

	return nil
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}

	return true
}

// DecimalText writes the unscaled integer u at scale as canonical text:
// DecimalText(123450, 2) is "1234.50".
func DecimalText(u int64, scale int) string {
	neg := u < 0
	var digits string
	if neg {
		digits = strconv.FormatUint(uint64(-(u+1))+1, 10) // #nosec G115 -- -(u+1)+1 of a negative int64 is its magnitude, which fits a uint64
	} else {
		digits = strconv.FormatInt(u, 10)
	}
	if scale > 0 {
		if len(digits) <= scale {
			digits = strings.Repeat("0", scale-len(digits)+1) + digits
		}
		digits = digits[:len(digits)-scale] + "." + digits[len(digits)-scale:]
	}
	if neg && u != 0 {
		return "-" + digits
	}

	return digits
}

// DecimalUnscaled reads canonical decimal text at scale as an unscaled
// integer: DecimalUnscaled("1234.50", 2) is 123450. It fails when the text
// has a different number of fractional digits or does not fit an int64.
func DecimalUnscaled(s string, scale int) (int64, error) {
	body := strings.TrimPrefix(s, "-")
	intPart, frac, _ := strings.Cut(body, ".")
	if len(frac) != scale || !allDigits(intPart) || !allDigits(frac) || intPart == "" {
		return 0, fmt.Errorf("%q is not a decimal at scale %d", s, scale)
	}
	u, err := strconv.ParseInt(intPart+frac, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q does not fit 18 digits: %w", s, err)
	}
	if len(body) != len(s) {
		u = -u
	}

	return u, nil
}

// compareDecimal orders two canonical decimal texts numerically, whatever
// their scales.
func compareDecimal(a, b string) int {
	an, bn := strings.HasPrefix(a, "-"), strings.HasPrefix(b, "-")
	switch {
	case an && !bn:
		return -1
	case bn && !an:
		return 1
	case an && bn:
		return -compareDecimal(a[1:], b[1:])
	}
	ai, af, _ := strings.Cut(a, ".")
	bi, bf, _ := strings.Cut(b, ".")
	if len(ai) != len(bi) {
		if len(ai) < len(bi) {
			return -1
		}
		return 1
	}
	if c := strings.Compare(ai, bi); c != 0 {
		return c
	}
	n := max(len(af), len(bf))
	for i := 0; i < n; i++ {
		x, y := byte('0'), byte('0')
		if i < len(af) {
			x = af[i]
		}
		if i < len(bf) {
			y = bf[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}

	return 0
}

func validUTF8(s string) bool { return utf8.ValidString(s) }

var zones sync.Map // offset seconds -> *time.Location

// fixedZone returns a location for an offset, shared, because a batch of a
// million timestamps in one offset should not be a million locations.
func fixedZone(off int) *time.Location {
	if off == 0 {
		return time.UTC
	}
	if l, ok := zones.Load(off); ok {
		return l.(*time.Location)
	}
	l, _ := zones.LoadOrStore(off, time.FixedZone("", off))

	return l.(*time.Location)
}

// FixedZone is the shared location for an offset in seconds east of UTC, as
// KindTimestampTZ values use; time.UTC for zero.
func FixedZone(offsetSeconds int) *time.Location { return fixedZone(offsetSeconds) }
