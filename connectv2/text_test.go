// SPDX-License-Identifier: Apache-2.0

package connectv2

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func TestTextFormsRoundTrip(t *testing.T) {
	cases := []struct {
		typ  Type
		text string
	}{
		{Bool, "true"}, {Bool, "false"},
		{Int64, "-42"}, {Int64, "0"}, {Int64, "9223372036854775807"}, {Int64, "-9223372036854775808"},
		{Float64, "0.1"}, {Float64, "-2.5"}, {Float64, "1000000000000000000000"}, {Float64, "NaN"},
		{Float64, "Infinity"}, {Float64, "-Infinity"}, {Float64, "0"},
		{Decimal(10, 2), "1234.50"}, {Decimal(10, 2), "-0.99"}, {Decimal(10, 2), "0.00"},
		{Decimal(5, 0), "12000"}, {Decimal(0, 0), "1234.5"}, {Decimal(0, 0), "12000"},
		{Decimal(38, 10), "-12345678901234567890.1234567890"},
		{String, ""}, {String, "a\tb\n\"c\""}, {String, "naïve 日本"},
		{Bytes, "deadbeef"}, {Bytes, ""},
		{Date, "2026-09-11"}, {Date, "0001-01-01"}, {Date, "9999-12-31"}, {Date, "1969-12-31"},
		{Time, "14:30:05"}, {Time, "00:00:00"}, {Time, "14:30:05.1234567"}, {Time, "23:59:59.999999999"},
		{Timestamp, "2026-09-11T14:30:05.1234567"}, {Timestamp, "1900-01-01T00:00:00"},
		{TimestampTZ, "2026-09-11T14:30:05+01:00"}, {TimestampTZ, "2026-09-11T14:30:05.5Z"},
		{TimestampTZ, "1950-06-01T00:00:00-05:30"},
	}
	for _, c := range cases {
		v, err := ParseText(c.text, c.typ)
		if err != nil {
			t.Errorf("ParseText(%q, %s): %v", c.text, c.typ, err)
			continue
		}
		back, err := FormatText(v, c.typ)
		if err != nil || back != c.text {
			t.Errorf("%s %q came back as %q, %v", c.typ, c.text, back, err)
		}
	}
}

func TestTextFormsRefuseOtherSpellings(t *testing.T) {
	cases := []struct {
		typ  Type
		text string
	}{
		{Bool, "TRUE"}, {Bool, "1"},
		{Int64, "01"}, {Int64, "+1"}, {Int64, "-0"}, {Int64, "1e3"},
		{Float64, "1e21"}, {Float64, "nan"}, {Float64, "Inf"}, {Float64, "0.10"}, {Float64, ".5"},
		{Decimal(10, 2), "1234.5"}, {Decimal(10, 2), "01.00"}, {Decimal(10, 2), "-0.00"},
		{Decimal(4, 2), "123.00"}, {Decimal(0, 0), "1.50"}, {Decimal(0, 0), "1."}, {Decimal(0, 0), "1e5"},
		{Bytes, "DEADBEEF"}, {Bytes, "0xde"},
		{Date, "2026-9-11"}, {Date, "2026-09-11T00:00:00"},
		{Time, "14:30:05.100"}, {Time, "24:00:00"}, {Time, "14:30:05.000"},
		{Timestamp, "2026-09-11T14:30:05Z"}, {Timestamp, "2026-09-11 14:30:05"},
		{TimestampTZ, "2026-09-11T14:30:05+00:00"}, {TimestampTZ, "2026-09-11T14:30:05"},
	}
	for _, c := range cases {
		if v, err := ParseText(c.text, c.typ); err == nil {
			t.Errorf("ParseText(%q, %s) accepted it as %+v", c.text, c.typ, v)
		}
	}
}

func TestStringMustBeUTF8(t *testing.T) {
	if _, err := FormatText(StringValue("\xff"), String); err == nil {
		t.Error("a string that is not UTF-8 had a text form")
	}
}

func TestDecimalHelpers(t *testing.T) {
	for _, c := range []struct {
		u     int64
		scale int
		text  string
	}{{123450, 2, "1234.50"}, {-99, 2, "-0.99"}, {0, 2, "0.00"}, {5, 3, "0.005"}, {-5, 0, "-5"},
		{math.MinInt64, 0, "-9223372036854775808"}} {
		if got := DecimalText(c.u, c.scale); got != c.text {
			t.Errorf("DecimalText(%d, %d) = %q, want %q", c.u, c.scale, got, c.text)
		}
		if c.u == math.MinInt64 {
			continue
		}
		if back, err := DecimalUnscaled(c.text, c.scale); err != nil || back != c.u {
			t.Errorf("DecimalUnscaled(%q, %d) = %d, %v", c.text, c.scale, back, err)
		}
	}
	ordered := []string{"-100", "-2.5", "-2.25", "-0.001", "0", "0.001", "0.1", "1", "1.05", "1.5", "10", "100.25"}
	for i := range ordered {
		for j := range ordered {
			want := cmp3(int64(i), int64(j))
			if got := compareDecimal(ordered[i], ordered[j]); got != want {
				t.Errorf("compareDecimal(%s, %s) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
	if compareDecimal("1.50", "1.5") != 0 {
		t.Error("1.50 and 1.5 are the same number")
	}
}

func TestEvalSemantics(t *testing.T) {
	s := Schema{Columns: []Column{
		{Name: "n", Type: Int64}, {Name: "d", Type: Decimal(10, 2)}, {Name: "f", Type: Float64},
		{Name: "s", Type: String}, {Name: "ts", Type: TimestampTZ},
	}}
	cet := time.FixedZone("", 3600)
	row := []Value{Int64Value(5), DecimalValue("1.50"), Float64Value(math.NaN()), {},
		TimestampTZValue(time.Date(2026, 1, 1, 13, 0, 0, 0, cet))}
	cases := []struct {
		e    Expr
		want bool
	}{
		{Eq("n", Int64Value(5)), true},
		{Ne("n", Int64Value(5)), false},
		{Lt("n", Int64Value(6)), true},
		{Ge("d", DecimalValue("1.5")), true},
		{Gt("d", DecimalValue("1.49")), true},
		{Eq("f", Float64Value(math.NaN())), false},
		{Ne("f", Float64Value(1)), true},   // NaN is unequal to everything
		{Lt("f", Float64Value(1)), false},  // and unordered
		{Eq("s", StringValue("")), false},  // null is not empty
		{Ne("s", StringValue("x")), false}, // a comparison with null is false
		{In("s", StringValue("x")), false},
		{IsNull("s"), true},
		{IsNotNull("n"), true},
		{In("n"), false},
		{In("n", Int64Value(1), Int64Value(5)), true},
		{Or(Eq("s", StringValue("x")), Eq("n", Int64Value(5))), true},
		{And(Eq("n", Int64Value(5)), Ne("s", StringValue("x"))), false},
		// The same instant in another offset is equal.
		{Eq("ts", TimestampTZValue(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))), true},
	}
	for _, c := range cases {
		if got := Eval(c.e, s, row); got != c.want {
			t.Errorf("%s: %v, want %v", c.e, got, c.want)
		}
	}
	for _, bad := range []Expr{
		Eq("missing", Int64Value(1)),
		Eq("n", StringValue("1")),
		Eq("d", DecimalValue("1.50")), // a literal has the fewest digits
		Eq("n", Value{}),
		{Op: "not", Args: []Expr{IsNull("n")}},
		And(),
	} {
		if err := bad.Check(s); err == nil {
			t.Errorf("Check accepted %+v", bad)
		}
	}
}

func TestExprJSONRoundTrip(t *testing.T) {
	e := And(Or(Eq("a", DecimalValue("1.5")), IsNull("b")),
		In("c", StringValue("x"), StringValue("y\n")),
		Ge("d", TimestampValue(time.Date(2026, 9, 11, 14, 30, 5, 123, time.UTC))),
		Lt("e", BytesValue([]byte{0xde, 0xad})))
	body, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var back Expr
	if err := json.Unmarshal(body, &back); err != nil {
		t.Fatal(err)
	}
	if back.String() != e.String() {
		t.Errorf("round trip changed\n%s\nto\n%s", e, back)
	}
	if !strings.Contains(string(body), `{"kind":"decimal","text":"1.5"}`) {
		t.Errorf("literals are {kind, text}: %s", body)
	}
	var v Value
	if err := json.Unmarshal([]byte(`{"kind":"int64","text":"01"}`), &v); err == nil {
		t.Error("a literal not in its canonical form was accepted")
	}
}

func TestCheckBatchCatches(t *testing.T) {
	s := Schema{Columns: []Column{{Name: "n", Type: Int64, NotNull: true}, {Name: "d", Type: Decimal(4, 2)}}}
	cases := map[string]*Batch{
		"at least one":         {Rows: 0, Columns: make([]Vector, 2)},
		"holds 1 values":       {Rows: 2, Columns: []Vector{{Ints: []int64{1}}, {Ints: []int64{1, 2}}}},
		"the slice a":          {Rows: 1, Columns: []Vector{{Ints: []int64{1}, Strs: []string{"x"}}, {Ints: []int64{1}}}},
		"NOT NULL":             {Rows: 1, Columns: []Vector{{Valid: []bool{false}, Ints: []int64{0}}, {Ints: []int64{1}}}},
		"more than 4 digits":   {Rows: 1, Columns: []Vector{{Ints: []int64{1}}, {Ints: []int64{10000}}}},
		"Valid has 1 entries ": {Rows: 2, Columns: []Vector{{Ints: []int64{1, 2}}, {Valid: []bool{true}, Ints: []int64{1, 2}}}},
	}
	for want, b := range cases {
		err := CheckBatch(s, b)
		if err == nil || !strings.Contains(err.Error()+" ", want) {
			t.Errorf("CheckBatch: %v, want it to say %q", err, want)
		}
	}
}
