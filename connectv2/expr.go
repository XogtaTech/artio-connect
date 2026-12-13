// SPDX-License-Identifier: Apache-2.0

package connectv2

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
)

// Op is what an Expr does.
type Op string

// The operators a filter is made of. There is deliberately no NOT: without
// it a predicate is monotone, so SQL's unknown can be treated as false at
// every level and still give SQL's answer, which is what lets a connector
// translate a filter to its source's own language without a truth table.
const (
	OpEq        Op = "eq" // column = value
	OpNe        Op = "ne" // column <> value
	OpLt        Op = "lt" // column < value
	OpLe        Op = "le" // column <= value
	OpGt        Op = "gt" // column > value
	OpGe        Op = "ge" // column >= value
	OpIn        Op = "in" // column IN (values...)
	OpIsNull    Op = "is_null"
	OpIsNotNull Op = "is_not_null"
	OpAnd       Op = "and" // every arg
	OpOr        Op = "or"  // at least one arg
)

// Expr is a predicate over one row: a comparison of a column with literals,
// a null test, or an AND or OR of other predicates.
//
// The meaning is SQL's WHERE, pinned down where SQL leaves room:
//
//   - A comparison, or IN, with a null column value is false — NE included.
//     IS NULL is the only way to select nulls.
//   - Numbers compare by value. float64 follows IEEE 754: a NaN is neither
//     less than, greater than nor equal to anything, so every comparison with
//     one is false except NE, which is true. Decimals compare numerically
//     whatever their scales.
//   - Strings compare by their UTF-8 bytes — a binary collation. A source
//     whose comparison is a different collation (case-insensitive, linguistic)
//     must not report an ordering or equality on strings as applied; it reports
//     it unapplied and the platform evaluates it.
//   - Bytes compare bytewise, bools false before true, dates, times and
//     zone-less timestamps by their value, and timestamps with a zone by the
//     instant, whatever the offsets.
//
// Eval is the definition; a connector that reports a filter applied promises
// exactly the rows Eval would keep.
type Expr struct {
	Op     Op      `json:"op"`
	Column string  `json:"column,omitempty"`
	Value  Value   `json:"value"`
	Values []Value `json:"values,omitempty"`
	Args   []Expr  `json:"args,omitempty"`
}

// Eq and the functions after it build predicates.
func Eq(col string, v Value) Expr { return Expr{Op: OpEq, Column: col, Value: v} }

// Ne is column <> v.
func Ne(col string, v Value) Expr { return Expr{Op: OpNe, Column: col, Value: v} }

// Lt is column < v.
func Lt(col string, v Value) Expr { return Expr{Op: OpLt, Column: col, Value: v} }

// Le is column <= v.
func Le(col string, v Value) Expr { return Expr{Op: OpLe, Column: col, Value: v} }

// Gt is column > v.
func Gt(col string, v Value) Expr { return Expr{Op: OpGt, Column: col, Value: v} }

// Ge is column >= v.
func Ge(col string, v Value) Expr { return Expr{Op: OpGe, Column: col, Value: v} }

// In is column IN (vs...). With no values it is false.
func In(col string, vs ...Value) Expr { return Expr{Op: OpIn, Column: col, Values: vs} }

// IsNull is column IS NULL.
func IsNull(col string) Expr { return Expr{Op: OpIsNull, Column: col} }

// IsNotNull is column IS NOT NULL.
func IsNotNull(col string) Expr { return Expr{Op: OpIsNotNull, Column: col} }

// And is true when every arg is.
func And(args ...Expr) Expr { return Expr{Op: OpAnd, Args: args} }

// Or is true when any arg is.
func Or(args ...Expr) Expr { return Expr{Op: OpOr, Args: args} }

// maxExprNodes bounds a predicate a connector or platform will accept, so
// that one arriving over the wire cannot recurse without limit.
const (
	maxExprDepth = 32
	maxExprNodes = 10_000
)

// Check holds a predicate to the schema it will run against: columns that
// exist, literals of the column's kind and valid for it (a decimal literal in
// canonical text with the fewest digits), AND and OR with at least one
// argument, no member that its operator does not use.
func (e Expr) Check(s Schema) error {
	nodes := 0
	return e.check(s, 0, &nodes)
}

func (e Expr) check(s Schema, depth int, nodes *int) error {
	*nodes++
	if depth > maxExprDepth || *nodes > maxExprNodes {
		return fmt.Errorf("a filter deeper than %d or larger than %d nodes", maxExprDepth, maxExprNodes)
	}
	switch e.Op {
	case OpAnd, OpOr:
		if len(e.Args) == 0 {
			return fmt.Errorf("%s with no arguments", e.Op)
		}
		if e.Column != "" || !e.Value.IsNull() || e.Values != nil {
			return fmt.Errorf("%s takes only arguments", e.Op)
		}
		for _, a := range e.Args {
			if err := a.check(s, depth+1, nodes); err != nil {
				return err
			}
		}
		return nil
	case OpEq, OpNe, OpLt, OpLe, OpGt, OpGe, OpIn, OpIsNull, OpIsNotNull:
	default:
		return fmt.Errorf("%q is not an operator", string(e.Op))
	}
	if e.Args != nil {
		return fmt.Errorf("%s takes no arguments", e.Op)
	}
	i := s.Index(e.Column)
	if i < 0 {
		return fmt.Errorf("the filter names column %q, which the source does not have", e.Column)
	}
	t := literalType(s.Columns[i].Type)
	lit := func(v Value) error {
		if v.IsNull() {
			return fmt.Errorf("%s %s with a null literal; use is_null", e.Column, e.Op)
		}
		if err := checkValue(v, t); err != nil {
			return fmt.Errorf("the literal compared with %q: %w", e.Column, err)
		}
		return nil
	}
	switch e.Op {
	case OpIsNull, OpIsNotNull:
		if !e.Value.IsNull() || e.Values != nil {
			return fmt.Errorf("%s takes no literal", e.Op)
		}
	case OpIn:
		if !e.Value.IsNull() {
			return errors.New("in takes values, not value")
		}
		*nodes += len(e.Values)
		for _, v := range e.Values {
			if err := lit(v); err != nil {
				return err
			}
		}
	default:
		if e.Values != nil {
			return fmt.Errorf("%s takes value, not values", e.Op)
		}
		return lit(e.Value)
	}

	return nil
}

// literalType is the type a literal compared with a column of type t is held
// to: a decimal literal has its own scale, so it is written with the fewest
// digits rather than at the column's.
func literalType(t Type) Type {
	if t.Kind == KindDecimal {
		return Type{Kind: KindDecimal}
	}

	return t
}

// Columns lists the columns a predicate reads, each once, in the order they
// first appear.
func (e Expr) Columns() []string {
	var out []string
	seen := map[string]bool{}
	var walk func(Expr)
	walk = func(x Expr) {
		if x.Column != "" && !seen[x.Column] {
			seen[x.Column] = true
			out = append(out, x.Column)
		}
		for _, a := range x.Args {
			walk(a)
		}
	}
	walk(e)

	return out
}

func (e Expr) String() string {
	switch e.Op {
	case OpAnd, OpOr:
		parts := make([]string, len(e.Args))
		for i, a := range e.Args {
			parts[i] = a.String()
		}
		return "(" + strings.Join(parts, " "+strings.ToUpper(string(e.Op))+" ") + ")"
	case OpIsNull:
		return e.Column + " IS NULL"
	case OpIsNotNull:
		return e.Column + " IS NOT NULL"
	case OpIn:
		parts := make([]string, len(e.Values))
		for i, v := range e.Values {
			parts[i] = v.String()
		}
		return e.Column + " IN (" + strings.Join(parts, ", ") + ")"
	}
	sym := map[Op]string{OpEq: "=", OpNe: "<>", OpLt: "<", OpLe: "<=", OpGt: ">", OpGe: ">="}[e.Op]

	return e.Column + " " + sym + " " + e.Value.String()
}

func (v Value) String() string {
	if v.IsNull() {
		return "NULL"
	}
	s, err := FormatText(v, literalType(Type{Kind: v.Kind}))
	if err != nil {
		return fmt.Sprintf("<%s: %v>", v.Kind, err)
	}
	if v.Kind == KindString || v.Kind == KindBytes || v.Kind == KindDecimal {
		return fmt.Sprintf("%s %q", v.Kind, s)
	}

	return string(v.Kind) + " " + s
}

// A Predicate is a compiled Expr: it reports whether row i of a batch read
// with the schema it was compiled against satisfies it.
type Predicate func(b *Batch, i int) bool

// Compile checks e against s and returns its Predicate.
func Compile(e Expr, s Schema) (Predicate, error) {
	if err := e.Check(s); err != nil {
		return nil, err
	}

	return compile(e, s), nil
}

func compile(e Expr, s Schema) Predicate {
	switch e.Op {
	case OpAnd, OpOr:
		args := make([]Predicate, len(e.Args))
		for i, a := range e.Args {
			args[i] = compile(a, s)
		}
		if e.Op == OpAnd {
			return func(b *Batch, i int) bool {
				for _, p := range args {
					if !p(b, i) {
						return false
					}
				}
				return true
			}
		}
		return func(b *Batch, i int) bool {
			for _, p := range args {
				if p(b, i) {
					return true
				}
			}
			return false
		}
	}
	col := s.Index(e.Column)
	t := s.Columns[col].Type
	switch e.Op {
	case OpIsNull:
		return func(b *Batch, i int) bool { return b.Columns[col].IsNull(i) }
	case OpIsNotNull:
		return func(b *Batch, i int) bool { return !b.Columns[col].IsNull(i) }
	case OpIn:
		vals := e.Values
		return func(b *Batch, i int) bool {
			if b.Columns[col].IsNull(i) {
				return false
			}
			got := b.Value(t, col, i)
			for _, v := range vals {
				if c, ok := compareValues(got, v); ok && c == 0 {
					return true
				}
			}
			return false
		}
	}
	lit, op := e.Value, e.Op

	return func(b *Batch, i int) bool {
		if b.Columns[col].IsNull(i) {
			return false
		}
		c, ok := compareValues(b.Value(t, col, i), lit)
		if !ok {
			return op == OpNe // NaN: unequal to everything
		}
		switch op {
		case OpEq:
			return c == 0
		case OpNe:
			return c != 0
		case OpLt:
			return c < 0
		case OpLe:
			return c <= 0
		case OpGt:
			return c > 0
		default:
			return c >= 0
		}
	}
}

// Eval reports whether one row, given as Values parallel to s, satisfies e.
// It is the reference meaning of a filter. It panics on an e that Check
// refuses.
func Eval(e Expr, s Schema, row []Value) bool {
	b := NewBatch(s, 1)
	if err := b.AppendRow(s, row); err != nil {
		panic(err)
	}
	p, err := Compile(e, s)
	if err != nil {
		panic(err)
	}

	return p(b, 0)
}

// compareValues orders two non-null values of the same kind. ok is false
// when they are unordered: a NaN.
func compareValues(a, b Value) (int, bool) {
	switch a.Kind {
	case KindBool:
		return cmpBool(a.Bool, b.Bool), true
	case KindInt64, KindDate, KindTime:
		return cmp3(a.Int, b.Int), true
	case KindFloat64:
		if math.IsNaN(a.Float) || math.IsNaN(b.Float) {
			return 0, false
		}
		return cmp3(a.Float, b.Float), true
	case KindDecimal:
		return compareDecimal(a.Str, b.Str), true
	case KindString:
		return strings.Compare(a.Str, b.Str), true
	case KindBytes:
		return bytes.Compare(a.Bytes, b.Bytes), true
	case KindTimestamp, KindTimestampTZ:
		return a.Time.Compare(b.Time), true
	}

	return 0, false
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case !a:
		return -1
	}

	return 1
}

func cmp3[T int64 | float64](a, b T) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}

	return 0
}

// The JSON form of a Value: {"kind": "...", "text": "..."} with the text in
// its canonical form (decimals with the fewest digits), or null. It is how a
// literal crosses process protocol 2.

type wireValue struct {
	Kind Kind   `json:"kind"`
	Text string `json:"text"`
}

// MarshalJSON writes v as {"kind","text"}, or null.
func (v Value) MarshalJSON() ([]byte, error) {
	if v.IsNull() {
		return []byte("null"), nil
	}
	text, err := FormatText(v, literalType(Type{Kind: v.Kind}))
	if err != nil {
		return nil, err
	}

	return json.Marshal(wireValue{Kind: v.Kind, Text: text})
}

// UnmarshalJSON reads what MarshalJSON writes, refusing text that is not
// the canonical form for its kind.
func (v *Value) UnmarshalJSON(data []byte) error {
	if string(bytes.TrimSpace(data)) == "null" {
		*v = Value{}
		return nil
	}
	var w wireValue
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	if w.Kind == "" {
		return errors.New("a value with no kind")
	}
	parsed, err := ParseText(w.Text, literalType(Type{Kind: w.Kind}))
	if err != nil {
		return err
	}
	*v = parsed

	return nil
}
