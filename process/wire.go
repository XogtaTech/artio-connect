// SPDX-License-Identifier: Apache-2.0

package process

import (
	"errors"
	"fmt"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/connectv2"
)

// The messages of protocol v1, as JSON. PROTOCOL.md is the normative
// description; these types are its Go spelling.

// describeReply is what `<exe> describe` prints.
type describeReply struct {
	Protocol   *int            `json:"protocol"`
	Connectors []describeEntry `json:"connectors"`

	// Protocols lists every version the executable speaks. Protocol 2
	// added it; a v1 platform ignores it and reads Protocol, which stays 1.
	Protocols []int `json:"protocols,omitempty"`
}

type describeEntry struct {
	Kind     string `json:"kind"`
	Describe string `json:"describe"`
	Tables   bool   `json:"tables"`
	Keys     bool   `json:"keys"`

	// V2 is present for a kind with a native v2 side (protocol 2).
	V2 *describeV2 `json:"v2,omitempty"`
}

// request is the one JSON object the platform writes to a connector's stdin
// for open, tables and keys.
type request struct {
	Protocol   int               `json:"protocol"`
	Kind       string            `json:"kind"`
	Location   string            `json:"location"`
	Options    map[string]string `json:"options"`
	Credential *string           `json:"credential,omitempty"`
	Request    requestDetail     `json:"request"`

	// Protocol 2 only: the read for plan and open, and for open the split,
	// where to resume, and the most rows a batch frame may hold.
	Read      *connectv2.ReadRequest `json:"read,omitempty"`
	Split     *connectv2.Split       `json:"split,omitempty"`
	Resume    []byte                 `json:"resume,omitempty"`
	BatchRows int                    `json:"batch_rows,omitempty"`
}

// requestDetail carries TablesRequest and KeysRequest. One struct for both,
// so that a field either of them gains later is one field here.
type requestDetail struct {
	Schema string   `json:"schema,omitempty"`
	Tables []string `json:"tables,omitempty"`
}

// control is every object line on an open stream: the columns line first,
// then exactly one terminal line. Pointers, so that a member that is absent
// can be told from one that is empty or false.
type control struct {
	Columns *[]string `json:"columns"`
	EOF     *bool     `json:"eof"`
	Error   *string   `json:"error"`
}

type tablesReply struct {
	Tables []wireTable `json:"tables"`
	Error  *string     `json:"error"`
}

type wireTable struct {
	Schema string `json:"schema"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
}

type keysReply struct {
	Keys  []wireKeys `json:"keys"`
	Error *string    `json:"error"`
}

type wireKeys struct {
	Schema     string   `json:"schema"`
	Name       string   `json:"name"`
	PrimaryKey []string `json:"primary_key"`
	NotNull    []string `json:"not_null"`
}

func toWireTables(in []connect.Table) []wireTable {
	out := make([]wireTable, len(in))
	for i, t := range in {
		out[i] = wireTable{Schema: t.Schema, Name: t.Name, Kind: t.Kind}
	}

	return out
}

func fromWireTables(in []wireTable) []connect.Table {
	out := make([]connect.Table, len(in))
	for i, t := range in {
		out[i] = connect.Table{Schema: t.Schema, Name: t.Name, Kind: t.Kind}
	}

	return out
}

func toWireKeys(in []connect.TableKeys) []wireKeys {
	out := make([]wireKeys, len(in))
	for i, k := range in {
		out[i] = wireKeys{Schema: k.Schema, Name: k.Name, PrimaryKey: nonNil(k.PrimaryKey), NotNull: nonNil(k.NotNull)}
	}

	return out
}

func fromWireKeys(in []wireKeys) []connect.TableKeys {
	out := make([]connect.TableKeys, len(in))
	for i, k := range in {
		out[i] = connect.TableKeys{Schema: k.Schema, Name: k.Name, PrimaryKey: k.PrimaryKey, NotNull: k.NotNull}
	}

	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}

	return s
}

// appendRow writes one row line: a JSON array with a string for each
// present value and null for each absent one, then a newline.
//
// Hand-written rather than encoding/json for two reasons. Speed: a row is the
// unit a source produces millions of, and reflection per row cost several
// times what the connector itself did. And honesty: encoding/json replaces
// bytes that are not UTF-8 with U+FFFD, which would deliver a different value
// than the connector produced without anybody being told. JSON cannot carry
// those bytes at all, so a value that is not UTF-8 is an error naming its
// column.
func appendRow(dst []byte, cols []string, values []string, present []bool) ([]byte, error) {
	dst = append(dst, '[')
	for i := range values {
		if i > 0 {
			dst = append(dst, ',')
		}
		if !present[i] {
			dst = append(dst, "null"...)
			continue
		}
		if !utf8.ValidString(values[i]) {
			return dst, fmt.Errorf("column %q holds a value that is not UTF-8 text; protocol v1 "+
				"carries text, so encode binary values as the contract's lowercase hex", cols[i])
		}
		dst = appendString(dst, values[i])
	}

	return append(dst, ']', '\n'), nil
}

const hexDigits = "0123456789abcdef"

// appendString quotes valid UTF-8 as a JSON string, escaping only what JSON
// requires: the quote, the backslash and the control characters. A newline
// inside a value therefore never ends a line.
func appendString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' {
			continue
		}
		dst = append(dst, s[start:i]...)
		switch c {
		case '"', '\\':
			dst = append(dst, '\\', c)
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\r':
			dst = append(dst, '\\', 'r')
		case '\t':
			dst = append(dst, '\\', 't')
		default:
			dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
		}
		start = i + 1
	}
	dst = append(dst, s[start:]...)

	return append(dst, '"')
}

var errMalformedRow = errors.New("not a JSON array of strings and nulls")

// decodeRow parses one row line (without its newline) into values and
// present, which it fills and returns resized to the row's width.
//
// line is a string the caller made once for the whole line, and a value
// with no escapes is a substring of it: one allocation a row rather than one
// a value, which is most of what reading a million rows costs.
//
// It accepts any JSON array of strings and nulls — whitespace, every escape
// — because the protocol is not only for connectors built with Serve, and
// refuses anything else, including text that is not UTF-8 and a lone UTF-16
// surrogate, either of which would otherwise arrive as a value the connector
// never sent.
func decodeRow(line string, values []string, present []bool) ([]string, []bool, error) {
	values, present = values[:0], present[:0]
	if !utf8.ValidString(line) {
		return values, present, errors.New("the line is not UTF-8")
	}
	i := skipSpace(line, 0)
	if i >= len(line) || line[i] != '[' {
		return values, present, errMalformedRow
	}
	i = skipSpace(line, i+1)
	if i < len(line) && line[i] == ']' {
		if skipSpace(line, i+1) != len(line) {
			return values, present, errMalformedRow
		}
		return values, present, nil
	}
	for {
		if i >= len(line) {
			return values, present, errMalformedRow
		}
		switch line[i] {
		case 'n':
			if len(line)-i < 4 || line[i:i+4] != "null" {
				return values, present, errMalformedRow
			}
			values, present = append(values, ""), append(present, false)
			i += 4
		case '"':
			v, next, err := decodeString(line, i)
			if err != nil {
				return values, present, err
			}
			values, present = append(values, v), append(present, true)
			i = next
		default:
			return values, present, errMalformedRow
		}
		i = skipSpace(line, i)
		if i >= len(line) {
			return values, present, errMalformedRow
		}
		switch line[i] {
		case ',':
			i = skipSpace(line, i+1)
		case ']':
			if skipSpace(line, i+1) != len(line) {
				return values, present, errMalformedRow
			}
			return values, present, nil
		default:
			return values, present, errMalformedRow
		}
	}
}

func skipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
		i++
	}

	return i
}

// decodeString reads the JSON string starting at s[i] == '"', returning it
// and the index after its closing quote.
func decodeString(s string, i int) (string, int, error) {
	start := i + 1
	j := start
	for ; j < len(s); j++ {
		c := s[j]
		if c == '"' {
			return s[start:j], j + 1, nil // no escapes: a substring, no copy
		}
		if c == '\\' {
			break
		}
		if c < 0x20 {
			return "", 0, errors.New("a control character inside a string must be escaped")
		}
	}
	if j >= len(s) {
		return "", 0, errors.New("a string is not terminated")
	}
	buf := make([]byte, 0, j-start+16)
	buf = append(buf, s[start:j]...)
	for j < len(s) {
		c := s[j]
		switch {
		case c == '"':
			return string(buf), j + 1, nil
		case c < 0x20:
			return "", 0, errors.New("a control character inside a string must be escaped")
		case c != '\\':
			buf = append(buf, c)
			j++
			continue
		}
		if j+1 >= len(s) {
			return "", 0, errors.New("a string ends inside an escape")
		}
		e := s[j+1]
		j += 2
		switch e {
		case '"', '\\', '/':
			buf = append(buf, e)
		case 'b':
			buf = append(buf, '\b')
		case 'f':
			buf = append(buf, '\f')
		case 'n':
			buf = append(buf, '\n')
		case 'r':
			buf = append(buf, '\r')
		case 't':
			buf = append(buf, '\t')
		case 'u':
			r, n, err := decodeEscapedRune(s, j)
			if err != nil {
				return "", 0, err
			}
			buf = utf8.AppendRune(buf, r)
			j = n
		default:
			return "", 0, fmt.Errorf("%q is not a JSON escape", "\\"+string(e))
		}
	}

	return "", 0, errors.New("a string is not terminated")
}

// decodeEscapedRune reads the four hex digits after "\u" at s[j], and the
// low half of a surrogate pair when that is what they start.
func decodeEscapedRune(s string, j int) (rune, int, error) {
	hi, err := hex4(s, j)
	if err != nil {
		return 0, 0, err
	}
	j += 4
	r := rune(hi)
	if !utf16.IsSurrogate(r) {
		return r, j, nil
	}
	if r >= 0xdc00 || j+6 > len(s) || s[j] != '\\' || s[j+1] != 'u' {
		return 0, 0, errors.New("a \\u escape is half a surrogate pair")
	}
	lo, err := hex4(s, j+2)
	if err != nil {
		return 0, 0, err
	}
	pair := utf16.DecodeRune(r, rune(lo))
	if pair == utf8.RuneError {
		return 0, 0, errors.New("a \\u escape is half a surrogate pair")
	}

	return pair, j + 6, nil
}

func hex4(s string, j int) (uint16, error) {
	if j+4 > len(s) {
		return 0, errors.New("a \\u escape needs four hex digits")
	}
	n, err := strconv.ParseUint(s[j:j+4], 16, 16)
	if err != nil {
		return 0, errors.New("a \\u escape needs four hex digits")
	}

	return uint16(n), nil
}
