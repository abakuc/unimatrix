package main

// JSON with the semantics of the retired Python tools: objects keep their key order,
// numbers keep their literal, equality follows Python (1 == 1.0 == true), and output
// matches json.dumps byte for byte (ensure_ascii, the default separators, indent=2
// and the compact separators).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"
)

type member struct {
	Key   string
	Value any
}

// object is a JSON object in insertion order with unique keys.
type object []member

func (o object) get(key string) (any, bool) {
	for _, m := range o {
		if m.Key == key {
			return m.Value, true
		}
	}
	return nil, false
}

func (o object) keys() map[string]bool {
	keys := map[string]bool{}
	for _, m := range o {
		keys[m.Key] = true
	}
	return keys
}

// hasExactly reports whether set(o) == names.
func (o object) hasExactly(names ...string) bool {
	if len(o) != len(names) {
		return false
	}
	keys := o.keys()
	for _, n := range names {
		if !keys[n] {
			return false
		}
	}
	return true
}

var errDuplicateField = errors.New("duplicate JSON field")

// parseJSON parses like json.loads. fromBytes allows a leading UTF-8 byte order mark,
// as json.loads does for bytes but not for str. strict refuses duplicate object keys
// at any depth; otherwise the last value wins in the first key's position.
func parseJSON(data []byte, fromBytes, strict bool) (any, error) {
	if fromBytes {
		data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	}
	if !utf8.Valid(data) {
		return nil, errors.New("JSON is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValue(dec, strict)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("extra data after JSON value")
	}
	return v, nil
}

func parseValue(dec *json.Decoder, strict bool) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			o := object{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, errors.New("JSON object key is not a string")
				}
				v, err := parseValue(dec, strict)
				if err != nil {
					return nil, err
				}
				replaced := false
				for i := range o {
					if o[i].Key == key {
						if strict {
							return nil, errDuplicateField
						}
						o[i].Value = v
						replaced = true
						break
					}
				}
				if !replaced {
					o = append(o, member{key, v})
				}
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return o, nil
		case '[':
			list := []any{}
			for dec.More() {
				v, err := parseValue(dec, strict)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return list, nil
		}
		return nil, errors.New("unexpected JSON delimiter")
	default:
		return tok, nil // nil, bool, string, json.Number
	}
}

// Field access with Python's failure modes: d[k] on a non-dict or a missing key fails.

func asObject(v any) (object, error) {
	o, ok := v.(object)
	if !ok {
		return nil, fmt.Errorf("expected a JSON object, got %s", typeName(v))
	}
	return o, nil
}

func index(v any, key string) (any, error) {
	o, err := asObject(v)
	if err != nil {
		return nil, err
	}
	value, ok := o.get(key)
	if !ok {
		return nil, fmt.Errorf("missing key %q", key)
	}
	return value, nil
}

// dget is d.get(key): d must be an object; a missing key gives nil (None).
func dget(v any, key string) (any, error) {
	o, err := asObject(v)
	if err != nil {
		return nil, err
	}
	value, _ := o.get(key)
	return value, nil
}

func asString(v any) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("expected a JSON string, got %s", typeName(v))
	}
	return s, nil
}

func asList(v any) ([]any, error) {
	l, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("expected a JSON array, got %s", typeName(v))
	}
	return l, nil
}

func typeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case json.Number:
		return "number"
	case []any:
		return "array"
	case object:
		return "object"
	}
	return fmt.Sprintf("%T", v)
}

// Numbers. Python parses an integer literal as an exact int and anything with a
// fraction or exponent as a float.

type pyNumber struct {
	isInt bool
	i     *big.Int
	f     float64
}

func numberOf(v any) (pyNumber, bool) {
	switch t := v.(type) {
	case bool:
		if t {
			return pyNumber{isInt: true, i: big.NewInt(1)}, true
		}
		return pyNumber{isInt: true, i: big.NewInt(0)}, true
	case int:
		return pyNumber{isInt: true, i: big.NewInt(int64(t))}, true
	case int64:
		return pyNumber{isInt: true, i: big.NewInt(t)}, true
	case json.Number:
		s := string(t)
		if !strings.ContainsAny(s, ".eE") {
			i, ok := new(big.Int).SetString(s, 10)
			if ok {
				return pyNumber{isInt: true, i: i}, true
			}
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			return pyNumber{}, false
		}
		return pyNumber{f: f}, true
	}
	return pyNumber{}, false
}

// cmpNumbers compares exactly, as Python compares int with float. ok is false when
// either side is NaN.
func cmpNumbers(a, b pyNumber) (int, bool) {
	if a.isInt && b.isInt {
		return a.i.Cmp(b.i), true
	}
	if !a.isInt && !b.isInt {
		switch {
		case math.IsNaN(a.f) || math.IsNaN(b.f):
			return 0, false
		case a.f < b.f:
			return -1, true
		case a.f > b.f:
			return 1, true
		}
		return 0, true
	}
	flip := 1
	if a.isInt {
		a, b = b, a
		flip = -1
	}
	// a is the float, b the int.
	switch {
	case math.IsNaN(a.f):
		return 0, false
	case math.IsInf(a.f, 1):
		return flip, true
	case math.IsInf(a.f, -1):
		return -flip, true
	}
	r := new(big.Rat)
	r.SetFloat64(a.f)
	return flip * r.Cmp(new(big.Rat).SetInt(b.i)), true
}

// pyEqual is Python == on parsed JSON values.
func pyEqual(a, b any) bool {
	if an, ok := numberOf(a); ok {
		bn, ok := numberOf(b)
		if !ok {
			return false
		}
		c, ok := cmpNumbers(an, bn)
		return ok && c == 0
	}
	switch x := a.(type) {
	case nil:
		return b == nil
	case string:
		y, ok := b.(string)
		return ok && x == y
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !pyEqual(x[i], y[i]) {
				return false
			}
		}
		return true
	case object:
		y, ok := b.(object)
		if !ok || len(x) != len(y) {
			return false
		}
		for _, m := range x {
			other, ok := y.get(m.Key)
			if !ok || !pyEqual(m.Value, other) {
				return false
			}
		}
		return true
	}
	return false
}

// truthy is Python bool() on a parsed JSON value.
func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case []any:
		return len(t) > 0
	case object:
		return len(t) > 0
	}
	if n, ok := numberOf(v); ok {
		if n.isInt {
			return n.i.Sign() != 0
		}
		return n.f != 0
	}
	return true
}

// pyStr is str() of a scalar JSON value, as an f-string or str() would format it.
func pyStr(v any) (string, error) {
	switch t := v.(type) {
	case nil:
		return "None", nil
	case bool:
		if t {
			return "True", nil
		}
		return "False", nil
	case string:
		return t, nil
	case int:
		return strconv.Itoa(t), nil
	case int64:
		return strconv.FormatInt(t, 10), nil
	case json.Number:
		n, ok := numberOf(t)
		if !ok {
			return "", errors.New("invalid JSON number")
		}
		return formatNumber(n, false), nil
	}
	return "", fmt.Errorf("refusing to format a JSON %s as text", typeName(v))
}

// formatNumber prints an int, or a float as repr() (forJSON: as json.dumps does).
func formatNumber(n pyNumber, forJSON bool) string {
	if n.isInt {
		return n.i.String()
	}
	f := n.f
	switch {
	case math.IsNaN(f):
		if forJSON {
			return "NaN"
		}
		return "nan"
	case math.IsInf(f, 1):
		if forJSON {
			return "Infinity"
		}
		return "inf"
	case math.IsInf(f, -1):
		if forJSON {
			return "-Infinity"
		}
		return "-inf"
	}
	return floatRepr(f)
}

// floatRepr is Python's repr(float): the shortest round-trip digits, in positional
// notation when the decimal exponent is in [-4, 16), otherwise scientific.
func floatRepr(f float64) string {
	sci := strconv.FormatFloat(f, 'e', -1, 64) // e.g. -1.2345e+06
	mantissa, expText, _ := strings.Cut(sci, "e")
	exp, _ := strconv.Atoi(expText)
	if exp < -4 || exp >= 16 {
		return sci
	}
	sign := ""
	if strings.HasPrefix(mantissa, "-") {
		sign, mantissa = "-", mantissa[1:]
	}
	digits := strings.Replace(mantissa, ".", "", 1)
	var out string
	if exp >= 0 {
		if len(digits) <= exp+1 {
			out = digits + strings.Repeat("0", exp+1-len(digits)) + ".0"
		} else {
			out = digits[:exp+1] + "." + digits[exp+1:]
		}
	} else {
		out = "0." + strings.Repeat("0", -exp-1) + digits
	}
	return sign + out
}

// Output.

type dumpStyle int

const (
	styleDefault dumpStyle = iota // json.dumps(v): ", " and ": "
	styleIndent2                  // json.dumps(v, indent=2)
	styleCompact                  // json.dumps(v, separators=(",", ":"))
)

func dumps(v any, style dumpStyle) string {
	var b strings.Builder
	writeValue(&b, v, style, 0)
	return b.String()
}

func writeValue(b *strings.Builder, v any, style dumpStyle, depth int) {
	item, kv := ", ", ": "
	switch style {
	case styleIndent2:
		item = ","
	case styleCompact:
		item, kv = ",", ":"
	}
	newline := func(d int) {
		if style == styleIndent2 {
			b.WriteString("\n")
			b.WriteString(strings.Repeat("  ", d))
		}
	}
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		writeString(b, t)
	case int, int64, json.Number:
		n, ok := numberOf(t)
		if !ok {
			panic("invalid JSON number")
		}
		b.WriteString(formatNumber(n, true))
	case []any:
		if len(t) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteString("[")
		for i, e := range t {
			if i > 0 {
				b.WriteString(item)
			}
			newline(depth + 1)
			writeValue(b, e, style, depth+1)
		}
		newline(depth)
		b.WriteString("]")
	case object:
		if len(t) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteString("{")
		for i, m := range t {
			if i > 0 {
				b.WriteString(item)
			}
			newline(depth + 1)
			writeString(b, m.Key)
			b.WriteString(kv)
			writeValue(b, m.Value, style, depth+1)
		}
		newline(depth)
		b.WriteString("}")
	default:
		panic(fmt.Sprintf("cannot encode %T", v))
	}
}

// writeString escapes like json.dumps with ensure_ascii=True: everything outside
// printable ASCII becomes \uXXXX (UTF-16, lower-case hex).
func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			switch {
			case r >= 0x20 && r <= 0x7e:
				b.WriteRune(r)
			case r > 0xffff:
				r -= 0x10000
				fmt.Fprintf(b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
			default:
				fmt.Fprintf(b, `\u%04x`, r)
			}
		}
	}
	b.WriteByte('"')
}
