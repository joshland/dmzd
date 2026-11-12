// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"math"
	"strconv"
	"strings"
)

// COMPATIBILITY SHIM (A-7): Python json.dumps byte compatibility for the guard's files and answers. New code must not use it; a new message uses encoding/json.
//
// The guard's files and answers were written by Python's json.dumps (default separators ", " and ": ", ensure_ascii, insertion order, float repr).
// 11.10.1 says only the signature over the bytes as sent matters, but 11.10.3 and 11.10.4 are compared with the formula's output, so the encoder
// reproduces it.

type kv struct {
	k string
	v any
}

// obj is a JSON object with a fixed key order.
type obj []kv

// raw is already-encoded JSON.
type raw string

func pyEncode(v any) string {
	var b strings.Builder
	pyWrite(&b, v)
	return b.String()
}

func pyWrite(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case float64:
		b.WriteString(pyFloat(x))
	case string:
		pyString(b, x)
	case *string:
		if x == nil {
			b.WriteString("null")
		} else {
			pyString(b, *x)
		}
	case *bool:
		if x == nil {
			b.WriteString("null")
		} else {
			pyWrite(b, *x)
		}
	case *float64:
		if x == nil {
			b.WriteString("null")
		} else {
			pyWrite(b, *x)
		}
	case raw:
		b.WriteString(string(x))
	case []float64:
		b.WriteByte('[')
		for i, f := range x {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(pyFloat(f))
		}
		b.WriteByte(']')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteString(", ")
			}
			pyWrite(b, e)
		}
		b.WriteByte(']')
	case obj:
		b.WriteByte('{')
		for i, p := range x {
			if i > 0 {
				b.WriteString(", ")
			}
			pyString(b, p.k)
			b.WriteString(": ")
			pyWrite(b, p.v)
		}
		b.WriteByte('}')
	default:
		panic("pyjson: unsupported type")
	}
}

func pyString(b *strings.Builder, s string) {
	const hex = "0123456789abcdef"
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20 || (r >= 0x7f && r < 0x10000):
			if r == 0x7f {
				b.WriteRune(r) // json.dumps leaves DEL alone
				continue
			}
			b.WriteString(`\u`)
			b.WriteByte(hex[r>>12&15])
			b.WriteByte(hex[r>>8&15])
			b.WriteByte(hex[r>>4&15])
			b.WriteByte(hex[r&15])
		case r >= 0x10000:
			r -= 0x10000
			hi, lo := 0xd800+(r>>10), 0xdc00+(r&0x3ff)
			for _, u := range []rune{hi, lo} {
				b.WriteString(`\u`)
				b.WriteByte(hex[u>>12&15])
				b.WriteByte(hex[u>>8&15])
				b.WriteByte(hex[u>>4&15])
				b.WriteByte(hex[u&15])
			}
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}

// pyFloat is Python's repr(float): the shortest round-trip digits, fixed notation for exponents -4 to 15, else scientific; always a "." or "e" in
// the fixed form ("3.0").
func pyFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64)
	i := strings.IndexByte(e, 'e')
	exp, _ := strconv.Atoi(e[i+1:])
	if exp < -4 || exp >= 16 {
		return e
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.ContainsAny(s, ".") {
		s += ".0"
	}
	return s
}
