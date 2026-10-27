// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
)

// jkv is one member of a jobj; jobj is a JSON object that keeps its key order, as a Python dict does.
type jkv struct {
	K string
	V any
}
type jobj []jkv

// jsonIndent writes v the way Python's json.dumps(v, indent=2) does: ", " is not used, items end with "," and a newline,
// keys are followed by ": ", empty containers are [] and {}, and non-ASCII is escaped (ensure_ascii).
// Supported values: jobj, []any, []jobj, string, bool, int, int64.
func jsonIndent(v any) string {
	var b strings.Builder
	jsonWrite(&b, v, 0)
	return b.String()
}

func jsonWrite(b *strings.Builder, v any, level int) {
	pad := strings.Repeat("  ", level+1)
	switch x := v.(type) {
	case jobj:
		if len(x) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteString("{\n")
		for i, kv := range x {
			if i > 0 {
				b.WriteString(",\n")
			}
			b.WriteString(pad)
			b.WriteString(jsonString(kv.K))
			b.WriteString(": ")
			jsonWrite(b, kv.V, level+1)
		}
		b.WriteString("\n" + strings.Repeat("  ", level) + "}")
	case []any:
		if len(x) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteString("[\n")
		for i, e := range x {
			if i > 0 {
				b.WriteString(",\n")
			}
			b.WriteString(pad)
			jsonWrite(b, e, level+1)
		}
		b.WriteString("\n" + strings.Repeat("  ", level) + "]")
	case string:
		b.WriteString(jsonString(x))
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	default:
		panic(fmt.Sprintf("render: cannot write %T as JSON", v))
	}
}

func jsonString(s string) string {
	var b strings.Builder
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
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		case r < 0x7f || r == 0x7f:
			b.WriteRune(r)
		case r > 0xffff:
			a, c := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, a, c)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
