// SPDX-License-Identifier: GPL-2.0-only

package fw

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// obj is a JSON object that keeps its key order (the formula's dict), for the fallback text of an operand (json.dumps of the object).
type obj struct {
	keys []string
	vals map[string]any
}

func (o *obj) get(k string) (any, bool) { v, ok := o.vals[k]; return v, ok }
func (o *obj) has(k string) bool        { _, ok := o.vals[k]; return ok }

// decode reads one JSON value: objects as *obj, arrays as []any, numbers as json.Number, strings, bools, nil.
func decode(r io.Reader) (any, error) {
	d := json.NewDecoder(r)
	d.UseNumber()
	v, err := value(d)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data")
	}
	return v, nil
}

func value(d *json.Decoder) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t := t.(type) {
	case json.Delim:
		switch t {
		case '{':
			o := &obj{vals: map[string]any{}}
			for d.More() {
				kt, err := d.Token()
				if err != nil {
					return nil, err
				}
				v, err := value(d)
				if err != nil {
					return nil, err
				}
				k := kt.(string)
				if _, dup := o.vals[k]; !dup {
					o.keys = append(o.keys, k)
				}
				o.vals[k] = v
			}
			_, err := d.Token()
			return o, err
		case '[':
			l := []any{}
			for d.More() {
				v, err := value(d)
				if err != nil {
					return nil, err
				}
				l = append(l, v)
			}
			_, err := d.Token()
			return l, err
		}
	}
	return t, nil
}

// pyStr is Python's str() of a decoded JSON scalar.
func pyStr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case bool:
		if x {
			return "True"
		}
		return "False"
	case json.Number:
		return x.String()
	case string:
		return x
	}
	if _, ok := v.(*obj); ok {
		return pyDump(v)
	}
	if _, ok := v.([]any); ok {
		return pyDump(v)
	}
	return fmt.Sprint(v)
}

// pyDump is json.dumps(x, separators=(",", ":")).
func pyDump(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(x)
	case json.Number:
		return x.String()
	case string:
		return pyQuote(x)
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = pyDump(e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case *obj:
		parts := make([]string, len(x.keys))
		for i, k := range x.keys {
			parts[i] = pyQuote(k) + ":" + pyDump(x.vals[k])
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	return ""
}

func pyQuote(s string) string {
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
		case r < 0x20 || (r > 0x7e && r < 0x10000):
			fmt.Fprintf(&b, `\u%04x`, r)
		case r >= 0x10000:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// pyRepr is Python's repr() of a str.
func pyRepr(s string) string {
	q := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		q = '"'
	}
	var b strings.Builder
	b.WriteByte(q)
	for _, r := range s {
		switch {
		case r == rune(q) || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == ' ' || unicode.IsPrint(r):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	b.WriteByte(q)
	return b.String()
}

func str(o *obj, k string) string {
	v, _ := o.get(k)
	s, _ := v.(string)
	return s
}

// operand is the formula's _operand.
func operand(x any) string {
	switch v := x.(type) {
	case *obj:
		if p, ok := v.get("payload"); ok {
			if po, ok := p.(*obj); ok {
				return strings.TrimSpace(str(po, "protocol") + " " + str(po, "field"))
			}
		}
		if m, ok := v.get("meta"); ok {
			if mo, ok := m.(*obj); ok {
				return pyStr(mo.vals["key"])
			}
		}
		if ct, ok := v.get("ct"); ok {
			if co, ok := ct.(*obj); ok {
				return "ct " + pyStr(co.vals["key"])
			}
		}
		if s, ok := v.get("set"); ok {
			return setOf(s)
		}
		if p, ok := v.get("prefix"); ok {
			if po, ok := p.(*obj); ok {
				return pyStr(po.vals["addr"]) + "/" + pyStr(po.vals["len"])
			}
		}
		if r, ok := v.get("range"); ok {
			if l, ok := r.([]any); ok {
				parts := make([]string, len(l))
				for i, e := range l {
					parts[i] = pyStr(e)
				}
				return strings.Join(parts, "-")
			}
		}
		if e, ok := v.get("elem"); ok {
			if eo, ok := e.(*obj); ok {
				return operand(eo.vals["val"])
			}
		}
		return pyDump(v)
	case []any:
		return setOf(v)
	}
	return pyStr(x)
}

func setOf(x any) string {
	l, _ := x.([]any)
	parts := make([]string, len(l))
	for i, e := range l {
		parts[i] = operand(e)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

var verdicts = []string{"accept", "drop", "reject", "return", "masquerade", "jump", "goto", "snat", "dnat", "redirect", "log", "queue", "continue"}

// describe is the formula's describe_rule: the matches then the verdict, and the counter object.
func describe(rule *obj) (string, *obj) {
	var parts []string
	verdict := ""
	var counter *obj
	exprs, _ := rule.vals["expr"].([]any)
	for _, ev := range exprs {
		e, ok := ev.(*obj)
		if !ok {
			continue
		}
		switch {
		case e.has("match"):
			mm, _ := e.vals["match"].(*obj)
			if mm == nil {
				continue
			}
			op := "=="
			if v, ok := mm.get("op"); ok {
				op = pyStr(v)
			}
			pre := ""
			if op != "==" {
				pre = op + " "
			}
			parts = append(parts, operand(mm.vals["left"])+" "+pre+operand(mm.vals["right"]))
		case e.has("counter"):
			counter, _ = e.vals["counter"].(*obj)
		default:
			for _, v := range verdicts {
				if !e.has(v) {
					continue
				}
				arg, _ := e.vals[v].(*obj)
				switch {
				case arg != nil && arg.has("target"):
					verdict = v + " " + pyStr(arg.vals["target"])
				case v == "log" && arg != nil:
					verdict = "log"
					if p, ok := arg.vals["prefix"]; ok && truthy(p) {
						verdict += " " + pyRepr(pyStr(p))
					}
				default:
					verdict = v
				}
				break
			}
		}
	}
	text := strings.Join(parts, " ")
	if verdict != "" {
		if text != "" {
			text += " "
		}
		text += verdict
	}
	if text == "" {
		text = "(no match)"
	}
	return text, counter
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case json.Number:
		f, _ := x.Float64()
		return f != 0
	case []any:
		return len(x) > 0
	case *obj:
		return len(x.keys) > 0
	}
	return true
}

// Row is one counter of `fw counters`.
type Row struct {
	Chain   string
	Handle  int64
	Packets int64
	Bytes   int64
	Text    string
	Detail  string
}

func num(o *obj, k string) int64 {
	v, ok := o.get(k)
	if !ok {
		return 0
	}
	if n, ok := v.(json.Number); ok {
		if i, err := n.Int64(); err == nil {
			return i
		}
		f, _ := n.Float64()
		return int64(f)
	}
	return 0
}

// ParseCounters is R-CLI-13: every rule with a counter expression, and every named counter object.
func ParseCounters(doc any) []Row {
	var rows []Row
	top, _ := doc.(*obj)
	if top == nil {
		return nil
	}
	items, _ := top.vals["nftables"].([]any)
	for _, iv := range items {
		item, _ := iv.(*obj)
		if item == nil {
			continue
		}
		switch {
		case item.has("rule"):
			r, _ := item.vals["rule"].(*obj)
			if r == nil {
				continue
			}
			text, c := describe(r)
			if c == nil {
				continue
			}
			row := Row{Chain: str(r, "chain"), Handle: num(r, "handle"), Packets: num(c, "packets"), Bytes: num(c, "bytes"), Text: text}
			if cm, ok := r.vals["comment"]; ok && truthy(cm) {
				row.Text, row.Detail = pyStr(cm), text
			}
			rows = append(rows, row)
		case item.has("counter"):
			c, _ := item.vals["counter"].(*obj)
			if c == nil {
				continue
			}
			rows = append(rows, Row{Chain: "-", Handle: num(c, "handle"), Packets: num(c, "packets"), Bytes: num(c, "bytes"), Text: "named counter " + pyStr(c.vals["name"])})
		}
	}
	return rows
}

// SortCounters puts the non-zero counters first, then by packets descending, chain and handle.
func SortCounters(rows []Row) []Row {
	out := append([]Row(nil), rows...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.Packets == 0) != (b.Packets == 0) {
			return b.Packets == 0
		}
		if a.Packets != b.Packets {
			return a.Packets > b.Packets
		}
		if a.Chain != b.Chain {
			return a.Chain < b.Chain
		}
		return a.Handle < b.Handle
	})
	return out
}

func parseJSON(b []byte) (any, error) { return decode(bytes.NewReader(b)) }
