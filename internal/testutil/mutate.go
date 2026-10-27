// SPDX-License-Identifier: GPL-2.0-only

// Package testutil holds what the differential tests share: mutation of a loaded config and its writing as JSON (which is YAML).
package testutil

import (
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Case is one mutated document with a name that says what was changed.
type Case struct {
	Name string
	Doc  any
}

func keyStr(k any) string { return fmt.Sprint(k) }

// Marshal writes a loaded tree as JSON, which YAML reads back to the same values.
func Marshal(v any) []byte {
	var b strings.Builder
	var w func(v any)
	w = func(v any) {
		switch v := v.(type) {
		case *config.Map:
			b.WriteByte('{')
			for i, k := range v.Keys() {
				if i > 0 {
					b.WriteByte(',')
				}
				kb, _ := json.Marshal(keyStr(k))
				b.Write(kb)
				b.WriteByte(':')
				x, _ := v.Get(k)
				w(x)
			}
			b.WriteByte('}')
		case []any:
			b.WriteByte('[')
			for i, x := range v {
				if i > 0 {
					b.WriteByte(',')
				}
				w(x)
			}
			b.WriteByte(']')
		case int64:
			b.WriteString(strconv.FormatInt(v, 10))
		case *big.Int:
			b.WriteString(v.String())
		default:
			j, err := json.Marshal(v)
			if err != nil {
				panic(err)
			}
			b.Write(j)
		}
	}
	w(v)
	return []byte(b.String())
}

// Clone deep-copies a loaded tree.
func Clone(v any) any {
	switch v := v.(type) {
	case *config.Map:
		c := config.NewMap()
		for _, k := range v.Keys() {
			x, _ := v.Get(k)
			c.Set(k, Clone(x))
		}
		return c
	case []any:
		c := make([]any, len(v))
		for i, x := range v {
			c[i] = Clone(x)
		}
		return c
	}
	return v
}

type step struct {
	key any
	idx int
}

func walk(v any, path []step, visit func(path []step, v any)) {
	visit(path, v)
	switch v := v.(type) {
	case *config.Map:
		for _, k := range v.Keys() {
			x, _ := v.Get(k)
			walk(x, append(append([]step{}, path...), step{key: k, idx: -1}), visit)
		}
	case []any:
		for i, x := range v {
			walk(x, append(append([]step{}, path...), step{idx: i}), visit)
		}
	}
}

func descend(root any, path []step) any {
	cur := root
	for _, s := range path {
		switch c := cur.(type) {
		case *config.Map:
			cur, _ = c.Get(s.key)
		case []any:
			cur = c[s.idx]
		}
	}
	return cur
}

func replaceIn(root any, path []step, nv any) {
	if len(path) == 0 {
		return
	}
	last := path[len(path)-1]
	switch c := descend(root, path[:len(path)-1]).(type) {
	case *config.Map:
		c.Set(last.key, nv)
	case []any:
		c[last.idx] = nv
	}
}

// mutate returns a copy of root with the node at path replaced ("set"), removed ("del"), or with an unknown key added to the mapping there ("add").
func mutate(root any, path []step, op string, val any) any {
	root = Clone(root)
	if len(path) == 0 {
		if op == "set" {
			return val
		}
		if m, ok := root.(*config.Map); ok && op == "add" {
			m.Set("zz_unknown", val)
		}
		return root
	}
	last := path[len(path)-1]
	switch c := descend(root, path[:len(path)-1]).(type) {
	case *config.Map:
		switch op {
		case "set":
			c.Set(last.key, val)
		case "del":
			n := config.NewMap()
			for _, k := range c.Keys() {
				if k != last.key {
					x, _ := c.Get(k)
					n.Set(k, x)
				}
			}
			replaceIn(root, path[:len(path)-1], n)
		case "add":
			if sm, ok := descend(root, path).(*config.Map); ok {
				sm.Set("zz_unknown", val)
			}
		}
	case []any:
		if op == "set" {
			c[last.idx] = val
		} else if op == "del" {
			replaceIn(root, path[:len(path)-1], append(append([]any{}, c[:last.idx]...), c[last.idx+1:]...))
		}
	}
	return root
}

// Mutations lists copies of root with one node deleted, replaced by each of a set of odd values, or an unknown key added.
func Mutations(root any, base string) []Case {
	vals := []any{nil, int64(12345), "x", true, []any{}, config.NewMap(), "10.99.0.1/24", int64(-1), 1.5}
	var cases []Case
	walk(root, nil, func(path []step, v any) {
		label := func(op string, k int) string {
			var p []string
			for _, s := range path {
				if s.idx >= 0 {
					p = append(p, strconv.Itoa(s.idx))
				} else {
					p = append(p, keyStr(s.key))
				}
			}
			return fmt.Sprintf("%s/%s/%s/%d", base, strings.Join(p, "."), op, k)
		}
		if len(path) > 0 {
			cases = append(cases, Case{label("del", 0), mutate(root, path, "del", nil)})
			for i, val := range vals {
				cases = append(cases, Case{label("set", i), mutate(root, path, "set", val)})
			}
		}
		if _, ok := v.(*config.Map); ok {
			cases = append(cases, Case{label("add", 0), mutate(root, path, "add", int64(1))})
		}
	})
	return append(cases, Additions(root, base)...)
}
