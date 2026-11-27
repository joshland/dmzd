// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"math"
	"math/big"
)

// A loaded document is a tree of these Go types, matching what PyYAML safe_load produces (R-CFG-2):
//
//	nil, bool, int64, *big.Int (only when out of int64 range), float64, string, Timestamp, []any, *Map
//
// A Map keeps insertion order, as a Python dict does: a repeated key keeps its first position and takes the last
// value; the order of keys is the order of validation errors (02).

// Timestamp is a plain scalar that YAML 1.1 reads as a date or datetime (2001-12-14). The text is the source text.
// No schema key accepts one; it exists so that the validator can refuse it instead of seeing a string.
type Timestamp string

// Map is an ordered mapping. Keys are resolved scalars (usually string), compared as Go values.
type Map struct {
	keys []any
	vals map[any]any
}

// NewMap returns an empty Map.
func NewMap() *Map { return &Map{vals: map[any]any{}} }

// ident folds keys that Python treats as one dict key: True == 1, 1.0 == 1.
func ident(k any) any {
	switch k := k.(type) {
	case bool:
		if k {
			return int64(1)
		}
		return int64(0)
	case float64:
		if k == math.Trunc(k) && math.Abs(k) < 1<<53 {
			return int64(k)
		}
	}
	return k
}

// Set stores v under k; an existing key keeps its position and its original spelling.
func (m *Map) Set(k, v any) {
	id := ident(k)
	if _, ok := m.vals[id]; !ok {
		m.keys = append(m.keys, k)
	}
	m.vals[id] = v
}

// Get returns the value under k and whether the key is present (a key present with a null value is present, R-CFG-3).
func (m *Map) Get(k any) (any, bool) {
	v, ok := m.vals[ident(k)]
	return v, ok
}

// Delete removes k and its value (Python's pop(k, None)); the other keys keep their order.
func (m *Map) Delete(k any) {
	id := ident(k)
	if _, ok := m.vals[id]; !ok {
		return
	}
	delete(m.vals, id)
	for i, x := range m.keys {
		if ident(x) == id {
			m.keys = append(m.keys[:i:i], m.keys[i+1:]...)
			break
		}
	}
}

// Keys returns the keys in order. The slice is a copy.
func (m *Map) Keys() []any { return append([]any(nil), m.keys...) }

// Len is the number of keys.
func (m *Map) Len() int { return len(m.keys) }

func normInt(n *big.Int) any {
	if n.IsInt64() {
		return n.Int64()
	}
	return n
}

// Clone deep-copies a loaded value.
func Clone(v any) any {
	switch v := v.(type) {
	case *Map:
		c := NewMap()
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
