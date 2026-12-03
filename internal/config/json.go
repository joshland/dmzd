// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
)

// The derived JSON document (Q-CFG-10, R-CFG-57): the loaded document as strict JSON. Sorted keys, two-space indent, every YAML 1.1 value already resolved
// (yes is true, 010 is 8), nothing added (no defaults filled in). It is derived from gateway.yml, never edited, and can always be rebuilt from it.

// jsonValue converts a loaded value to what a JSON document holds. It refuses what JSON cannot say: a non-string key, a timestamp, a float that is not a number.
func jsonValue(v any) (any, error) {
	switch v := v.(type) {
	case nil, bool, string:
		return v, nil
	case float64:
		if v != v || v > 1.7976931348623157e308 || v < -1.7976931348623157e308 {
			return nil, fmt.Errorf("%v has no JSON form", v)
		}
		return v, nil
	case int64:
		return json.Number(strconv.FormatInt(v, 10)), nil
	case *big.Int:
		return json.Number(v.String()), nil
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			j, err := jsonValue(x)
			if err != nil {
				return nil, err
			}
			out[i] = j
		}
		return out, nil
	case *Map:
		out := make(map[string]any, v.Len())
		for _, k := range v.Keys() {
			ks, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("the key %#v is not a string", k)
			}
			x, _ := v.Get(k)
			j, err := jsonValue(x)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", ks, err)
			}
			out[ks] = j
		}
		return out, nil
	}
	return nil, fmt.Errorf("%T has no JSON form (a date, for instance)", v)
}

// ToJSON is the derived JSON document of a loaded value (a document that Parse returned): sorted keys, two-space indent, a final newline.
func ToJSON(v any) ([]byte, error) {
	j, err := jsonValue(v)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(j); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// YAMLToJSON loads a gateway.yml and returns its derived JSON document.
func YAMLToJSON(src []byte) ([]byte, error) {
	v, err := Parse(src)
	if err != nil {
		return nil, err
	}
	if v == nil {
		v = NewMap()
	}
	return ToJSON(v)
}
