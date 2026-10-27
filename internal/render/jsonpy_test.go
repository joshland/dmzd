// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"encoding/json"
	"testing"
)

func testPyJSONString(t *testing.T, line string) string {
	t.Helper()
	var s string
	if err := json.Unmarshal([]byte(line), &s); err != nil {
		t.Fatalf("bad line %q: %v", line, err)
	}
	return s
}

func TestJSONIndent_PyFormat(t *testing.T) {
	got := jsonIndent(jobj{{"a", []any{}}, {"b", jobj{}}, {"c", []any{1, "é \"\\\n\x01😀", true}}, {"d", jobj{{"k", int64(3)}}}})
	want := "{\n  \"a\": [],\n  \"b\": {},\n  \"c\": [\n    1,\n    \"\\u00e9\\u2028\\\"\\\\\\n\\u0001\\ud83d\\ude00\",\n    true\n  ],\n  \"d\": {\n    \"k\": 3\n  }\n}"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestLuaVal_RDNS6(t *testing.T) {
	got := luaVal(luaMap{"b": []string{"x", "y"}, "a": "q\"\\\n", "c": []luaMap{{"k": true}}, "d": []string{}}, 1)
	want := "{\n    [\"a\"] = \"q\\\"\\\\\\n\",\n    [\"b\"] = {\"x\", \"y\"},\n    [\"c\"] = {\n      {\n        [\"k\"] = true,\n      },\n    },\n    [\"d\"] = {},\n  }"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
