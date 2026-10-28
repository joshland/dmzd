// SPDX-License-Identifier: GPL-2.0-only

package pyyaml

import (
	"bytes"
	"encoding/json"
	"math/big"
	"math/rand"
	"os/exec"
	"strings"
	"testing"
)

func TestYamlDump_Shapes(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   any
		want string
	}{
		{"knot", Map{{"network", Map{{"listen", []any{Map{{"interface", []any{"127.0.0.1@5301"}}}}}}}, {"dnssec", Map{{"enable", false}}}},
			"network:\n  listen:\n  - interface:\n    - 127.0.0.1@5301\ndnssec:\n  enable: false\n"},
		{"empty", Map{{"a", []any{}}, {"b", Map{}}}, "a: []\nb: {}\n"},
		{"quoted", Map{{"a", "true"}, {"b", "12"}, {"c", ""}, {"d", "fe80::"}, {"e", "::1"}}, "a: 'true'\nb: '12'\nc: ''\nd: 'fe80::'\ne: ::1\n"},
		{"nested seq", []any{[]any{"x", "y"}, Map{{"k", "v"}, {"l", "w"}}}, "- - x\n  - y\n- k: v\n  l: w\n"},
	} {
		if got := Dump(tc.in); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

func yamlRandString(r *rand.Rand) string {
	s := yamlRandString0(r)
	if strings.ContainsAny(s, "\n\u2028\u2029\u0085") {
		return "a-b"
	}
	return s
}

func yamlRandString0(r *rand.Rand) string {
	pool := []string{"", "a", "true", "False", "yes", "No", "null", "~", "12", "0x1f", "1.5", "1e3", ".inf", "2001-01-01", "10:20", "127.0.0.1", "127.0.0.1@5301",
		"::1", "fe80::", "2001:db8::1", "a b", " a", "a ", "a: b", "a #b", "#a", "- a", "-", "?", "? a", ":", "a:", "'q'", "\"q\"", "a\nb", "\n", "a\tb",
		"é", "x y", "%a", "@a", "`a", "!a", "&a", "*a", "|", ">", "{a}", "[a]", "a,b", "---", "...", "--- x", "=", "<<", "a'b", "a\\b", "\x01", "dmz-health.invalid",
		".", "..", "9.9.9.9", "+1", "-1", "0o7", "07", "1_000", "Null", "NULL", "on", "OFF", "a  b", "x y", "😀"}
	if r.Intn(4) == 0 {
		var b strings.Builder
		for i := r.Intn(8); i >= 0; i-- {
			const alphabet = " a:#-?,[]'\"\n\tz1."
			b.WriteByte(alphabet[r.Intn(len(alphabet))])
		}
		return b.String()
	}
	return pool[r.Intn(len(pool))]
}

func yamlRandValue(r *rand.Rand, depth int) any {
	n := 6
	if depth <= 0 {
		n = 4
	}
	switch r.Intn(n) {
	case 0:
		return yamlRandString(r)
	case 1:
		return r.Intn(2) == 0
	case 2:
		return r.Intn(100000) - 500
	case 3:
		return yamlRandString(r)
	case 4:
		l := []any{}
		for i := r.Intn(4); i > 0; i-- {
			l = append(l, yamlRandValue(r, depth-1))
		}
		return l
	default:
		o := Map{}
		seen := map[string]bool{}
		for i := r.Intn(4); i > 0; i-- {
			k := yamlRandString(r)
			if seen[k] || k == "" {
				continue
			}
			seen[k] = true
			o = append(o, KV{K: k, V: yamlRandValue(r, depth-1)})
		}
		return o
	}
}

// TestYamlDump_DifferentialPyYAML compares the emitter with yaml.dump(SafeDumper, sort_keys=False, default_flow_style=False) on random
// structures. Mappings travel as {"$m": [[key, value], ...]} so that the order survives JSON.
func TestYamlDump_DifferentialPyYAML(t *testing.T) {
	if out, err := exec.Command("python3", "-c", "import yaml").CombinedOutput(); err != nil {
		t.Skipf("python3 with PyYAML not available: %v %s", err, out)
	}
	r := rand.New(rand.NewSource(7))
	var docs []any
	var js []any
	for i := 0; i < 3000; i++ {
		v := yamlRandValue(r, 4)
		if _, ok := v.(Map); !ok {
			v = Map{{"root", v}}
		}
		docs = append(docs, v)
		js = append(js, toJSONTree(v))
	}
	in, err := json.Marshal(js)
	if err != nil {
		t.Fatal(err)
	}
	script := `
import sys, json, yaml
def conv(o):
    if isinstance(o, dict) and "$m" in o:
        return {k: conv(v) for k, v in o["$m"]}
    if isinstance(o, list):
        return [conv(x) for x in o]
    return o
class D(yaml.SafeDumper): pass
out = [yaml.dump(conv(doc), Dumper=D, sort_keys=False, default_flow_style=False) for doc in json.load(sys.stdin)]
print(json.dumps(out))
`
	cmd := exec.Command("python3", "-I", "-c", script)
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("python: %v", err)
	}
	var want []string
	if err := json.Unmarshal(out, &want); err != nil || len(want) != len(docs) {
		t.Fatalf("python answer: %v (%d documents)", err, len(want))
	}
	bad := 0
	for i, d := range docs {
		if got := Dump(d); got != want[i] {
			t.Errorf("doc %d: got %q want %q\ninput %s", i, got, want[i], js[i])
			if bad++; bad > 5 {
				t.Fatal("too many differences")
			}
		}
	}
}

func toJSONTree(v any) any {
	switch x := v.(type) {
	case Map:
		pairs := make([]any, 0, len(x))
		for _, kv := range x {
			pairs = append(pairs, []any{kv.K, toJSONTree(kv.V)})
		}
		return map[string]any{"$m": pairs}
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = toJSONTree(e)
		}
		return l
	}
	return v
}

// TestDump_ConfigScalars covers what a gateway.yml dump needs beyond strings: null, floats, big integers, plain dates and integer keys.
func TestDump_ConfigScalars(t *testing.T) {
	got := Dump(Map{{"a", nil}, {"b", 1.5}, {"c", 1e16}, {"d", 0.00001}, {"e", new(big.Int).Lsh(big.NewInt(1), 70)}, {"f", Plain("2001-12-14")}, {int64(5), "x"}, {"g", -2.0}})
	want := "a: null\nb: 1.5\nc: 1.0e+16\nd: 1.0e-05\ne: 1180591620717411303424\nf: 2001-12-14\n5: x\ng: -2.0\n"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
}
