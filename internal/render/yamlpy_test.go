// SPDX-License-Identifier: GPL-2.0-only

package render

import (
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
		{"knot", yobj{{"network", yobj{{"listen", []any{yobj{{"interface", []any{"127.0.0.1@5301"}}}}}}}, {"dnssec", yobj{{"enable", false}}}},
			"network:\n  listen:\n  - interface:\n    - 127.0.0.1@5301\ndnssec:\n  enable: false\n"},
		{"empty", yobj{{"a", []any{}}, {"b", yobj{}}}, "a: []\nb: {}\n"},
		{"quoted", yobj{{"a", "true"}, {"b", "12"}, {"c", ""}, {"d", "fe80::"}, {"e", "::1"}}, "a: 'true'\nb: '12'\nc: ''\nd: 'fe80::'\ne: ::1\n"},
		{"nested seq", []any{[]any{"x", "y"}, yobj{{"k", "v"}, {"l", "w"}}}, "- - x\n  - y\n- k: v\n  l: w\n"},
	} {
		if got := yamlDump(tc.in); got != tc.want {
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
		o := yobj{}
		seen := map[string]bool{}
		for i := r.Intn(4); i > 0; i-- {
			k := yamlRandString(r)
			if seen[k] || k == "" {
				continue
			}
			seen[k] = true
			o = append(o, ykv{k, yamlRandValue(r, depth-1)})
		}
		return o
	}
}

// TestYamlDump_DifferentialPyYAML compares the emitter with yaml.dump(SafeDumper, sort_keys=False, default_flow_style=False) on random
// structures (R-DNS-20). The input is JSON; a Python dict keeps its order.
func TestYamlDump_DifferentialPyYAML(t *testing.T) {
	if out, err := exec.Command("python3", "-c", "import yaml").CombinedOutput(); err != nil {
		t.Skipf("python3 with PyYAML not available: %v %s", err, out)
	}
	r := rand.New(rand.NewSource(7))
	var docs []any
	var js []string
	for i := 0; i < 3000; i++ {
		v := yamlRandValue(r, 4)
		if _, ok := v.(yobj); !ok {
			v = yobj{{"root", v}}
		}
		docs = append(docs, v)
		js = append(js, jsonIndent(yamlToJSON(v)))
	}
	script := `
import sys, json, yaml
class D(yaml.SafeDumper): pass
for doc in json.load(sys.stdin):
    print(json.dumps(yaml.dump(doc, Dumper=D, sort_keys=False, default_flow_style=False)))
`
	cmd := exec.Command("python3", "-I", "-c", script)
	cmd.Stdin = strings.NewReader("[" + strings.Join(js, ",") + "]")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != len(docs) {
		t.Fatalf("python wrote %d documents, want %d: %s", len(lines), len(docs), out)
	}
	bad := 0
	for i, d := range docs {
		want := testPyJSONString(t, lines[i])
		if got := yamlDump(d); got != want {
			t.Errorf("doc %d: got %q want %q\ninput %s", i, got, want, js[i])
			if bad++; bad > 5 {
				t.Fatal("too many differences")
			}
		}
	}
}

// yamlToJSON maps a yobj tree to jobj for JSON writing.
func yamlToJSON(v any) any {
	switch x := v.(type) {
	case yobj:
		o := jobj{}
		for _, kv := range x {
			o = append(o, jkv{kv.K, yamlToJSON(kv.V)})
		}
		return o
	case []any:
		l := []any{}
		for _, e := range x {
			l = append(l, yamlToJSON(e))
		}
		return l
	}
	return v
}
