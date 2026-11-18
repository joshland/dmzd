// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"fmt"
	"math"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func mustParse(t *testing.T, doc string) any {
	t.Helper()
	v, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse(%q): %v", doc, err)
	}
	return v
}

func scalar(t *testing.T, text string) any {
	t.Helper()
	m, ok := mustParse(t, "k: "+text+"\n").(*Map)
	if !ok {
		t.Fatalf("k: %s is not a mapping", text)
	}
	v, _ := m.Get("k")
	return v
}

// TestScalars_RCFG2 holds the table of R-CFG-2; the expectations are PyYAML safe_load's.
func TestScalars_RCFG2(t *testing.T) {
	big20, _ := new(big.Int).SetString("99999999999999999999", 10)
	tests := []struct {
		in   string
		want any
	}{
		{"yes", true}, {"No", false}, {"ON", true}, {"off", false}, {"True", true}, {"FALSE", false},
		{"yEs", "yEs"}, {"tRuE", "tRuE"}, {"y", "y"}, {"n", "n"},
		{"10:20:30:40:50:59", int64(8041827059)}, {"12:34", int64(754)}, {"12:60", "12:60"}, {"1:2:3", int64(3723)},
		{"0644", int64(420)}, {"0x1f", int64(31)}, {"1_000", int64(1000)}, {"0b11", int64(3)}, {"089", "089"},
		{"-0", int64(0)}, {"+5", int64(5)}, {"99999999999999999999", big20},
		{"~", nil}, {"null", nil}, {"Null", nil}, {"", nil}, {"nULL", "nULL"},
		{"1.5", 1.5}, {".5", 0.5}, {"1.", 1.0}, {"1e5", "1e5"}, {"1.0e+5", 100000.0}, {"1:30.5", 90.5}, {"1_0.0", 10.0},
		{"14d", "14d"}, {"03:00-04:00", "03:00-04:00"}, {"10.0.0.1", "10.0.0.1"}, {"2001:db8::1", "2001:db8::1"},
		{"10.0.0.100 - 10.0.0.250", "10.0.0.100 - 10.0.0.250"}, {"2001-12-14", Timestamp("2001-12-14")},
		{`"yes"`, "yes"}, {`'12:34'`, "12:34"}, {`"~"`, "~"}, {"!!str 12", "12"}, {`!!int "12"`, int64(12)}, {"!!bool yes", true},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got := scalar(t, tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("k: %s = %#v, want %#v", tc.in, got, tc.want)
			}
		})
	}
	for in, pred := range map[string]func(float64) bool{
		".inf": func(f float64) bool { return math.IsInf(f, 1) }, "-.inf": func(f float64) bool { return math.IsInf(f, -1) },
		".nan": math.IsNaN,
	} {
		if f, ok := scalar(t, in).(float64); !ok || !pred(f) {
			t.Errorf("k: %s = %#v", in, scalar(t, in))
		}
	}
}

// TestQCFG1_ThreeCases are the three cases of Q-CFG-1 in a document.
func TestQCFG1_ThreeCases(t *testing.T) {
	m := mustParse(t, "enabled: yes\nmac: 10:20:30:40:50:59\ndnssec: off\nqmac: \"aa:bb:cc:dd:ee:01\"\n").(*Map)
	want := map[string]any{"enabled": true, "mac": int64(8041827059), "dnssec": false, "qmac": "aa:bb:cc:dd:ee:01"}
	for k, w := range want {
		if v, _ := m.Get(k); v != w {
			t.Errorf("%s = %#v, want %#v", k, v, w)
		}
	}
}

func keysOf(m *Map) string {
	var s []string
	for _, k := range m.Keys() {
		v, _ := m.Get(k)
		s = append(s, fmt.Sprintf("%v=%v", k, v))
	}
	return strings.Join(s, " ")
}

// TestMappings_RCFG2 covers anchors, merge keys and repeated keys; the expectations are PyYAML's, including order.
func TestMappings_RCFG2(t *testing.T) {
	get := func(doc, key string) string {
		m := mustParseAliases(t, doc).(*Map)
		v, _ := m.Get(key)
		return keysOf(v.(*Map))
	}
	if got := keysOf(mustParse(t, "k: 1\nj: 2\nk: 3\n").(*Map)); got != "k=3 j=2" {
		t.Errorf("duplicate: %s", got)
	}
	if got := get("f: &x {p: 1, q: 2}\ng: {<<: *x, q: 3, r: 4}\n", "g"); got != "p=1 q=3 r=4" {
		t.Errorf("merge: %s", got)
	}
	if got := get("h: {<<: [{a: 1, b: 1}, {b: 2, c: 2}], c: 3}\n", "h"); got != "b=1 c=3 a=1" {
		t.Errorf("merge list: %s", got)
	}
	l := mustParseAliases(t, "a: &a [1, 2]\nb: *a\n").(*Map)
	if b, _ := l.Get("b"); !reflect.DeepEqual(b, []any{int64(1), int64(2)}) {
		t.Errorf("alias list: %#v", b)
	}
}

// mustParseAliases parses with the R-CFG-48 refusal lifted, to test the constructor's own YAML 1.1 behaviour (R-CFG-2) and budget (R-CFG-47).
func mustParseAliases(t *testing.T, doc string) any {
	t.Helper()
	v, err := parse([]byte(doc), true)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestParse_RCFG48_AnchorsAliasesAndMergesAreRefused: an anchor, an alias or a `<<` merge key is a config error naming the line and column (Q-CFG-7); the
// alias bomb never reaches the constructor; look-alikes (quoted, in a value) are fine.
func TestParse_RCFG48_AnchorsAliasesAndMergesAreRefused(t *testing.T) {
	tests := []struct{ name, doc, want string }{
		{"anchor on a mapping", "a: 1\nb: &x {c: 1}\n", "line 2, column 4: YAML anchors"},
		{"anchor on a scalar", "a: &x 1\n", "line 1, column 4: YAML anchors"},
		{"alias (its anchor is refused first)", "a: &x 1\nb: *x\n", "(anchor &x)"},
		{"alias of nothing", "b: [*x]\n", "x"},
		{"merge key", "g: {<<: {a: 1}, b: 2}\n", "(merge key <<)"},
		{"merge key, block", "g:\n  <<: {a: 1}\n", "line 2, column 3: YAML anchors"},
		{"anchored key", "&k a: 1\n", "(anchor &k)"},
		{"bomb", "l0: &l0 [x, x]\nl1: [*l0, *l0]\n", "YAML anchors, aliases and merge keys are not allowed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse(%q) = %v, want an error containing %q", tc.doc, err, tc.want)
			}
		})
	}
	for _, doc := range []string{"a: \"&x\"\nb: '*x'\nc: '<<'\nd: a&b\n", "\"<<\": 1\n", "a: [1, 2]\n"} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("Parse(%q): %v", doc, err)
		}
	}
}

func TestParse_Documents(t *testing.T) {
	for _, doc := range []string{"", "# only a comment\n", "---\n"} {
		if v := mustParse(t, doc); v != nil {
			t.Errorf("Parse(%q) = %#v, want nil (R-CFG-1)", doc, v)
		}
	}
	if v := mustParse(t, "- a\n- b\n"); !reflect.DeepEqual(v, []any{"a", "b"}) {
		t.Errorf("list document = %#v", v)
	}
	for _, doc := range []string{"a: 1\n---\nb: 2\n", "a: [\n", "a: !!binary x\n", "a: !foo x\n", "a: {<<: 3}\n", "a: !!int x\n"} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("Parse(%q): want an error", doc)
		}
	}
}

func TestPath_RCFG1(t *testing.T) {
	tests := []struct {
		env  map[string]string
		want string
	}{
		{nil, "/etc/dmz/gateway.yml"},
		{map[string]string{"DMZ_ROOT": "/tmp/x"}, "/tmp/x/etc/dmz/gateway.yml"},
		{map[string]string{"DMZ_CONFIG": "/a/b.yml", "DMZ_ROOT": "/tmp/x"}, "/a/b.yml"},
	}
	for _, tc := range tests {
		if got := Path(func(k string) string { return tc.env[k] }); got != tc.want {
			t.Errorf("Path(%v) = %q, want %q", tc.env, got, tc.want)
		}
	}
}

// TestParse_RCFG47_AliasBombIsRefusedUnderTheBudget: an alias bomb (each level lists the previous one ten times) is refused by the node budget, quickly and
// within a memory bound; the same shape at a harmless depth still parses.
func TestParse_RCFG47_AliasBombIsRefusedUnderTheBudget(t *testing.T) {
	bomb := func(levels int) string {
		var b strings.Builder
		b.WriteString("l0: &l0 [x, x, x, x, x, x, x, x, x, x]\n")
		for i := 1; i <= levels; i++ {
			fmt.Fprintf(&b, "l%d: &l%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*l%d, ", i-1), 10), ", "))
		}
		return b.String()
	}
	if _, err := parse([]byte(bomb(3)), true); err != nil { // about 11 000 nodes
		t.Fatalf("a small expansion was refused: %v", err)
	}
	start := time.Now()
	_, err := parse([]byte(bomb(9)), true) // 10^10 nodes unbudgeted
	if err == nil || !strings.Contains(err.Error(), "document too large after expanding aliases") {
		t.Fatalf("the bomb was not refused: %v", err)
	}
	// the bomb is 10^10 nodes unbudgeted (hours); the refusal must stop at the budget. The wall bound is generous because CI runs four jobs on four CPUs under -race (run 576: 5.4 s
	// against the old 5 s); it is still orders of magnitude below the unbudgeted expansion.
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("the refusal took %v", d)
	}
	// the memory bound is the budget itself: the constructor stops at MaxNodes visits, one small value each
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(bomb(9)), &doc); err != nil {
		t.Fatal(err)
	}
	c := &ctor{}
	if _, err := c.construct(doc.Content[0]); err == nil || c.nodes != MaxNodes+1 {
		t.Errorf("visited %d nodes (%v), want exactly %d", c.nodes, err, MaxNodes+1)
	}
	// merges count too
	merge := "a: &a {k: v}\nb: {<<: *a}\n"
	if _, err := parse([]byte(merge), true); err != nil {
		t.Errorf("a merge: %v", err)
	}
}
