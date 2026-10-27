// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"encoding/json"
	"math"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// dump writes a value in the canonical form of tools/yamldump.py.
func dump(v any) string {
	switch v := v.(type) {
	case nil:
		return "n"
	case bool:
		return "b:" + strconv.FormatBool(v)
	case int64:
		return "i:" + strconv.FormatInt(v, 10)
	case *big.Int:
		return "i:" + v.String()
	case float64:
		switch {
		case math.IsNaN(v):
			return "f:nan"
		case math.IsInf(v, 1):
			return "f:inf"
		case math.IsInf(v, -1):
			return "f:-inf"
		}
		return "f:" + pyFloat(v)
	case string:
		b, _ := json.Marshal(v)
		return "s:" + asciiJSON(string(b))
	case Timestamp:
		return "t"
	case []any:
		parts := make([]string, len(v))
		for i, x := range v {
			parts[i] = dump(x)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case *Map:
		parts := make([]string, 0, v.Len())
		for _, k := range v.Keys() {
			x, _ := v.Get(k)
			parts = append(parts, dump(k)+"="+dump(x))
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	panic("dump: unsupported type")
}

// pyFloat formats like Python's repr for the values the corpus uses (shortest round trip, ".0" for integral values).
func pyFloat(f float64) string {
	s := strconv.FormatFloat(f, 'g', -1, 64)
	if strings.ContainsAny(s, "e") {
		return s
	}
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

// asciiJSON escapes non-ASCII as \uXXXX like Python's json.dumps(ensure_ascii=True).
func asciiJSON(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x80:
			b.WriteRune(r)
		case r < 0x10000:
			b.WriteString(`\u` + strings.ToLower(leftPad(strconv.FormatInt(int64(r), 16))))
		default:
			r -= 0x10000
			b.WriteString(`\u` + leftPad(strconv.FormatInt(int64(0xd800+(r>>10)), 16)) + `\u` + leftPad(strconv.FormatInt(int64(0xdc00+(r&0x3ff)), 16)))
		}
	}
	return b.String()
}

func leftPad(h string) string { return strings.Repeat("0", 4-len(h)) + h }

// TestDifferential_PyYAML loads every reference config, every golden-error config and a corpus of tricky documents
// with both dmzd and PyYAML (tools/yamldump.py) and requires the same value, in the same key order (R-CFG-2, R-CFG-3).
func TestDifferential_PyYAML(t *testing.T) {
	if _, err := exec.Command("python3", "-c", "import yaml").CombinedOutput(); err != nil {
		t.Skip("python3 with PyYAML not available")
	}
	var files []string
	for _, g := range []string{"examples/*.yml", "examples/rig/*.yml", "golden_errors/*.yml"} {
		m, _ := filepath.Glob(filepath.Join("..", "..", "reference", g))
		files = append(files, m...)
	}
	dir := t.TempDir()
	for i, doc := range corpus {
		p := filepath.Join(dir, "corpus"+strconv.Itoa(i)+".yml")
		if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
	}
	if len(files) < 20 {
		t.Fatalf("only %d files found", len(files))
	}
	out, err := exec.Command("python3", append([]string{"-I", filepath.Join("..", "..", "tools", "yamldump.py")}, files...)...).Output()
	if err != nil {
		t.Fatalf("yamldump.py: %v", err)
	}
	want := map[string]string{}
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		f, v, _ := strings.Cut(line, "\t")
		want[f] = v
	}
	for _, f := range files {
		v, err := Load(f)
		got := "ERROR"
		if err == nil {
			got = dump(v)
		}
		if got != want[f] {
			t.Errorf("%s:\n dmzd   %s\n PyYAML %s", filepath.Base(f), got, want[f])
		}
	}
}

var corpus = []string{
	"a: [yes, No, ON, off, yEs, y, n, True, TRUE, tRuE]\n",
	"b: [10:20:30:40:50:59, 12:34, 12:60, 0644, 0x1f, 1_000, 0b11, 089, \"12:34\", -0, +5, 1:2:3, 0o17, 1__0, 0_7]\n",
	"c: [~, null, Null, NULL, nULL, '', \"\"]\nd:\ne: !!null x\n",
	"d: [1.5, .5, 1., 1e5, 1.0e+5, 1.0e5, .inf, -.inf, +.inf, .Inf, .nan, .NaN, 1:30.5, 1_0.0, -1.5, 1e+5]\n",
	"e: [2001-12-14, 2001-12-14 21:59:43.10 -5, 2001-12-14t21:59:43.10-05:00, 14d, 03:00-04:00, 10.0.0.1, 2001:db8::1, 1.2.3]\n",
	"f: &x {p: 1, q: 2}\ng: {<<: *x, q: 3, r: 4}\nh: {<<: [{a: 1, b: 1}, {b: 2, c: 2}], c: 3}\ni: {k: 1, j: 2, k: 3}\n",
	"x: &a {m: 1}\ny: &b {<<: *a, n: 2}\nz: {<<: *b, o: 3, m: 9}\n",
	"j: !!str 12\nk: !!int \"12\"\nl: 99999999999999999999\nm: !!float 1\nn: !!bool no\n",
	"1: a\ntrue: b\n~: c\n1.5: d\n",
	"a: |\n  yes\n  no\nb: >\n  folded\n  text\nc: 'it''s'\nd: \"tab\\there \\u00e9 \\U0001F600\"\n",
	"- 1\n- [a, b]\n- {c: d}\n",
	"just a string\n",
	"42\n",
	"---\n",
	"a: 1\n---\nb: 2\n",
	"a: !!binary aGk=\n",
	"a: {<<: 3}\n",
	"a: [1, 2\n",
	"? [a, b]\n: c\n",
	"a: !!int 0x\n",
	"a: !!bool maybe\n",
	"a: 0xZZ\nb: 0b2\nc: 08\nd: 0.5.1\ne: 1:61\nf: 1:2:3.5\ng: -1:30\n",
	"k: \"é ü 日本\"\n",
}
