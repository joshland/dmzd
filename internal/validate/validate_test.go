// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func refGlob(t testing.TB, pats ...string) []string {
	t.Helper()
	var files []string
	for _, p := range pats {
		m, err := filepath.Glob(filepath.Join("..", "..", "reference", p))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) == 0 {
		t.Fatalf("no files for %v", pats)
	}
	return files
}

// TestExamplesValid_RVAL1: every reference example validates (an empty error list).
func TestExamplesValid_RVAL1(t *testing.T) {
	for _, f := range refGlob(t, "examples/*.yml", "examples/rig/*.yml") {
		t.Run(filepath.Base(f), func(t *testing.T) {
			doc, err := config.Load(f)
			if err != nil {
				t.Fatal(err)
			}
			if errs := Validate(doc); len(errs) != 0 {
				t.Errorf("errors: %q", errs)
			}
		})
	}
}

func TestNotAMapping_RVAL17(t *testing.T) {
	for _, doc := range []any{nil, []any{"a"}, "x", int64(3)} {
		if got := Validate(doc); !reflect.DeepEqual(got, []string{"config must be a YAML mapping"}) {
			t.Errorf("Validate(%v) = %q", doc, got)
		}
	}
}

// toJSON writes a loaded tree as JSON (which YAML reads back to the same values).
func toJSON(v any) any {
	switch v := v.(type) {
	case *config.Map:
		return v
	case int64:
		return json.Number(strconv.FormatInt(v, 10))
	case *big.Int:
		return json.Number(v.String())
	}
	return v
}

func marshal(v any) []byte {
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
				kb, _ := json.Marshal(pystr(k))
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
		default:
			j, err := json.Marshal(toJSON(v))
			if err != nil {
				panic(err)
			}
			b.Write(j)
		}
	}
	w(v)
	return []byte(b.String())
}

// clone deep-copies a loaded tree.
func clone(v any) any {
	switch v := v.(type) {
	case *config.Map:
		c := config.NewMap()
		for _, k := range v.Keys() {
			x, _ := v.Get(k)
			c.Set(k, clone(x))
		}
		return c
	case []any:
		c := make([]any, len(v))
		for i, x := range v {
			c[i] = clone(x)
		}
		return c
	}
	return v
}

// step is one hop of a path into a tree: a mapping key or a list index.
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

// mutate returns a copy of root with the node at path replaced (del: removed; add: an unknown key added to the mapping there).
func mutate(root any, path []step, op string, val any) any {
	root = clone(root)
	if len(path) == 0 {
		if op == "set" {
			return val
		}
		if m, ok := root.(*config.Map); ok && op == "add" {
			m.Set("zz_unknown", val)
		}
		return root
	}
	cur := root
	for _, s := range path[:len(path)-1] {
		switch c := cur.(type) {
		case *config.Map:
			cur, _ = c.Get(s.key)
		case []any:
			cur = c[s.idx]
		}
	}
	last := path[len(path)-1]
	switch c := cur.(type) {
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
			if sub, _ := c.Get(last.key); sub != nil {
				if sm, ok := sub.(*config.Map); ok {
					sm.Set("zz_unknown", val)
				}
			}
		}
	case []any:
		switch op {
		case "set":
			c[last.idx] = val
		case "del":
			replaceIn(root, path[:len(path)-1], append(append([]any{}, c[:last.idx]...), c[last.idx+1:]...))
		}
	}
	return root
}

func replaceIn(root any, path []step, nv any) {
	if len(path) == 0 {
		return
	}
	cur := root
	for _, s := range path[:len(path)-1] {
		switch c := cur.(type) {
		case *config.Map:
			cur, _ = c.Get(s.key)
		case []any:
			cur = c[s.idx]
		}
	}
	last := path[len(path)-1]
	switch c := cur.(type) {
	case *config.Map:
		c.Set(last.key, nv)
	case []any:
		c[last.idx] = nv
	}
}

// TestDifferential_Pyref validates mutated copies of every reference example with dmzd and with the formula's schema.py
// (tools/pyvalidate.py) and requires the same error list (R-VAL-1), or, where the formula raises (R-VAL-16), at least one error.
func TestDifferential_Pyref(t *testing.T) {
	if _, err := exec.Command("python3", "-c", "import yaml").CombinedOutput(); err != nil {
		t.Skip("python3 with PyYAML not available")
	}
	if _, err := os.Stat(filepath.Join("..", "..", "..", "dmz-formula", "dmz", "schema.py")); err != nil && os.Getenv("FORMULA") == "" {
		t.Skip("formula checkout not found (set FORMULA)")
	}
	type tc struct {
		name string
		doc  any
	}
	var cases []tc
	vals := []any{nil, int64(12345), "x", true, []any{}, config.NewMap(), "10.99.0.1/24", int64(-1), 1.5}
	for _, f := range refGlob(t, "examples/*.yml", "examples/rig/*.yml") {
		root, err := config.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		base := strings.TrimSuffix(filepath.Base(f), ".yml")
		n := 0
		walk(root, nil, func(path []step, v any) {
			label := func(op string, k int) string {
				var p []string
				for _, s := range path {
					if s.idx >= 0 {
						p = append(p, strconv.Itoa(s.idx))
					} else {
						p = append(p, pystr(s.key))
					}
				}
				return fmt.Sprintf("%s/%s/%s/%d", base, strings.Join(p, "."), op, k)
			}
			if len(path) > 0 {
				cases = append(cases, tc{label("del", 0), mutate(root, path, "del", nil)})
				for i, val := range vals {
					cases = append(cases, tc{label("set", i), mutate(root, path, "set", val)})
				}
			}
			if _, ok := v.(*config.Map); ok {
				cases = append(cases, tc{label("add", 0), mutate(root, path, "add", int64(1))})
				if len(path) == 0 {
					m := clone(root).(*config.Map)
					m.Set("zz_unknown", int64(1))
					cases = append(cases, tc{label("addtop", 0), m})
				}
			}
			n++
		})
	}
	// A full run is about 13000 configs and takes minutes; by default every 6th is checked (DMZ_DIFF_FULL=1 checks all).
	if os.Getenv("DMZ_DIFF_FULL") == "" {
		var some []tc
		for i := 0; i < len(cases); i += 6 {
			some = append(some, cases[i])
		}
		cases = some
	}
	dir := t.TempDir()
	files := make([]string, len(cases))
	for i, c := range cases {
		files[i] = filepath.Join(dir, strconv.Itoa(i)+".yml")
		if err := os.WriteFile(files[i], marshal(c.doc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"-I", filepath.Join("..", "..", "tools", "pyvalidate.py")}
	cmd := exec.Command("python3", append(args, files...)...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("pyvalidate.py: %v", err)
	}
	type line struct {
		File      string   `json:"file"`
		Errors    []string `json:"errors"`
		Exception string   `json:"exception"`
	}
	want := map[string]line{}
	for _, l := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		var x line
		if err := json.Unmarshal([]byte(l), &x); err != nil {
			t.Fatalf("pyvalidate output %q: %v", l, err)
		}
		want[x.File] = x
	}
	t.Logf("%d mutated configs", len(cases))
	bad := 0
	for i, c := range cases {
		doc, err := config.Load(files[i])
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := Validate(doc)
		w := want[files[i]]
		if w.Exception != "" {
			if len(got) == 0 {
				t.Errorf("%s: the formula raises %s; dmzd returned no error", c.name, w.Exception)
				bad++
			}
			continue
		}
		if !reflect.DeepEqual(append([]string{}, got...), append([]string{}, w.Errors...)) && !(len(got) == 0 && len(w.Errors) == 0) {
			t.Errorf("%s:\n dmzd    %q\n formula %q", c.name, got, w.Errors)
			bad++
		}
		if bad >= 15 {
			t.Fatal("too many differences; stopping")
		}
	}
}

// TestNoCrash_RVAL16: inputs on which the formula raises give at least one error here, never a panic.
func TestNoCrash_RVAL16(t *testing.T) {
	base := "hostname: fw-a\nwan: {match: {mac: \"aa:bb:cc:dd:ee:01\"}, address: 203.0.113.2/29, gateway: 203.0.113.1%s}\n" +
		"lan: {match: {mac: \"aa:bb:cc:dd:ee:02\"}, address: 10.10.0.1/24, dhcp: {range: 10.10.0.100 - 10.10.0.200}%s}\n%s"
	for name, doc := range map[string]string{
		"wan.dns a number":         fmt.Sprintf(base, ", dns: 5", "", ""),
		"forwarders a number":      fmt.Sprintf(base, "", ", dns: {forwarders: 7}", ""),
		"port_forwards a number":   fmt.Sprintf(base, "", "", "firewall: {port_forwards: 3}\n"),
		"to_local entry a list":    fmt.Sprintf(base, "", ", to_local: [[a]]", ""),
		"vlan parent a list":       fmt.Sprintf(base, "", "", "links: [{name: v1, kind: vlan, parent: [a], id: 5}]\n"),
		"dns with a non-map peer":  fmt.Sprintf(base, "", "", "dns: {upstream: {mode: recurse}}\nvpn: {ns1: {transit: 10.9.0.0/30, tunnels: [{name: t1, listen_port: 5, address: 10.8.0.1/24, peers: [oops]}]}}\n"),
		"peers given as a mapping": fmt.Sprintf(base, "", "", "dns: {}\nvpn: {ns1: {transit: 10.9.0.0/30, tunnels: [{name: t1, listen_port: 5, address: 10.8.0.1/24, peers: {a: b}}]}}\n"),
	} {
		t.Run(name, func(t *testing.T) {
			doc, err := config.Parse([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			if errs := Validate(doc); len(errs) == 0 {
				t.Error("no error")
			}
		})
	}
}
