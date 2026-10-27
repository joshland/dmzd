// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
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

// TestDifferential_Pyref validates mutated copies of every reference example with dmzd and with the formula's schema.py
// (tools/pyvalidate.py) and requires the same error list (R-VAL-1), or, where the formula raises (R-VAL-16), at least one error.
func TestDifferential_Pyref(t *testing.T) {
	if _, err := exec.Command("python3", "-c", "import yaml").CombinedOutput(); err != nil {
		t.Skip("python3 with PyYAML not available")
	}
	if _, err := os.Stat(filepath.Join("..", "..", "..", "dmz-formula", "dmz", "schema.py")); err != nil && os.Getenv("FORMULA") == "" {
		t.Skip("formula checkout not found (set FORMULA)")
	}
	var cases []testutil.Case
	for _, f := range refGlob(t, "examples/*.yml", "examples/rig/*.yml") {
		root, err := config.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		base := strings.TrimSuffix(filepath.Base(f), ".yml")
		cases = append(cases, testutil.Mutations(root, base)...)
		m := testutil.Clone(root).(*config.Map)
		m.Set("zz_unknown", int64(1))
		cases = append(cases, testutil.Case{Name: base + "//addtop", Doc: m})
	}
	// A full run is about 13000 configs and takes minutes; by default every 6th is checked (DMZ_DIFF_FULL=1 checks all).
	if os.Getenv("DMZ_DIFF_FULL") == "" {
		var some []testutil.Case
		for i := 0; i < len(cases); i += 6 {
			some = append(some, cases[i])
		}
		cases = some
	}
	dir := t.TempDir()
	files := make([]string, len(cases))
	for i, c := range cases {
		files[i] = filepath.Join(dir, strconv.Itoa(i)+".yml")
		if err := os.WriteFile(files[i], testutil.Marshal(c.Doc), 0o644); err != nil {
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
			t.Fatalf("%s: %v", c.Name, err)
		}
		got := Validate(doc)
		w := want[files[i]]
		if w.Exception != "" {
			if len(got) == 0 {
				t.Errorf("%s: the formula raises %s; dmzd returned no error", c.Name, w.Exception)
				bad++
			}
			continue
		}
		if !reflect.DeepEqual(append([]string{}, got...), append([]string{}, w.Errors...)) && !(len(got) == 0 && len(w.Errors) == 0) {
			t.Errorf("%s:\n dmzd    %q\n formula %q", c.Name, got, w.Errors)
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
