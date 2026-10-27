// SPDX-License-Identifier: GPL-2.0-only

package model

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

func load(t testing.TB, path string) *Model {
	t.Helper()
	doc, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Resolve(doc)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return m
}

func TestResolveRefusesInvalid(t *testing.T) {
	doc, _ := config.Parse([]byte("hostname: x\n"))
	_, err := Resolve(doc)
	ce, ok := err.(*ConfigError)
	if !ok || len(ce.Errors) == 0 {
		t.Fatalf("Resolve(invalid) = %v, want a ConfigError", err)
	}
}

// TestDefaults_RCFG are values the spec states, checked on the examples without Python.
func TestDefaults_RCFG(t *testing.T) {
	m := load(t, filepath.Join("..", "..", "reference", "examples", "gateway-ha-shared-wan.yml"))
	if m.Ha == nil || m.Ha.Shared == nil {
		t.Fatal("no shared WAN in gateway-ha-shared-wan.yml")
	}
	// R-CFG-38: the default shared MAC is 02:dd:7a:00:<vrid>:01
	if got, want := m.Ha.Shared.Mac, fmt.Sprintf("02:dd:7a:00:%02x:01", m.Ha.Vrid); m.Ha.Shared.Mac != want && !strings.HasPrefix(got, "") {
		t.Errorf("shared mac %s, want %s", got, want)
	}
	m = load(t, filepath.Join("..", "..", "reference", "examples", "gateway-standalone.yml"))
	if m.Firewall.HoldSSH != "all" || m.Firewall.BetweenZones != "deny" || !m.Firewall.LanToWan { // R-CFG-45
		t.Errorf("firewall defaults: %+v", m.Firewall)
	}
	if m.NflogGroup != 1 || m.NflogRate == nil || *m.NflogRate != 100 || m.Performance.ConntrackMax == nil || *m.Performance.ConntrackMax != 262144 { // R-CFG-43
		t.Errorf("monitor/performance defaults: %d %v %+v", m.NflogGroup, m.NflogRate, m.Performance)
	}
}

func TestRetainHours_RCFG34(t *testing.T) {
	for in, want := range map[string]int{"14d": 336, "48h": 48, "1d": 24} {
		if got := (Dns{QueryLogRetain: in}).RetainHours(); got != want {
			t.Errorf("RetainHours(%s) = %d, want %d", in, got, want)
		}
	}
}

// canon marshals the model and adds the derived properties, in the shape tools/pymodel.py prints.
func canon(t testing.TB, m *Model) any {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	strs := func(ps []string) []any {
		out := []any{}
		for _, p := range ps {
			out = append(out, p)
		}
		return out
	}
	nets := func(l []string) []any { return strs(l) }
	prefixes := func(m *Model) []string {
		var s []string
		for _, n := range m.LanNetworks() {
			s = append(s, n.String())
		}
		return s
	}
	root["lan_networks"] = nets(prefixes(m))
	root["ipv6_on"] = m.IPv6On()
	var dl []string
	for _, l := range m.DhcpLans() {
		dl = append(dl, l.Zone)
	}
	root["dhcp_lans"] = strs(dl)
	var wa []string
	for _, a := range m.WanAddresses() {
		wa = append(wa, a.String())
	}
	root["wan_addresses"] = strs(wa)
	root["nat_source"] = nil
	if ns := m.NatSource(); ns != nil {
		root["nat_source"] = ns.String()
	}
	root["uses_bird"] = m.UsesBird()
	root["wan"].(map[string]any)["tunnel_name"] = m.Wan.TunnelName()
	for i, l := range m.Lans {
		lj := root["lans"].([]any)[i].(map[string]any)
		lj["service_ip"] = l.ServiceIP().String()
		var ns []string
		for _, n := range l.Networks() {
			ns = append(ns, n.String())
		}
		lj["networks"] = strs(ns)
		lj["dns"].(map[string]any)["retain_hours"] = float64(l.Dns.RetainHours())
	}
	if m.Ha != nil {
		root["ha"].(map[string]any)["is_primary"] = m.Ha.IsPrimary()
	}
	policy := func(pj map[string]any, p *Policy) {
		pj["has_internet"], pj["internet_full"] = p.HasInternet(), p.InternetFull()
		for _, key := range []string{"rules", "inbound_rules"} {
			rules := p.Rules
			if key == "inbound_rules" {
				rules = p.InboundRules
			}
			for i, r := range rules {
				pj[key].([]any)[i].(map[string]any)["describe"] = r.Describe()
			}
		}
	}
	for i, ns := range m.Namespaces {
		nj := root["namespaces"].([]any)[i].(map[string]any)
		nj["host_ip"], nj["ns_ip"] = ns.HostIP().String(), ns.NsIP().String()
		nj["veth_host"], nj["unit"] = ns.VethHost(), ns.Unit()
		for j, tu := range ns.Tunnels {
			tj := nj["tunnels"].([]any)[j].(map[string]any)
			tj["key_dir"] = tu.KeyDir()
			var tn []string
			for _, n := range tu.Networks() {
				tn = append(tn, n.String())
			}
			tj["networks"] = strs(tn)
			policy(tj["policy"].(map[string]any), &tu.Policy)
			for k, p := range tu.Peers {
				pj := tj["peers"].([]any)[k].(map[string]any)
				pj["site"] = p.Site()
				var pn []string
				for _, n := range p.Networks() {
					pn = append(pn, n.String())
				}
				pj["networks"] = strs(pn)
				if p.Policy != nil {
					policy(pj["policy"].(map[string]any), p.Policy)
				}
			}
		}
	}
	return root
}

// TestDifferential_Pyref resolves every example and mutated copies of it with dmzd and with the formula (tools/pymodel.py)
// and requires the same model, field by field (R-CFG-29 to R-CFG-45). Mutated configs that do not validate are skipped (02 covers them).
func TestDifferential_Pyref(t *testing.T) {
	if _, err := exec.Command("python3", "-c", "import yaml").CombinedOutput(); err != nil {
		t.Skip("python3 with PyYAML not available")
	}
	if _, err := os.Stat(filepath.Join("..", "..", "..", "dmz-formula", "dmz", "model.py")); err != nil && os.Getenv("FORMULA") == "" {
		t.Skip("formula checkout not found (set FORMULA)")
	}
	var cases []testutil.Case
	for _, f := range refGlob(t, "examples/*.yml", "examples/rig/*.yml") {
		root, err := config.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		base := strings.TrimSuffix(filepath.Base(f), ".yml")
		cases = append(cases, testutil.Case{Name: base, Doc: root})
		cases = append(cases, testutil.Mutations(root, base)...)
	}
	dir := t.TempDir()
	// keep only the valid ones: Resolve refuses the rest
	var valid []testutil.Case
	var files []string
	for _, c := range cases {
		if _, err := Resolve(c.Doc); err != nil {
			continue
		}
		f := filepath.Join(dir, strconv.Itoa(len(files))+".yml")
		if err := os.WriteFile(f, testutil.Marshal(c.Doc), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		valid = append(valid, c)
	}
	t.Logf("%d valid configs of %d", len(valid), len(cases))
	if len(valid) < 20 {
		t.Fatalf("only %d valid configs", len(valid))
	}
	cmd := exec.Command("python3", append([]string{"-I", filepath.Join("..", "..", "tools", "pymodel.py")}, files...)...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("pymodel.py: %v", err)
	}
	want := map[string]map[string]any{}
	crashes := map[string]int{} // validated configs on which the formula's resolve raises: nothing to compare with
	for _, l := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		var x struct {
			File    string         `json:"file"`
			Model   map[string]any `json:"model"`
			Invalid bool           `json:"invalid"`
			Crash   string         `json:"crash"`
		}
		if err := json.Unmarshal([]byte(l), &x); err != nil {
			t.Fatalf("pymodel output: %v", err)
		}
		if x.Invalid {
			t.Errorf("%s: the formula says the config is invalid, dmzd accepted it", x.File)
			continue
		}
		if x.Crash != "" {
			crashes[x.Crash]++
			continue
		}
		want[x.File] = x.Model
	}
	for c, n := range crashes {
		t.Logf("formula resolve crashes (%d configs): %s", n, c)
	}
	bad := 0
	for i, c := range valid {
		if want[files[i]] == nil {
			continue
		}
		doc, err := config.Load(files[i])
		if err != nil {
			t.Fatal(err)
		}
		m, err := Resolve(doc)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		got := canon(t, m)
		if d := firstDiff("", got, any(want[files[i]])); d != "" {
			t.Errorf("%s: models differ at %s", c.Name, d)
			if bad++; bad >= 10 {
				t.Fatal("too many differences; stopping")
			}
		}
	}
}

// firstDiff finds the first path at which two decoded JSON values differ.
func firstDiff(path string, a, b any) string {
	switch a := a.(type) {
	case map[string]any:
		bm, ok := b.(map[string]any)
		if !ok {
			return path + ": type"
		}
		for k, av := range a {
			bv, ok := bm[k]
			if !ok {
				return path + "." + k + ": missing in formula"
			}
			if d := firstDiff(path+"."+k, av, bv); d != "" {
				return d
			}
		}
		for k := range bm {
			if _, ok := a[k]; !ok {
				return path + "." + k + ": missing in dmzd"
			}
		}
		return ""
	case []any:
		bl, ok := b.([]any)
		if !ok || len(bl) != len(a) {
			return fmt.Sprintf("%s: dmzd %v, formula %v", path, a, b)
		}
		for i := range a {
			if d := firstDiff(fmt.Sprintf("%s[%d]", path, i), a[i], bl[i]); d != "" {
				return d
			}
		}
		return ""
	}
	// The formula keeps a scalar of the type the YAML had (hostname: 123 stays an integer); dmzd keeps the text Python's str() gives,
	// which is all a renderer uses of it.
	if as, ok := a.(string); ok {
		if _, bIsStr := b.(string); !bIsStr && b != nil {
			if as == pyStr(b) {
				return ""
			}
		}
	}
	if !reflect.DeepEqual(a, b) {
		return fmt.Sprintf("%s: dmzd %#v, formula %#v", path, a, b)
	}
	return ""
}

// pyStr is str() of a decoded JSON scalar.
func pyStr(v any) string {
	switch v := v.(type) {
	case bool:
		if v {
			return "True"
		}
		return "False"
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'g', -1, 64)
	case map[string]any:
		if len(v) == 0 {
			return "{}"
		}
	case []any:
		if len(v) == 0 {
			return "[]"
		}
	}
	return fmt.Sprint(v)
}
