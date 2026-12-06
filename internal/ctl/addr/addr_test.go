// SPDX-License-Identifier: GPL-2.0-only

package addr

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

type env struct {
	t        *testing.T
	root     string
	cfg      string
	out, err *bytes.Buffer
	run      *apply.FakeRunner
}

func newEnv(t *testing.T, example string) *env {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", example))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	cfg := filepath.Join(root, "gateway.yml")
	if err := os.WriteFile(cfg, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, root: root, cfg: cfg, out: &bytes.Buffer{}, err: &bytes.Buffer{}, run: &apply.FakeRunner{}}
}

func (e *env) ctl(args ...string) int {
	e.out.Reset()
	e.err.Reset()
	vars := map[string]string{"DMZ_ROOT": e.root, "DMZ_CONFIG": e.cfg}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] }, Runner: e.run,
		Now: time.Now, Ctx: context.Background()}
	return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"addr"}, args...))
}

func (e *env) data() *config.Map {
	e.t.Helper()
	m, err := cli.LoadConfig(e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return m
}

func (e *env) dump() string {
	b, _ := os.ReadFile(e.cfg)
	return string(b)
}

func get(m *config.Map, path ...string) any {
	var v any = m
	for _, p := range path {
		mm, ok := v.(*config.Map)
		if !ok {
			return nil
		}
		v, _ = mm.Get(p)
	}
	return v
}

func list(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, e := range l {
		out = append(out, e.(string))
	}
	return out
}

func TestList_RCLI24(t *testing.T) {
	tests := []struct {
		example string
		want    string
	}{
		{"gateway-ha-vpn.yml", "ZONE  KIND           ADDRESS          INTERFACE\n" +
			"wan   primary        203.0.113.2/29   wan0\n" +
			"lan   primary        10.10.0.1/24     lan0\n" +
			"lan   secondary      10.10.1.1/24     lan0\n" +
			"ha    primary        192.168.255.1/30 ha0\n" +
			"wan   vip            203.0.113.3/29   (shared)\n" +
			"lan   vip            10.10.0.254/24   (shared)\n" +
			"wan   vip-secondary  203.0.113.6/29   (shared)\n" +
			"lan   vip-secondary  10.10.1.254/24   (shared)\n"},
	}
	for _, tc := range tests {
		e := newEnv(t, tc.example)
		if rc := e.ctl("list"); rc != 0 {
			t.Fatalf("rc %d: %s", rc, e.err)
		}
		// the table is checked by columns: every line has the four cells in order
		got, want := strings.Fields(e.out.String()), strings.Fields(tc.want)
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s:\n got %q\nwant %q", tc.example, got, want)
		}
		for _, l := range strings.Split(strings.TrimSuffix(e.out.String(), "\n"), "\n") {
			if l != strings.TrimRight(l, " ") {
				t.Errorf("trailing space in %q", l)
			}
		}
	}
}

func TestList_RCLI24_DHCPWanAndZones(t *testing.T) {
	e := newEnv(t, "gateway-multi-lan.yml")
	if rc := e.ctl("list"); rc != 0 {
		t.Fatal(e.err.String())
	}
	if !strings.Contains(e.out.String(), "lan ") {
		t.Errorf("zone names missing:\n%s", e.out)
	}
	e = newEnv(t, "gateway-standalone.yml")
	e.ctl("list")
	if !strings.HasPrefix(e.out.String(), "ZONE  KIND     ADDRESS") {
		t.Errorf("header: %q", e.out.String())
	}
}

func TestAddHA_RCLI24(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	steps := []struct {
		args []string
		rc   int
		msg  string // in stderr
	}{
		{[]string{"add", "lan", "10.10.2.1/24", "--no-apply"}, 1, "--vip"},
		{[]string{"add", "lan", "10.10.2.1/24", "--vip", "10.10.2.254/24", "--no-apply"}, 0, ""},
	}
	for _, s := range steps {
		if rc := e.ctl(s.args...); rc != s.rc || !strings.Contains(e.err.String(), s.msg) {
			t.Fatalf("%v: rc %d (want %d) stderr %q", s.args, rc, s.rc, e.err)
		}
	}
	if !strings.Contains(e.out.String(), "added 10.10.2.1/24 and 10.10.2.254/24 (shared)") || !strings.Contains(e.out.String(), "not applied (--no-apply)") {
		t.Errorf("stdout %q", e.out)
	}
	d := e.data()
	if g := list(get(d, "lan", "secondary")); len(g) != 2 || g[1] != "10.10.2.1/24" {
		t.Errorf("lan.secondary %v", g)
	}
	if g := list(get(d, "ha", "vip", "secondary")); g[len(g)-1] != "10.10.2.254/24" {
		t.Errorf("ha.vip.secondary %v", g)
	}
	if _, err := os.Stat(e.cfg + ".bak"); err != nil {
		t.Errorf("no backup: %v", err)
	}
	if !strings.HasPrefix(e.dump(), cli.EditHeader) {
		t.Errorf("header missing")
	}
}

func TestAdd_RCLI24_Cases(t *testing.T) {
	tests := []struct {
		name    string
		example string
		args    []string
		rc      int
		err     string
		out     string
	}{
		{"alias same subnet, no vip", "gateway-ha-vpn.yml", []string{"add", "wan", "203.0.113.4/29"}, 0, "", "added 203.0.113.4/29\n"},
		{"shared only", "gateway-ha-vpn.yml", []string{"add", "wan", "--vip", "203.0.113.5/29"}, 0, "", "added 203.0.113.5/29 (shared)\n"},
		{"validator: already used", "gateway-ha-vpn.yml", []string{"add", "lan", "10.10.0.1/24"}, 1, "already used", ""},
		{"extra network needs vip", "gateway-ha-vpn.yml", []string{"add", "lan", "10.10.0.129/25"}, 1, "the extra network 10.10.0.128/25 needs a shared address; add --vip", ""},
		{"overlap", "gateway-ha-vpn.yml", []string{"add", "lan", "10.10.0.129/25", "--vip", "10.10.0.200/25"}, 1, "overlaps", ""},
		{"vip without network", "gateway-ha-vpn.yml", []string{"add", "lan", "--vip", "10.77.0.254/24"}, 1, "not in any LAN/WAN network", ""},
		{"not an address", "gateway-ha-vpn.yml", []string{"add", "lan", "banana"}, 1, "'banana' is not an IPv4 address with prefix (e.g. 10.10.1.1/24)", ""},
		{"no prefix", "gateway-ha-vpn.yml", []string{"add", "lan", "10.10.2.1"}, 1, "IPv4 address with prefix", ""},
		{"nothing given", "gateway-ha-vpn.yml", []string{"add", "lan"}, 1, "dmzctl: give an address, and/or --vip with HA", ""},
		{"duplicate secondary", "gateway-ha-vpn.yml", []string{"add", "lan", "10.10.1.1/24", "--vip", "10.10.1.250/24"}, 1, "10.10.1.1/24 is already a lan secondary address", ""},
		{"duplicate vip", "gateway-ha-vpn.yml", []string{"add", "lan", "--vip", "10.10.1.254/24"}, 1, "10.10.1.254/24 is already a shared address", ""},
		{"vip without ha", "gateway-standalone.yml", []string{"add", "lan", "10.10.1.1/24", "--vip", "10.10.1.254/24"}, 1, "--vip needs HA enabled (ha.enabled: true)", ""},
		{"standalone lan", "gateway-standalone.yml", []string{"add", "lan", "10.10.1.1/24"}, 0, "", "added 10.10.1.1/24\n"},
		{"bad zone", "gateway-standalone.yml", []string{"add", "dmz", "10.0.0.1/24"}, 2, "invalid choice: 'dmz'", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.example)
			before := e.dump()
			args := tc.args
			if tc.rc != 2 {
				args = append(append([]string{}, args...), "--no-apply")
			}
			rc := e.ctl(args...)
			if rc != tc.rc || !strings.Contains(e.err.String(), tc.err) {
				t.Fatalf("rc %d (want %d)\nstderr %q (want %q)", rc, tc.rc, e.err, tc.err)
			}
			if tc.out != "" && !strings.HasPrefix(e.out.String(), tc.out) {
				t.Errorf("stdout %q, want prefix %q", e.out, tc.out)
			}
			if tc.rc != 0 && e.dump() != before {
				t.Error("a refused change wrote the config")
			}
		})
	}
}

func TestRm_RCLI24(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	// the node address alone would orphan the shared one
	if rc := e.ctl("rm", "lan", "10.10.1.1/24", "--no-apply"); rc != 1 || !strings.Contains(e.err.String(), "--vip 10.10.1.254/24") {
		t.Fatalf("rc %d %q", rc, e.err)
	}
	if got := list(get(e.data(), "lan", "secondary")); len(got) != 1 {
		t.Errorf("the refused change was written: %v", got)
	}
	if rc := e.ctl("rm", "lan", "10.10.1.1/24", "--vip", "10.10.1.254/24", "--no-apply"); rc != 0 {
		t.Fatalf("rc %d %q", rc, e.err)
	}
	d := e.data()
	if v := get(d, "lan", "secondary"); v != nil {
		t.Errorf("empty list kept: %v", v)
	}
	if g := list(get(d, "ha", "vip", "secondary")); len(g) != 1 || g[0] != "203.0.113.6/29" {
		t.Errorf("vip secondary %v", g)
	}
	if !strings.HasPrefix(e.out.String(), "removed 10.10.1.1/24\n") {
		t.Errorf("stdout %q", e.out)
	}
	// 203.0.113.6/29 is the egress address of a VPN policy: the validator refuses
	if rc := e.ctl("rm", "wan", "203.0.113.6/29", "--no-apply"); rc != 1 || !strings.Contains(e.err.String(), "egress_ip") {
		t.Errorf("rc %d %q", rc, e.err)
	}
	// add a shared-only address and take it away again
	e.ctl("add", "wan", "--vip", "203.0.113.5/29", "--no-apply")
	if rc := e.ctl("rm", "wan", "203.0.113.5/29", "--no-apply"); rc != 0 {
		t.Fatalf("rc %d %q", rc, e.err)
	}
	for _, v := range list(get(e.data(), "ha", "vip", "secondary")) {
		if v == "203.0.113.5/29" {
			t.Error("not removed")
		}
	}
	if rc := e.ctl("rm", "lan", "10.99.9.9/24", "--no-apply"); rc != 1 || !strings.Contains(e.err.String(), "10.99.9.9/24 is not a lan secondary or shared address (see `dmzctl addr list`)") {
		t.Errorf("rc %d %q", rc, e.err)
	}
	if rc := e.ctl("rm", "wan", "203.0.113.5/29", "--vip", "1.1.1.1/24", "--no-apply"); rc != 1 {
		t.Errorf("rc %d", rc)
	}
}

func TestRmStandalone_RCLI24(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	e.ctl("add", "lan", "10.10.1.1/24", "--no-apply")
	e.ctl("add", "wan", "203.0.113.4/29", "--no-apply")
	d := e.data()
	if g := list(get(d, "lan", "secondary")); len(g) != 1 || g[0] != "10.10.1.1/24" {
		t.Errorf("lan %v", g)
	}
	if rc := e.ctl("rm", "lan", "10.10.1.1/24", "--no-apply"); rc != 0 {
		t.Fatal(e.err.String())
	}
	if get(e.data(), "lan", "secondary") != nil {
		t.Error("secondary kept")
	}
}

func TestDryRunAndApply_RCLI6(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	before := e.dump()
	if rc := e.ctl("add", "wan", "203.0.113.4/29", "--dry-run"); rc != 0 {
		t.Fatal(e.err.String())
	}
	if e.dump() != before || !strings.Contains(e.out.String(), "+  secondary:\n+  - 203.0.113.4/29\n") {
		t.Errorf("dry run: %q", e.out)
	}
	if !strings.HasPrefix(e.out.String(), "--- current\n+++ proposed\n") {
		t.Errorf("diff header: %q", e.out)
	}
	// without --no-apply the apply runs (files below DMZ_ROOT, no services)
	if rc := e.ctl("add", "wan", "203.0.113.4/29"); rc != 0 {
		t.Fatalf("rc %d: %s", rc, e.err)
	}
	if !strings.HasPrefix(e.out.String(), "added 203.0.113.4/29\n") {
		t.Errorf("stdout %q", e.out)
	}
	if _, err := os.Stat(filepath.Join(e.root, "etc/dmz/nftables.nft")); err != nil {
		t.Errorf("not applied: %v", err)
	}
}

func TestMissingConfig(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	os.Remove(e.cfg)
	if rc := e.ctl("list"); rc != 1 || !strings.Contains(e.err.String(), "dmzctl: cannot read "+e.cfg+": No such file or directory") {
		t.Errorf("rc %d %q", rc, e.err)
	}
}

// TestAddRm_RCFG60_SplitBoxWritesNodeYml (Q-CFG-14 A): on a box with node.yml and dmzd.yml, `addr add` and `addr rm` change node.yml (an address is a node
// key) and leave dmzd.yml as it was; 2.1.21 refused them.
func TestAddRm_RCFG60_SplitBoxWritesNodeYml(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	b, _ := os.ReadFile(e.cfg)
	node, shared, err := config.Split(b)
	if err != nil {
		t.Fatal(err)
	}
	np, mp := filepath.Join(e.root, config.NodeFile), filepath.Join(e.root, config.MainFile)
	if err := os.WriteFile(np, node, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, shared, 0o640); err != nil {
		t.Fatal(err)
	}
	os.Remove(e.cfg)
	e.cfg = mp
	for _, step := range []struct {
		args []string
		want bool
	}{
		{[]string{"add", "wan", "203.0.113.4/29", "--no-apply"}, true},
		{[]string{"rm", "wan", "203.0.113.4/29", "--no-apply"}, false},
	} {
		if rc := e.ctl(step.args...); rc != 0 {
			t.Fatalf("%v: rc %d: %s", step.args, rc, e.err)
		}
		n, _ := os.ReadFile(np)
		if strings.Contains(string(n), "203.0.113.4/29") != step.want {
			t.Errorf("%v: node.yml has the address = %v, want %v:\n%s", step.args, !step.want, step.want, n)
		}
		s, _ := os.ReadFile(mp)
		before, _ := config.Parse(shared)
		after, _ := config.Parse(s)
		if config.Canonical(before) != config.Canonical(after) { // re-encoding the same document is no change
			t.Errorf("%v: dmzd.yml changed:\n%s", step.args, s)
		}
	}
}
