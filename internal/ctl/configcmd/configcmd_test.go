// SPDX-License-Identifier: GPL-2.0-only

package configcmd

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
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/backup"
)

type env struct {
	root     string
	out, err *bytes.Buffer
}

// newEnv is a scratch root with two NICs and the standalone example as the box's configuration (split into node.yml and dmzd.yml).
func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	for _, n := range []struct{ name, mac string }{{"enp1s0", "52:54:00:00:00:01"}, {"enp2s0", "52:54:00:00:00:02"}} {
		dir := filepath.Join(root, "sys/class/net", n.name)
		for _, d := range []string{dir, filepath.Join(dir, "device")} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for k, v := range map[string]string{"address": n.mac + "\n", "carrier": "1\n", "operstate": "up\n"} {
			if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", "gateway-standalone.yml"))
	if err != nil {
		t.Fatal(err)
	}
	node, shared, err := config.Split(b)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "etc/dmz")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, config.NodeFile), node, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, config.MainFile), shared, 0o640); err != nil {
		t.Fatal(err)
	}
	return &env{root: root, out: &bytes.Buffer{}, err: &bytes.Buffer{}}
}

func (e *env) ctl(spec *cli.Spec, args ...string) int {
	e.out.Reset()
	e.err.Reset()
	vars := map[string]string{"DMZ_ROOT": e.root}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.err, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] }, Runner: &apply.FakeRunner{},
		Now: time.Now, Ctx: context.Background()}
	return cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{spec}}, args)
}

// TestExportImport_RCLI104_RoundTrip: export carries no NIC binding and no secret value; import binds each interface with --zone, writes node.yml and
// dmzd.yml, and the result is the original document with the new MACs; an unbound interface, an unknown NIC, one NIC twice and a --zone that names nothing
// are refused and write nothing.
func TestExportImport_RCLI104_RoundTrip(t *testing.T) {
	e := newEnv(t)
	exp := filepath.Join(t.TempDir(), "export.yml")
	if rc := e.ctl(Spec(), "config", "export", exp); rc != 0 {
		t.Fatalf("export: %d %s", rc, e.err)
	}
	b, _ := os.ReadFile(exp)
	if strings.Contains(string(b), "match:") || strings.Contains(string(b), "aa:bb:cc:dd:ee") {
		t.Fatalf("the export carries a NIC binding:\n%s", b)
	}
	before, _ := os.ReadFile(filepath.Join(e.root, "etc/dmz", config.NodeFile))
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"unbound without a terminal", []string{"--zone", "wan0=enp1s0"}, "lan0 has no NIC: give --zone lan0=IFACE"},
		{"a NIC that is not there", []string{"--zone", "wan0=enp1s0", "--zone", "lan0=eth9"}, `no NIC "eth9"`},
		{"one NIC twice", []string{"--zone", "wan0=enp1s0", "--zone", "lan0=enp1s0"}, "already bound to wan0"},
		{"a name of no interface", []string{"--zone", "wan0=enp1s0", "--zone", "lan0=enp2s0", "--zone", "dmz=enp2s0"}, "names no interface of the file: dmz"},
	} {
		if rc := e.ctl(Spec(), append([]string{"config", "import", exp, "--no-secrets"}, tc.args...)...); rc == 0 || !strings.Contains(e.err.String(), tc.want) {
			t.Errorf("%s: rc %d, stderr %q", tc.name, rc, e.err)
		}
		if now, _ := os.ReadFile(filepath.Join(e.root, "etc/dmz", config.NodeFile)); !bytes.Equal(now, before) {
			t.Fatalf("%s: node.yml changed", tc.name)
		}
	}
	if rc := e.ctl(Spec(), "config", "import", exp, "--no-secrets", "--zone", "wan0=enp1s0", "--zone", "lan0=enp2s0"); rc != 0 {
		t.Fatalf("import: %d %s", rc, e.err)
	}
	node, _ := os.ReadFile(filepath.Join(e.root, "etc/dmz", config.NodeFile))
	if !strings.Contains(string(node), "52:54:00:00:00:01") || !strings.Contains(string(node), "52:54:00:00:00:02") {
		t.Errorf("node.yml lacks the new MACs:\n%s", node)
	}
	merged, err := config.ReadFile(filepath.Join(e.root, "etc/dmz", config.MainFile))
	if err != nil {
		t.Fatal(err)
	}
	orig, _ := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", "gateway-standalone.yml"))
	want := strings.NewReplacer("aa:bb:cc:dd:ee:01", "52:54:00:00:00:01", "aa:bb:cc:dd:ee:02", "52:54:00:00:00:02").Replace(string(orig))
	d1, _ := config.Parse(merged)
	d2, _ := config.Parse([]byte(want))
	if config.Canonical(d1) != config.Canonical(d2) {
		t.Errorf("the imported document is not the original with the new MACs:\n%s", merged)
	}
	if !strings.Contains(e.out.String(), "nothing applied") {
		t.Errorf("stdout %q", e.out)
	}
}

// TestConfigGroup_RCLI105_OldNamesAreAliases: the group holds backup, restore, import, export and migrate; the old top-level name runs the same command and
// names the new form.
func TestConfigGroup_RCLI105_OldNamesAreAliases(t *testing.T) {
	var names []string
	for _, s := range Spec().Subs {
		names = append(names, s.Name)
	}
	if got := strings.Join(names, " "); got != "backup restore export import migrate" {
		t.Errorf("config holds %s", got)
	}
	e := newEnv(t)
	if rc := e.ctl(cli.AliasOf(backup.BackupSpec(), "dmzctl config backup"), "backup", "list"); rc != 0 {
		t.Fatalf("backup list: %d %s", rc, e.err)
	}
	if !strings.Contains(e.err.String(), "this is now `dmzctl config backup list`") {
		t.Errorf("no alias note: %q", e.err)
	}
	if rc := e.ctl(Spec(), "config", "backup", "list"); rc != 0 || strings.Contains(e.err.String(), "note:") {
		t.Errorf("config backup list: %d %q", rc, e.err)
	}
}

// placeholderDoc is the export with device names typed on a workstation (Q-WEB-13 1A): wan0 and lan0 carry `match: {name: ...}`.
func placeholderDoc(t *testing.T, e *env, wan, lan string) string {
	t.Helper()
	exp := filepath.Join(t.TempDir(), "export.yml")
	if rc := e.ctl(Spec(), "config", "export", exp); rc != 0 {
		t.Fatalf("export: %d %s", rc, e.err)
	}
	b, _ := os.ReadFile(exp)
	v, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	doc := v.(*config.Map)
	for k, name := range map[string]string{"wan": wan, "lan": lan} {
		if name == "" {
			continue
		}
		m := config.NewMap()
		m.Set("name", name)
		asMap(get(doc, k)).Set("match", m)
	}
	text, err := cli.Dump(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exp, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return exp
}

// TestImport_QWEB13_DeviceNamesBindWithoutPrompts: a workstation document that names each interface's device binds them to the NICs' MACs with no
// prompt and no --zone, and no device name is left in node.yml (report-137); a name that is no NIC and one NIC named twice refuse and write nothing;
// --zone wins over the document's name.
func TestImport_QWEB13_DeviceNamesBindWithoutPrompts(t *testing.T) {
	for _, tc := range []struct {
		name, wan, lan string
		args           []string
		want           string // stderr of a refusal; "" for a success
	}{
		{"both named", "enp1s0", "enp2s0", nil, ""},
		{"a name that is no NIC", "enp1s0", "eth9", nil, `no NIC "eth9"`},
		{"one NIC twice", "enp1s0", "enp1s0", nil, "already bound to wan0"},
		{"--zone wins", "enp1s0", "eth9", []string{"--zone", "lan0=enp2s0"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			exp := placeholderDoc(t, e, tc.wan, tc.lan)
			before, _ := os.ReadFile(filepath.Join(e.root, "etc/dmz", config.NodeFile))
			rc := e.ctl(Spec(), append([]string{"config", "import", exp, "--no-secrets"}, tc.args...)...)
			node, _ := os.ReadFile(filepath.Join(e.root, "etc/dmz", config.NodeFile))
			if tc.want != "" {
				if rc == 0 || !strings.Contains(e.err.String(), tc.want) {
					t.Errorf("rc %d, stderr %q, want %q", rc, e.err, tc.want)
				}
				if !bytes.Equal(node, before) {
					t.Error("node.yml changed")
				}
				return
			}
			if rc != 0 {
				t.Fatalf("import: %d %s", rc, e.err)
			}
			if !strings.Contains(string(node), "52:54:00:00:00:01") || !strings.Contains(string(node), "52:54:00:00:00:02") {
				t.Errorf("node.yml lacks the MACs:\n%s", node)
			}
			if strings.Contains(string(node), "enp1s0") || strings.Contains(string(node), "eth9") {
				t.Errorf("a device name is left in node.yml:\n%s", node)
			}
		})
	}
}

// TestExport_RCLI118_Anonymized: `config export --anonymize` of the standalone example and of the home example (VPN peers, reservations, DNS names):
// no identifying value is left (host names, domains, reservation names and MACs, the public WAN address, peer names and keys, comments), structure and
// settings stay, the map file (0600) reads the names back, and the anonymized standalone export imports and validates on a fresh box. The flags of
// --anonymize are refused without it.
func TestExport_RCLI118_Anonymized(t *testing.T) {
	for _, tc := range []struct {
		name       string
		node, main string // "" for the standalone example newEnv writes
		gone, kept []string
	}{
		{name: "standalone", gone: []string{"fw-a", "lan.example.net", "example.net", "printer", "aa:bb:cc:00:00:01", "203.0.113.2"},
			kept: []string{"name: wan0", "name: lan0", "lan_to_wan: allow", "lease_time: 3600", "port: 443"}},
		{name: "home", node: "../../../examples/home/node.yml", main: "../../../examples/home/dmzd.yml",
			gone: []string{"alex-phone", "sam-laptop", "home.example.net", "nas.home.arpa", "camera-door", "aa:bb:cc:00:10:20",
				"K9gGyX8OAK8aH8Myj6djqSaXI8jbj6xPk69x2xhtbpA=", "the family's phones"},
			kept: []string{"name: phones", "action: nxdomain", "secret_file: /etc/dmz/ddns/cloudflare"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			if tc.node != "" {
				for src, dst := range map[string]string{tc.node: config.NodeFile, tc.main: config.MainFile} {
					b, err := os.ReadFile(src)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(e.root, "etc/dmz", dst), b, 0o640); err != nil {
						t.Fatal(err)
					}
				}
			}
			dir := t.TempDir()
			exp, km := filepath.Join(dir, "anon.yml"), filepath.Join(dir, "map.tsv")
			if rc := e.ctl(Spec(), "config", "export", "--anonymize", "--keep-map", km, exp); rc != 0 {
				t.Fatalf("export: %d %s", rc, e.err)
			}
			if strings.Contains(e.err.String(), "invalid") {
				t.Errorf("anonymizing made it invalid: %s", e.err)
			}
			b, _ := os.ReadFile(exp)
			low := strings.ToLower(string(b))
			for _, g := range tc.gone {
				if strings.Contains(low, strings.ToLower(g)) {
					t.Errorf("%q is in the anonymized export", g)
				}
			}
			for _, k := range tc.kept {
				if !strings.Contains(string(b), k) {
					t.Errorf("%q is not kept", k)
				}
			}
			st, err := os.Stat(km)
			if err != nil || st.Mode().Perm() != 0o600 {
				t.Fatalf("the map file: %v %v", err, st)
			}
			m, _ := os.ReadFile(km)
			if !strings.Contains(string(m), "\t"+tc.gone[1]+"\n") && !strings.Contains(string(m), "\t"+tc.gone[0]+"\n") {
				t.Errorf("the map does not read the names back:\n%s", m)
			}
			if tc.node == "" { // it imports on a fresh box, which validates it
				if rc := e.ctl(Spec(), "config", "import", exp, "--no-secrets", "--zone", "wan0=enp1s0", "--zone", "lan0=enp2s0"); rc != 0 {
					t.Fatalf("the anonymized export does not import: %d %s\n%s", rc, e.err, b)
				}
			}
		})
	}
	e := newEnv(t)
	if rc := e.ctl(Spec(), "config", "export", "--keep-map", "/dev/null"); rc == 0 || !strings.Contains(e.err.String(), "go with --anonymize") {
		t.Errorf("--keep-map without --anonymize: %d %s", rc, e.err)
	}
}
