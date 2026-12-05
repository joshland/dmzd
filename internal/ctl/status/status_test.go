// SPDX-License-Identifier: GPL-2.0-only

package status

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

const ipJ = `[
 {"ifname": "lo", "operstate": "UNKNOWN", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
 {"ifname": "wan0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "203.0.113.2", "prefixlen": 29}, {"family": "inet", "local": "203.0.113.3", "prefixlen": 29}]},
 {"ifname": "lan0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "10.10.0.1", "prefixlen": 24}, {"family": "inet", "local": "10.10.0.254", "prefixlen": 24}, {"family": "inet", "local": "10.10.1.254", "prefixlen": 24}]},
 {"ifname": "ha0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "192.168.255.1", "prefixlen": 30}]}
]`

var now = time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)

type env struct {
	c    *cli.Ctx
	out  *bytes.Buffer
	errb *bytes.Buffer
	run  *apply.FakeRunner
	root string
	cfg  string
}

func setup(t *testing.T, example string) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{out: &bytes.Buffer{}, errb: &bytes.Buffer{}, run: &apply.FakeRunner{}, root: root, cfg: filepath.Join(root, "gateway.yml")}
	e.c = &cli.Ctx{Prog: "dmzctl", Stdout: e.out, Stderr: e.errb, Stdin: strings.NewReader(""),
		Env: func(k string) string { return map[string]string{"DMZ_ROOT": root}[k] }, Runner: e.run, Now: func() time.Time { return now }, Ctx: context.Background()}
	if example != "" {
		b, err := os.ReadFile("../../../reference/examples/" + example)
		if err != nil {
			t.Fatal(err)
		}
		write(t, e.cfg, string(b))
	}
	return e
}

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (e *env) status() int {
	return cli.Execute(e.c, cli.Root("dmzctl"), []string{"-c", e.cfg, "status"})
}

func kea(t *testing.T, root, reply string) {
	t.Helper()
	p := filepath.Join(root, "run/kea/kea4-ctrl-socket")
	os.MkdirAll(filepath.Dir(p), 0o755)
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 4096)
			c.Read(buf)
			c.Write([]byte(reply))
			c.Close()
		}
	}()
}

func TestParseWgDump_RCLI12(t *testing.T) {
	text := "wgr0\tPRIV\tSERVERPUB\t51820\toff\n" +
		"wgr0\tPEERKEY1\t(none)\t198.51.100.4:5555\t10.99.0.2/32\t1700000000\t1000\t2000\t25\n" +
		"wgr0\tPEERKEY2\t(none)\t(none)\t10.99.0.3/32\t0\t0\t0\toff\n" +
		"other\tPEERX\t(none)\t(none)\t10.0.0.1/32\t5\tx\t7\t0\n"
	d := ParseWgDump(text)
	if d["wgr0"].PublicKey != "SERVERPUB" || len(d["wgr0"].Peers) != 2 || d["wgr0"].Peers[0].Handshake != 1700000000 || d["wgr0"].Peers[1].Endpoint != "" || d["wgr0"].Peers[0].Endpoint != "198.51.100.4:5555" {
		t.Errorf("%+v", d["wgr0"])
	}
	if d["other"] != nil {
		t.Error("a peer line of an unseen interface is ignored")
	}
	p := ParseWgDump("a\tP\tK\t1\toff\na\tQ\t(none)\t(none)\t1/32\tx\ty\tz\t0\n")["a"].Peers[0]
	if p.Handshake != 0 || p.Rx != 0 || p.Tx != 0 {
		t.Errorf("non-digit numbers are 0: %+v", p)
	}
}

func TestFullStatus_RCLI18_HaVpn(t *testing.T) {
	e := setup(t, "gateway-ha-vpn.yml")
	m, err := LoadModel(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	var josh, bob string
	for _, p := range m.Tunnel("wgr0").Peers {
		switch p.Name {
		case "josh-laptop":
			josh = p.PublicKey
		case "bob-phone":
			bob = p.PublicKey
		}
	}
	n := now.Unix()
	dump := fmt.Sprintf("wgr0\tPRIV\tPUB\t51820\toff\n"+
		"wgr0\t%s\t(none)\t198.51.100.4:5555\t10.99.0.2/32\t%d\t10\t20\t25\n"+
		"wgr0\t%s\t(none)\t198.51.100.8:6000\t10.99.0.3/32\t%d\t1048576\t2048\t25\n", josh, n-3000, bob, n-30)
	write(t, filepath.Join(e.root, "run/dmz/ha.state"), "MASTER\n")
	write(t, filepath.Join(e.root, "proc/sys/net/netfilter/nf_conntrack_count"), "10\n")
	write(t, filepath.Join(e.root, "proc/sys/net/netfilter/nf_conntrack_max"), "1000\n")
	kea(t, e.root, fmt.Sprintf(`{"result":0,"arguments":{"leases":[{"ip-address":"10.10.0.100","hw-address":"aa:bb:cc:00:00:01","cltt":%d,"valid-lft":3600,"state":0},{"ip-address":"10.10.0.101","cltt":1,"valid-lft":3600,"state":0},{"ip-address":"10.10.0.102","cltt":%d,"valid-lft":3600,"state":1}]}}`, n-10, n-10))
	e.run.On(`^ip -j addr`, apply.Result{Stdout: ipJ})
	e.run.On(`^systemctl is-active`, apply.Result{Code: 3, Stdout: "active\nactive\nactive\nactive\nfailed\nactive\nactive\nactive\nactive\nactive\ninactive\n"})
	e.run.On(`^ip netns exec remote`, apply.Result{Stdout: dump})
	e.run.On(`^ip netns exec s2s`, apply.Result{Code: 1, Stderr: "Cannot open network namespace"})
	if code := e.status(); code != 0 {
		t.Fatalf("exit %d: %s", code, e.errb)
	}
	want := `fw-a   HA primary / MASTER

Links
  wan0       UP       203.0.113.2/29, 203.0.113.3/29
  lan0       UP       10.10.0.1/24, 10.10.0.254/24, 10.10.1.254/24
  ha0        UP       192.168.255.1/30
  vh-remote  MISSING  -
  vh-s2s     MISSING  -
  shared addresses held here: 10.10.0.254/24 on lan0, 203.0.113.3/29 on wan0, 10.10.1.254/24 on lan0

Services
  systemd-networkd.service         active
  nftables.service                 active
  kea-dhcp4.service                active
  dnsdist.service                  active
  knot-resolver.service            failed   <--
  chronyd.service                  active
  keepalived.service               active
  conntrackd.service               active
  bird.service                     active
  dmz-vpn@remote.service           active
  dmz-vpn@s2s.service              inactive   <--

Traffic
  conntrack   10 / 1000 (1.0%)
  DHCP leases 1 active

VPN
  remote/wgr0: 1/2 peers connected
    bob-phone            handshake 30s ago  rx 1.0M tx 2.0K [INTERNET]
  s2s: n/a (namespace not running, or need root)
`
	if e.out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", e.out, want)
	}
	if strings.Contains(e.out.String(), "josh-laptop") {
		t.Error("stale handshake listed")
	}
}

func TestStatus_BrokenConfig_RCLI18(t *testing.T) {
	e := setup(t, "")
	write(t, e.cfg, "hostname: x\n")
	e.run.On(`^ip -j addr`, apply.Result{Stdout: ipJ})
	e.run.On(`^systemctl is-active`, apply.Result{Code: 3, Stdout: "active\nactive\n"})
	if code := e.status(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	out := e.out.String()
	for _, w := range []string{"! config problem: " + e.cfg + " is invalid:\n  (showing what can be seen without it; run `dmzctl validate`)\n\n(unknown host)\n\nLinks\n",
		"  wan0       UP ", "  lan0       UP ", "  ha0 ", "DHCP leases n/a (Kea not reachable)", "conntrack   n/a"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in\n%s", w, out)
		}
	}
	if strings.Contains(out, "  lo ") {
		t.Error("lo is not listed without a config")
	}
	if e.errb.Len() != 0 {
		t.Errorf("stderr %q", e.errb)
	}
}

// TestStatus_MissingFileAndTools covers R-CLI-18 (exit 0, what can be shown) and Q-CLI-10 (the lines naming the missing tools).
func TestStatus_MissingFileAndTools(t *testing.T) {
	e := setup(t, "")
	e.run.Default = apply.Result{Err: os.ErrNotExist} // no tool installed
	if code := e.status(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	out := e.out.String()
	// Q-CLI-10: one line per tool that could not be run, at the top, then the screen with what could be shown
	want := "! ip not available: command not found (is the package installed?)\n! systemctl not available: command not found (is the package installed?)\n\n" +
		"! config problem: cannot read " + e.cfg + ": No such file or directory\n"
	if !strings.HasPrefix(out, want) || !strings.Contains(out, "systemd-networkd.service         unknown   <--") {
		t.Errorf("%s", out)
	}
}

func TestStatus_Oneshot_RCLI18(t *testing.T) {
	for _, tt := range []struct {
		name, show string
		ok         bool
	}{
		{"success", "Result=success\nExecMainStatus=0\n", true},
		{"failed load", "Result=exit-code\nExecMainStatus=1\n", false},
		{"no output", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := setup(t, "gateway-standalone.yml")
			e.run.On(`^ip -j addr`, apply.Result{Stdout: ipJ})
			e.run.On(`^systemctl is-active`, apply.Result{Code: 3, Stdout: "active\ninactive\nactive\nactive\nactive\n"})
			e.run.On(`^systemctl show nftables.service`, apply.Result{Stdout: tt.show})
			e.status()
			var line string
			for _, l := range strings.Split(e.out.String(), "\n") {
				if strings.Contains(l, "nftables.service") {
					line = l
				}
			}
			if tt.ok && line != "  nftables.service                 active (oneshot, last run ok)" {
				t.Errorf("%q", line)
			}
			if !tt.ok && line != "  nftables.service                 inactive   <--" {
				t.Errorf("%q", line)
			}
		})
	}
}

func TestStatus_HaBackupInferred(t *testing.T) {
	e := setup(t, "gateway-ha-vpn.yml")
	e.run.On(`^ip -j addr`, apply.Result{Stdout: `[{"ifname":"wan0","operstate":"UP","addr_info":[{"family":"inet","local":"203.0.113.2","prefixlen":29}]},{"ifname":"lan0","operstate":"UP","addr_info":[{"family":"inet","local":"10.10.0.1","prefixlen":24}]}]`})
	write(t, filepath.Join(e.root, "run/dmz/ha.maint"), "1\n")
	e.status()
	out := e.out.String()
	if !strings.HasPrefix(out, "fw-a   HA primary / BACKUP  MAINTENANCE\n") || !strings.Contains(out, "shared addresses held here: none\n") {
		t.Errorf("%s", out)
	}
}

func TestActiveLeases_RCLI10(t *testing.T) {
	tests := []struct {
		name, reply string
		n           int
		err         string
	}{
		{"result 3 is empty", `{"result":3,"text":"0 IPv4 lease(s) found."}`, 0, ""},
		{"list reply", `[{"result":0,"arguments":{"leases":[{"ip-address":"1.1.1.1","cltt":` + fmt.Sprint(now.Unix()) + `,"valid-lft":100,"state":0}]}}]`, 1, ""},
		{"error", `{"result":1,"text":"boom"}`, 0, "Kea lease4-get-all: boom"},
		{"unreadable", `nonsense`, 0, "Kea returned an empty or unreadable response"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := setup(t, "")
			kea(t, e.root, tt.reply)
			n, err := ActiveLeases(e.c)
			if (err != nil) != (tt.err != "") || (err != nil && err.Error() != tt.err) || n != tt.n {
				t.Errorf("%d %v", n, err)
			}
		})
	}
	e := setup(t, "")
	if _, err := ActiveLeases(e.c); err == nil || !strings.Contains(err.Error(), "not found (is kea-dhcp4 running?)") {
		t.Errorf("%v", err)
	}
}

// R-CLI-89: without root, Kea's control socket refuses the connection; status says that the line needs root, not that Kea is unreachable.
func TestStatus_RCLI89_KeaPermissionSaysNeedsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root connects to a 0000 socket")
	}
	e := setup(t, "")
	write(t, e.cfg, "hostname: x\n")
	kea(t, e.root, `{"result":3,"text":"0 IPv4 lease(s) found."}`)
	if err := os.Chmod(filepath.Join(e.root, "run/kea/kea4-ctrl-socket"), 0); err != nil {
		t.Fatal(err)
	}
	e.run.On(`^ip -j addr`, apply.Result{Stdout: "[]"})
	if code := e.status(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if out := e.out.String(); !strings.Contains(out, "  DHCP leases n/a (needs root)\n") || strings.Contains(out, "not reachable") {
		t.Errorf("got\n%s", out)
	}
}

// R-DNS-31: where the family has no Knot Resolver (Fedora) the status does not expect knot-resolver.service; elsewhere it does.
func TestConfiguredUnits_RDNS31_NoKnotOnFedora(t *testing.T) {
	for _, tc := range []struct {
		distro   string
		wantKnot bool
	}{{"", true}, {"arch", true}, {"fedora", false}} {
		m := &model.Model{Distro: tc.distro, Lans: []*model.Lan{{Dns: model.Dns{Enabled: true}}}}
		var dnsdist, knot bool
		for _, u := range ConfiguredUnits(m) {
			dnsdist = dnsdist || u.Name == "dnsdist.service"
			knot = knot || u.Name == "knot-resolver.service"
		}
		if !dnsdist || knot != tc.wantKnot {
			t.Errorf("distro %q: dnsdist %v knot %v, want knot %v", tc.distro, dnsdist, knot, tc.wantKnot)
		}
	}
}

// TestLoadModel_RCFG59_SplitLayout: the model of a dmzd.yml with its node.yml beside it is the model of the merged document.
func TestLoadModel_RCFG59_SplitLayout(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", "gateway-standalone.yml"))
	if err != nil {
		t.Fatal(err)
	}
	node, shared, err := config.Split(b)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for n, d := range map[string][]byte{config.NodeFile: node, config.MainFile: shared} {
		if err := os.WriteFile(filepath.Join(dir, n), d, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	m, err := LoadModel(filepath.Join(dir, config.MainFile))
	if err != nil || m.Wan == nil {
		t.Fatalf("model: %v", err)
	}
}
