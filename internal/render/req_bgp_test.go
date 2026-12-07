// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// R-BGP-1: BIRD is in use or refused, per the golden error cases of the formula.
func TestBird_RBGP1_Refusals(t *testing.T) {
	for _, c := range []string{"bird-unused", "bird-wan", "wan-dhcp-bird", "vpn-bird", "multi-zones", "sw-mode"} {
		src, err := os.ReadFile(filepath.Join("..", "..", "reference", "golden_errors", c+".yml"))
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join("..", "..", "reference", "golden_errors", c+".errors"))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := config.Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(validate.Validate(doc), "\n")
		n := 0
		for _, l := range strings.Split(strings.TrimSpace(string(want)), "\n") {
			if !strings.Contains(l, "bird") {
				continue
			}
			n++
			if !strings.Contains(got+"\n", l+"\n") {
				t.Errorf("%s: error %q not reported; got:\n%s", c, l, got)
			}
		}
		if n == 0 {
			t.Errorf("%s: no bird error in the golden", c)
		}
	}
	// in use: the standalone example has no bird block and renders no bird file; a bird block with a bird WAN is accepted
	p := rqPlan(t, "gateway-standalone", "")
	for _, f := range p.Files {
		if strings.Contains(f.Path, "bird") {
			t.Errorf("standalone plans %s", f.Path)
		}
	}
	if rqPlan(t, "gateway-bird-ha", "").File("/etc/bird/dmz-vpn.conf") == nil {
		t.Error("bird wan/lan: no include")
	}
}

// R-BGP-2
func TestBird_RBGP2_PlanShape(t *testing.T) {
	p := rqPlan(t, "gateway-bird-ha", "")
	pkg := false
	for _, k := range p.Packages {
		pkg = pkg || k == "bird"
	}
	if !pkg {
		t.Error("package bird missing")
	}
	var svc bool
	for _, s := range p.Services {
		if s.Name == "bird.service" && s.Component == "bird" && s.Enabled && s.State != nil && *s.State == "started" {
			svc = true
		}
	}
	if !svc {
		t.Error("bird.service not enabled and started")
	}
	for _, path := range []string{"/etc/bird/dmz-vpn.conf", "/etc/bird/dmz-example.conf"} {
		if f := p.File(path); f == nil || f.Component != "bird" {
			t.Errorf("%s: %+v", path, f)
		}
	}
	// without bird: the files are owned (removed as stale), the service is never touched
	q := rqPlan(t, "gateway-standalone", "")
	owned := strings.Join(q.OwnedGlobs, " ")
	for _, o := range []string{"/etc/bird/dmz-vpn.conf", "/etc/bird/dmz-example.conf", "/etc/systemd/system/bird.service.d/dmz-ha.conf"} {
		if !strings.Contains(owned, o) {
			t.Errorf("%s not owned", o)
		}
	}
	for _, s := range q.Services {
		if s.Name == "bird.service" {
			t.Errorf("bird.service managed without bird: %+v", s)
		}
	}
	for _, k := range q.Packages {
		if k == "bird" {
			t.Error("package bird without bird")
		}
	}
}

// R-BGP-3
func TestBird_RBGP3_Include(t *testing.T) {
	p := rqPlan(t, "gateway-ha-vpn", "")
	f := p.File("/etc/bird/dmz-vpn.conf")
	if f == nil || f.Mode != 0o644 || f.Validate != "bird -p -c %s" || strings.Join(f.Notify, ",") != "reload bird" {
		t.Fatalf("%+v", f)
	}
	rqOrder(t, "include", f.Content,
		"filter dmz_out_lan {\n    if net ~ [ 10.10.0.0/24, 10.10.1.0/24 ] then accept;\n    reject;\n}",
		"filter dmz_in_branch1 {\n    if net ~ DMZ_VPN_MARTIANS then reject;\n    if net ~ DMZ_VPN_OWN then reject;\n    if net ~ [ 192.168.50.0/24+ ] then accept;\n    reject;\n}",
		"protocol bgp dmz_branch1 {\n    description \"dmz site branch1\";\n    local 10.98.255.1 as 65001;\n    neighbor 172.31.1.2 as 65010;\n    multihop 2;\n    disabled yes;   # enabled on the VRRP MASTER by /usr/lib/dmz/ha\n    ipv4 {\n        import filter dmz_in_branch1;\n        import limit 1000 action restart;\n        export filter dmz_out_lan;\n    };\n}")
	// no bird peer: only the comment
	n := rqFile(t, rqPlan(t, "gateway-bird-ha", ""), "/etc/bird/dmz-vpn.conf")
	if !strings.HasSuffix(n, "# (no VPN peers use routing: bird)\n") || strings.Contains(n, "filter") || strings.Contains(n, "protocol") {
		t.Errorf("empty include: %s", n)
	}
}

// R-BGP-4
func TestBird_RBGP4_Example(t *testing.T) {
	p := rqPlan(t, "gateway-ha-vpn", "")
	f := p.File("/etc/bird/dmz-example.conf")
	if f == nil || f.Mode != 0o644 || len(f.Notify) != 0 || f.Validate != "" {
		t.Fatalf("%+v", f)
	}
	rqOrder(t, "example", f.Content, "log syslog all;\n", "router id 10.10.0.1;\n", "protocol device {\n}", "protocol direct lan_direct {\n    ipv4;\n    interface \"lan0\";\n}",
		"protocol kernel {\n    ipv4 {\n        import all;\n        export where source = RTS_BGP;\n    };\n}", "include \"/etc/bird/dmz-vpn.conf\";\n")
}

// R-BGP-8
func TestBird_RBGP8_Gate(t *testing.T) {
	p := rqPlan(t, "gateway-ha-vpn", "")
	g := p.File("/usr/lib/dmz/ha/bird-gate.sh")
	if g == nil || g.Mode != 0o755 {
		t.Fatalf("%+v", g)
	}
	for _, w := range []string{`STATE="$(cat /run/dmz/ha.state 2>/dev/null || echo BACKUP)"`, `if [ "$STATE" = MASTER ]; then CMD=enable; else CMD=disable; fi`,
		`birdc "$CMD" "dmz_*" >/dev/null 2>&1 || true`, "exit 0"} {
		if !strings.Contains(g.Content, w) {
			t.Errorf("gate lacks %q", w)
		}
	}
	// report-71: "-+", the gate runs outside bird.service's sandbox (it writes /etc/bird/dmz-role.conf)
	d := p.File("/etc/systemd/system/bird.service.d/dmz-ha.conf")
	if d == nil || strings.Join(d.Notify, ",") != "daemon-reload,reload bird" ||
		!strings.Contains(d.Content, "ExecStartPost=-+/usr/lib/dmz/ha/bird-gate.sh\n") || !strings.Contains(d.Content, "ExecReload=-+/usr/lib/dmz/ha/bird-gate.sh\n") {
		t.Errorf("drop-in %+v", d)
	}
	n := rqFile(t, p, "/usr/lib/dmz/ha/notify.sh")
	if !strings.HasSuffix(n, "[ -x /usr/lib/dmz/ha/bird-gate.sh ] && /usr/lib/dmz/ha/bird-gate.sh\nexit 0\n") {
		t.Errorf("notify tail: %q", n[len(n)-120:])
	}
	// no HA, no gate
	if q := rqPlan(t, "gateway-standalone", ""); q.File("/usr/lib/dmz/ha/bird-gate.sh") != nil {
		t.Error("gate without HA")
	}
}
