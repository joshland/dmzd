// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// The time service (Q-TIME-1): chrony on the host, NTP for the served LAN zones, DHCP option 42, the shared-WAN follower.

const timeV2 = "\nschema_version: 2\n"

func timeStandalone(t *testing.T, edit func(string) string) *plan.Plan {
	t.Helper()
	return rqPlanEdit(t, "gateway-standalone", func(s string) string { return edit(s + timeV2) })
}

func hasLine(text, line string) bool {
	for _, l := range strings.Split(text, "\n") {
		if l == line {
			return true
		}
	}
	return false
}

func keaOptions(t *testing.T, p *plan.Plan) string {
	t.Helper()
	s, ok := fileText(p, "/etc/kea/kea-dhcp4.conf")
	if !ok {
		t.Fatal("no kea file")
	}
	return s
}

// R-TIME-1: schema 1 renders no time configuration: no chrony, no UDP 123 rule, no option 42.
func TestTime_RTIME1_SchemaOneRendersNothing(t *testing.T) {
	p := rqPlan(t, "gateway-standalone", "")
	if p.File("/etc/chrony.conf") != nil {
		t.Error("a schema 1 document renders chrony.conf")
	}
	if nft, _ := fileText(p, "/etc/dmz/nftables.nft"); strings.Contains(nft, "dport 123") {
		t.Error("a schema 1 document opens UDP 123")
	}
	if strings.Contains(keaOptions(t, p), "ntp-servers") {
		t.Error("a schema 1 document renders option 42")
	}
	for _, s := range p.Services {
		if s.Component == "time" {
			t.Errorf("service %s in a schema 1 plan", s.Name)
		}
	}
}

// R-TIME-2, R-TIME-3: the default list, the admin's list, and the file's shape (component, package, handler, service, orphan fallback).
func TestTime_RTIME2_RTIME3_ServersAndFile(t *testing.T) {
	p := timeStandalone(t, func(s string) string { return s })
	f := p.File("/etc/chrony.conf")
	if f == nil {
		t.Fatal("no chrony.conf in a schema 2 plan")
	}
	if f.Component != "time" || strings.Join(f.Notify, ",") != "restart chrony" {
		t.Errorf("%+v", f)
	}
	for _, want := range []string{"pool 2.pool.ntp.org iburst", "server time.cloudflare.com iburst nts", "local stratum 10 orphan", "makestep 1.0 3", "allow 10.10.0.0/24"} {
		if !hasLine(f.Content, want) {
			t.Errorf("chrony.conf lacks %q:\n%s", want, f.Content)
		}
	}
	var svc, pkg bool
	for _, s := range p.Services {
		svc = svc || (s.Name == "chronyd.service" && s.Component == "time" && s.Enabled && s.State != nil && *s.State == "started")
	}
	for _, k := range p.Packages {
		pkg = pkg || k == "chrony"
	}
	if !svc || !pkg {
		t.Errorf("service %v package %v", svc, pkg)
	}

	// the admin's list replaces the defaults; a mapping may say pool and nts; an empty list is the default again
	q := timeStandalone(t, func(s string) string {
		return s + "time:\n  servers:\n    - 10.10.0.5\n    - {host: ntp.example.net, nts: true}\n    - {host: pool.example.net, pool: true}\n"
	})
	c, _ := fileText(q, "/etc/chrony.conf")
	for _, want := range []string{"server 10.10.0.5 iburst", "server ntp.example.net iburst nts", "pool pool.example.net iburst"} {
		if !hasLine(c, want) {
			t.Errorf("custom list lacks %q:\n%s", want, c)
		}
	}
	if strings.Contains(c, "cloudflare") || strings.Contains(c, "2.pool.ntp.org") {
		t.Errorf("the defaults remain beside the admin's list:\n%s", c)
	}
	e := timeStandalone(t, func(s string) string { return s + "time:\n  servers: []\n" })
	if c, _ := fileText(e, "/etc/chrony.conf"); !hasLine(c, "server time.cloudflare.com iburst nts") {
		t.Errorf("an empty list is not the default:\n%s", c)
	}
}

// R-TIME-5, R-TIME-6: serving is per zone, on by default; UDP 123 is accepted from served zones only and never from the WAN.
func TestTime_RTIME5_RTIME6_PerZoneServingAndInputRule(t *testing.T) {
	p := rqPlanEdit(t, "gateway-multi-lan", func(s string) string {
		return strings.Replace(s+timeV2, "    to_local: [dhcp, icmp]\n", "    to_local: [dhcp, icmp]\n    ntp: {enabled: false}\n", 1)
	})
	nft, _ := fileText(p, "/etc/dmz/nftables.nft")
	if !strings.Contains(nft, `iifname "v20" udp dport 123 accept comment "lan office ntp server"`) {
		t.Errorf("the served zone has no UDP 123 rule:\n%s", nft)
	}
	if strings.Contains(nft, `iifname "v30" udp dport 123`) {
		t.Error("the zone with ntp.enabled false has a UDP 123 rule")
	}
	if strings.Contains(nft, `iifname "wan0" udp dport 123`) {
		t.Error("UDP 123 is open on the WAN")
	}
	c, _ := fileText(p, "/etc/chrony.conf")
	if !hasLine(c, "allow 10.20.0.0/24") || strings.Contains(c, "allow 10.30.0.0/24") || strings.Contains(c, "port 0") {
		t.Errorf("allow lines:\n%s", c)
	}
	// no zone served: the NTP server port is closed
	off := timeStandalone(t, func(s string) string {
		return strings.Replace(s, "  mode: flat\n", "  mode: flat\n  ntp: {enabled: false}\n", 1)
	})
	c, _ = fileText(off, "/etc/chrony.conf")
	if !hasLine(c, "port 0") || strings.Contains(c, "allow ") {
		t.Errorf("no zone served, chrony.conf:\n%s", c)
	}
	if nft, _ := fileText(off, "/etc/dmz/nftables.nft"); strings.Contains(nft, "dport 123") {
		t.Error("no zone served but UDP 123 is open")
	}
}

// R-TIME-7, R-TIME-8, R-TIME-9: option 42 is the zone's service address (the VIP under HA) while the zone is served; never for a zone that is not served;
// the admin's list is always honoured, and nothing is checked against a DNAT of port 123.
func TestTime_RTIME7_RTIME8_RTIME9_Option42(t *testing.T) {
	def := keaOptions(t, timeStandalone(t, func(s string) string { return s }))
	if !strings.Contains(def, `"name": "ntp-servers"`) || !strings.Contains(def, `"data": "10.10.0.1"`) {
		t.Errorf("default option 42 is not the service address:\n%s", def)
	}
	ha := keaOptions(t, renderExample(t, "gateway-ha-vpn"))
	if !strings.Contains(ha, `"name": "ntp-servers",`+"\n"+`            "data": "10.10.0.254"`) {
		t.Errorf("under HA option 42 is the VIP:\n%s", ha)
	}
	off := keaOptions(t, timeStandalone(t, func(s string) string {
		return strings.Replace(s, "  mode: flat\n", "  mode: flat\n  ntp: {enabled: false}\n", 1)
	}))
	if strings.Contains(off, "ntp-servers") {
		t.Errorf("option 42 points at a server the firewall does not run:\n%s", off)
	}
	over := keaOptions(t, timeStandalone(t, func(s string) string {
		s = strings.Replace(s, "  mode: flat\n", "  mode: flat\n  ntp: {enabled: false}\n", 1)
		return strings.Replace(s, "    lease_time: 3600\n", "    lease_time: 3600\n    ntp_servers: [10.10.0.7, 10.10.0.8]\n", 1)
	}))
	if !strings.Contains(over, `"data": "10.10.0.7, 10.10.0.8"`) {
		t.Errorf("a hand-set option 42 is not honoured with the service off:\n%s", over)
	}
	both := keaOptions(t, timeStandalone(t, func(s string) string {
		return strings.Replace(s, "    lease_time: 3600\n", "    lease_time: 3600\n    ntp_servers: [10.10.0.7]\n", 1)
	}))
	if !strings.Contains(both, `"name": "ntp-servers",`+"\n"+`            "data": "10.10.0.7"`) || strings.Contains(both, `"name": "ntp-servers",`+"\n"+`            "data": "10.10.0.1"`) {
		t.Errorf("the override does not replace the generated option 42:\n%s", both)
	}
}

// R-TIME-11: in a shared-WAN pair the active node uses the configured list and the standby follows the active node through the LAN VIP. Both roles render
// the same files (the role is the node's runtime state); the node's role file is chosen by role.sh.
func TestTime_RTIME11_SharedWanBothRoles(t *testing.T) {
	for _, ex := range []string{"gateway-ha-shared-wan", "gateway-ha-shared-wan-secondary"} {
		t.Run(ex, func(t *testing.T) {
			p := renderExample(t, ex)
			c, _ := fileText(p, "/etc/chrony.conf")
			if !hasLine(c, "sourcedir /run/dmz/chrony-sources.d") || strings.Contains(c, "server ") || strings.Contains(c, "pool ") {
				t.Errorf("chrony.conf of a shared pair takes its sources from the role directory only:\n%s", c)
			}
			act, _ := fileText(p, "/etc/dmz/time/active.sources")
			fol, _ := fileText(p, "/etc/dmz/time/follower.sources")
			if !hasLine(act, "pool 2.pool.ntp.org iburst") || !hasLine(act, "server time.cloudflare.com iburst nts") {
				t.Errorf("active sources:\n%s", act)
			}
			if !hasLine(fol, "server 10.20.0.1 iburst prefer") || strings.Contains(fol, "pool.ntp.org") {
				t.Errorf("follower sources (the LAN VIP only):\n%s", fol)
			}
			wan, _ := fileText(p, "/usr/lib/dmz/ha/wan.sh")
			if !strings.Contains(wan, "role.sh MASTER pivot") || !strings.Contains(wan, "role.sh $STATE pivot") {
				t.Error("wan.sh does not hand the role to the time sources at a pivot")
			}
			if d, _ := fileText(p, "/etc/systemd/system/chronyd.service.d/dmz-time.conf"); !strings.Contains(d, "ExecStartPre=/usr/lib/dmz/time/role.sh") {
				t.Errorf("chronyd drop-in:\n%s", d)
			}
		})
	}
	// a static-VIP pair has a WAN on both nodes: the list applies on both, nothing follows
	p := renderExample(t, "gateway-ha-vpn")
	if c, _ := fileText(p, "/etc/chrony.conf"); strings.Contains(c, "sourcedir") || !hasLine(c, "server time.cloudflare.com iburst nts") {
		t.Errorf("static-VIP HA chrony.conf:\n%s", c)
	}
	if _, ok := fileText(p, "/usr/lib/dmz/time/role.sh"); ok {
		t.Error("a static-VIP pair has a role script")
	}
}

// R-TIME-11: role.sh puts the file of the node's role in the sourcedir; run for real against a temporary tree (chronyc is absent: ignored).
func TestTime_RTIME11_RoleScriptSwitchesSources(t *testing.T) {
	p := renderExample(t, "gateway-ha-shared-wan")
	script, _ := fileText(p, "/usr/lib/dmz/time/role.sh")
	act, _ := fileText(p, "/etc/dmz/time/active.sources")
	fol, _ := fileText(p, "/etc/dmz/time/follower.sources")
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "time"), 0o755))
	must(os.WriteFile(filepath.Join(root, "time", "active.sources"), []byte(act), 0o644))
	must(os.WriteFile(filepath.Join(root, "time", "follower.sources"), []byte(fol), 0o644))
	state := filepath.Join(root, "ha.state")
	script = strings.NewReplacer("/etc/dmz/time", filepath.Join(root, "time"), "/run/dmz/chrony-sources.d", filepath.Join(root, "src"), "/run/dmz/ha.state", state).Replace(script)
	sh := filepath.Join(root, "role.sh")
	must(os.WriteFile(sh, []byte(script), 0o755))
	got := func() string {
		b, err := os.ReadFile(filepath.Join(root, "src", "dmz.sources"))
		must(err)
		return string(b)
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("sh", append([]string{sh}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("role.sh %v: %v\n%s", args, err, out)
		}
	}
	run("MASTER")
	if got() != act {
		t.Errorf("MASTER did not select the configured list:\n%s", got())
	}
	for _, st := range []string{"BACKUP", "FAULT", "STOP"} {
		run("MASTER")
		run(st)
		if got() != fol {
			t.Errorf("%s did not select the follower source:\n%s", st, got())
		}
	}
	must(os.WriteFile(state, []byte("MASTER\n"), 0o644))
	run() // chronyd's ExecStartPre reads the VRRP state
	if got() != act {
		t.Errorf("the state file MASTER did not select the configured list:\n%s", got())
	}
	must(os.WriteFile(state, []byte("BACKUP\n"), 0o644))
	run()
	if got() != fol {
		t.Errorf("the state file BACKUP did not select the follower source:\n%s", got())
	}
}

// R-TIME-12: the standby is a host of the LAN to the active node: its NTP is accepted from the peer's address even when the zone is not served.
func TestTime_RTIME12_PeerMayFollowWhenZoneNotServed(t *testing.T) {
	served := renderExample(t, "gateway-ha-shared-wan")
	if nft, _ := fileText(served, "/etc/dmz/nftables.nft"); strings.Contains(nft, "ntp follower") {
		t.Error("the peer rule is rendered while the zone is served")
	}
	p := rqPlanEdit(t, "gateway-ha-shared-wan", func(s string) string {
		return strings.Replace(s, "  domain: lan.example.net\n", "  domain: lan.example.net\n  ntp: {enabled: false}\n", 1)
	})
	nft, _ := fileText(p, "/etc/dmz/nftables.nft")
	if !strings.Contains(nft, `iifname "lan0" ip saddr 10.20.0.3 udp dport 123 accept comment "HA peer: ntp follower"`) || strings.Contains(nft, `iifname "lan0" udp dport 123`) {
		t.Errorf("peer rule:\n%s", nft)
	}
	if c, _ := fileText(p, "/etc/chrony.conf"); !hasLine(c, "allow 10.20.0.3/32") {
		t.Errorf("chrony does not allow the peer:\n%s", c)
	}
}
