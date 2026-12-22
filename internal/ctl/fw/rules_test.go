// SPDX-License-Identifier: GPL-2.0-only

package fw

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// TestRules_RFW57_OneListPerInterface: `fw rules` prints a list per interface: the fixed rows, the lock-out guard, the user rules that name it (a
// group with its members, a disabled one marked, hits from the loaded named counter), the presets of today's keys in their order, the default; an
// interface argument keeps one list; --json gives the same rows, with the hits.
func TestRules_RFW57_OneListPerInterface(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	b, _ := os.ReadFile(e.cfg)
	doc := strings.Replace(string(b), "firewall:\n", `firewall:
  groups:
    edge: [lan0, wan0]
  rules:
    - {id: r-web, interface: lan0, action: block, proto: tcp, to: 198.51.100.10, ports: 80, comment: no plain web}
    - {id: r-edge, interface: edge, action: pass, proto: icmp}
    - {id: r-off, interface: lan0, action: pass, enabled: false}
`, 1) + "schema_version: 2\n"
	if err := os.WriteFile(e.cfg, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	e.run.On(`^nft -j list counters`, apply.Result{Stdout: `{"nftables": [{"counter": {"name": "rule_r_web", "packets": 7}}, {"counter": {"name": "nat_leak", "packets": 1}}]}`})
	if rc := e.ctl("rules"); rc != 0 {
		t.Fatalf("%d %s", rc, e.err)
	}
	out := e.out.String()
	row := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	var lan []string
	inLan := false
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(l, "lan0  ("):
			inLan = true
		case l == "":
			inLan = false
		case inLan:
			lan = append(lan, row(l))
		}
	}
	want := []string{
		"# ACTION PROTO FROM TO PORTS HITS ORIGIN",
		"- - - - - - - fixed: invalid dropped, established and related accepted, ICMPv6 errors, flood limits",
		"- - - - - - - fixed: anti-spoof: sources outside 10.10.0.0/24 dropped",
		"- pass tcp any self 22 - fixed: lock-out guard (R-FW-56)",
		"1 block tcp any 198.51.100.10 80 7 rule r-web: no plain web",
		"2 pass icmp any any - - rule r-edge (group edge: lan0, wan0)",
		"3 pass any any any - - rule r-off [disabled]",
		"4 pass tcp any self 22 - preset lan_to_local: ssh",
		"5 pass udp any self 67 - preset lan_to_local: dhcp",
		"6 pass tcp/udp any self 53 - preset lan_to_local: dns",
		"7 pass icmp any self - - preset lan_to_local: icmp",
		"8 pass udp any self 123 - preset time: ntp server",
		"9 pass any any wan - - preset lan_to_wan",
		"- block any any any - - default (drop_log)",
	}
	if strings.Join(lan, "\n") != strings.Join(want, "\n") {
		t.Errorf("lan0:\n%s\nwant:\n%s\n\nall:\n%s", strings.Join(lan, "\n"), strings.Join(want, "\n"), out)
	}
	for _, w := range []string{"lan0  (zone, 10.10.0.0/24)", "wan0  (wan, 203.0.113.0/29)", "1 pass icmp any any - - rule r-edge (group edge: lan0, wan0)",
		"2 pass icmp any self - - preset wan_to_local: icmp", "3 pass tcp any 10.10.0.10:443 443 - preset port_forwards"} {
		if !strings.Contains(row(out), row(w)) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
	e.out.Reset()
	if rc := e.ctl("rules", "wan0"); rc != 0 || strings.Contains(e.out.String(), "lan0  (") {
		t.Errorf("one interface: %d\n%s", rc, e.out)
	}
	e.out.Reset()
	if rc := e.ctl("rules", "eth9"); rc == 0 || !strings.Contains(e.err.String(), "eth9: no such interface (wan0, lan0)") {
		t.Errorf("unknown interface: %d %s", rc, e.err)
	}
	e.out.Reset()
	if rc := e.ctl("rules", "--json"); rc != 0 {
		t.Fatal(rc)
	}
	var lists []struct {
		Iface string `json:"interface"`
		Rows  []struct {
			Origin, Counter string
			Hits            *int64
		} `json:"rows"`
	}
	if err := json.Unmarshal(e.out.Bytes(), &lists); err != nil || len(lists) != 2 || lists[1].Rows[3].Counter != "rule_r_web" {
		t.Errorf("json: %v\n%s", err, e.out)
	} else if h := lists[1].Rows[3].Hits; h == nil || *h != 7 || lists[1].Rows[4].Hits != nil {
		t.Errorf("json hits: r-web %v (want 7), r-edge %v (want none: no counter loaded)\n%s", h, lists[1].Rows[4].Hits, e.out)
	}
}

// TestRules_QNET12_LoopbackListHasNoRows: a dummy interface is listed as a loopback with its address and no rows (Q-NET-12, R-FW-57).
func TestRules_QNET12_LoopbackListHasNoRows(t *testing.T) {
	e := newEnv(t, "gateway-standalone.yml")
	b, _ := os.ReadFile(e.cfg)
	doc := string(b) + "schema_version: 2\ninterfaces:\n  - {name: lo1, kind: dummy, addresses: [10.255.0.1/32]}\n"
	if err := os.WriteFile(e.cfg, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	e.run.On(`^nft -j list counters`, apply.Result{Stdout: `{"nftables": []}`})
	if rc := e.ctl("rules", "lo1"); rc != 0 {
		t.Fatalf("%d %s", rc, e.err)
	}
	out := e.out.String()
	if !strings.Contains(out, "lo1  (loopback, 10.255.0.1/32)") || !strings.Contains(out, "the box's own address") || strings.Contains(out, "ACTION") {
		t.Errorf("the loopback list:\n%s", out)
	}
	e.out.Reset()
	if rc := e.ctl("rules", "--json"); rc != 0 {
		t.Fatal(rc)
	}
	var lists []struct {
		Iface string `json:"interface"`
		Kind  string `json:"kind"`
		Rows  []any  `json:"rows"`
	}
	if err := json.Unmarshal(e.out.Bytes(), &lists); err != nil {
		t.Fatal(err)
	}
	for _, l := range lists {
		if l.Iface == "lo1" && (l.Kind != "loopback" || l.Rows == nil || len(l.Rows) != 0) {
			t.Errorf("lo1: %+v", l)
		}
	}
}
