// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestConvert_RFW59_FilterRulesInPlace: the pair fixture with more filter rules, aliases and an interface group (Q-FW-21 A phase 1). Each rule in on a
// mapped interface becomes a rule in its place: its aliases flattened (a nested host alias, a port alias), a group as a group, the WAN's static address
// for wanip, a negated source, an IPv4-only rule with an any end written as 0.0.0.0/0, the uuid as the id. A gateway, a schedule and a URL alias give
// `enabled: false` and the reason; a floating rule, an out rule, a rule on an unmapped interface and an IPv6 rule on a zone without IPv6 are listed as
// not migrated. "LAN to any" followed by other LAN rules stays a rule (lan_to_wan: deny): as a preset it would be decided after them. The result validates.
func TestConvert_RFW59_FilterRulesInPlace(t *testing.T) {
	b, err := os.ReadFile("testdata/pair.xml")
	if err != nil {
		t.Fatal(err)
	}
	x := strings.Replace(string(b), "</rules></Filter>", `
        <rule uuid="0a1b2c3d-1111-2222-3333-444455556666"><enabled>1</enabled><action>pass</action><interface>lan</interface><direction>in</direction><ipprotocol>inet</ipprotocol><protocol>tcp</protocol><source_net>lan</source_net><destination_net>servers</destination_net><destination_port>web_ports</destination_port><log>1</log><description>to the servers</description></rule>
        <rule><enabled>1</enabled><action>block</action><interface>Inside</interface><ipprotocol>inet</ipprotocol><source_net>any</source_net><destination_net>bad_nets</destination_net><description>bad</description></rule>
        <rule><enabled>1</enabled><action>pass</action><interface>wan</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol><source_net>any</source_net><destination_net>wanip</destination_net><destination_port>443</destination_port><description>https here</description></rule>
        <rule><enabled>1</enabled><action>pass</action><interface>lan</interface><ipprotocol>inet</ipprotocol><source_net>lan</source_net><destination_net>any</destination_net><gateway>WAN_GW</gateway><description>policy</description></rule>
        <rule><enabled>1</enabled><action>pass</action><interface>lan</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol><source_net>lan</source_net><destination_net>any</destination_net><sched>office</sched><description>office hours</description></rule>
        <rule><enabled>1</enabled><action>pass</action><interface>lan</interface><ipprotocol>inet</ipprotocol><source_net>lan</source_net><destination_net>blocklist</destination_net><description>url</description></rule>
        <rule><enabled>1</enabled><action>block</action><interface>lan,wan</interface><floating>1</floating><description>floaty</description></rule>
        <rule><enabled>1</enabled><action>block</action><interface>lan</interface><direction>out</direction><description>outbound</description></rule>
        <rule><enabled>1</enabled><action>pass</action><interface>opt2</interface><description>loopback</description></rule>
        <rule><enabled>1</enabled><action>pass</action><interface>lan</interface><ipprotocol>inet6</ipprotocol><source_net>lan</source_net><destination_net>any</destination_net><description>lan v6</description></rule>
        <rule><enabled>1</enabled><action>reject</action><interface>lan</interface><ipprotocol>inet</ipprotocol><source_net>10.20.0.50</source_net><source_not>1</source_not><destination_net>any</destination_net><description>all but one</description></rule>
      </rules></Filter>`, 1)
	x = strings.Replace(x, `<alias><enabled>1</enabled><name>web01</name>`, `<alias><enabled>1</enabled><name>Servers</name><type>host</type><content>web01
10.20.0.71</content></alias>
        <alias><enabled>1</enabled><name>bad_nets</name><type>network</type><content>198.18.0.0/15</content></alias>
        <alias><enabled>1</enabled><name>blocklist</name><type>urltable</type><content>https://example.net/list</content></alias>
        <alias><enabled>1</enabled><name>web01</name>`, 1)
	x = strings.Replace(x, "<destination_net>servers</destination_net>", "<destination_net>Servers</destination_net>", 1)
	x = strings.Replace(x, "</opnsense>", "<ifgroups><ifgroupentry><ifname>Inside</ifname><members>lan opt1</members></ifgroupentry></ifgroups>\n</opnsense>", 1)
	x = regexp.MustCompile(`(?s)`+dropHA).ReplaceAllString(x, "")
	res, err := Convert([]byte(x), Options{MACs: testMACs, Source: "pair.xml"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Report.Errors) > 0 {
		t.Fatalf("the result does not validate: %v\n%s", res.Report.Errors, res.YAML)
	}
	y := res.YAML
	for _, want := range []string{
		"lan_to_wan: deny",
		"  aliases:\n  - name: servers\n    type: host\n    items:\n    - 10.20.0.70\n    - 10.20.0.71\n",
		"  - name: web_ports\n    type: port\n    items:\n    - 80\n    - 443\n",
		"  - name: bad_nets\n    type: network\n    items:\n    - 198.18.0.0/15\n",
		"  groups:\n    inside:\n    - lan0\n    - guest-net\n",
		"  - id: r-0a1b2c3d\n    interface: lan0\n    action: pass\n    proto: tcp\n    from: lan0\n    to: servers\n    ports: web_ports\n    log: true\n    comment: to the servers\n",
		"    interface: inside\n    action: block\n    from: 0.0.0.0/0\n    to: bad_nets\n    comment: bad\n",
		"    interface: wan0\n    action: pass\n    proto: tcp\n    from: 0.0.0.0/0\n    to: 203.0.113.2\n    ports: 443\n    comment: https here\n",
		"    from: lan0\n    to: 0.0.0.0/0\n    comment: policy\n    enabled: false\n",
		"    comment: office hours\n    enabled: false\n",
		"    comment: url\n    enabled: false\n",
		"    action: reject\n    from: '!10.20.0.50'\n    to: 0.0.0.0/0\n    comment: all but one\n",
		"    comment: Default allow LAN to any\n",
	} {
		if !strings.Contains(y, want) {
			t.Errorf("lacks:\n%s\nin:\n%s", want, y)
		}
	}
	for _, not := range []string{"floaty", "outbound", "loopback", "lan v6"} {
		if strings.Contains(y, not) {
			t.Errorf("%q was written", not)
		}
	}
	md := res.Report.Markdown()
	for _, want := range []string{
		"policy: a gateway (policy routing, Q-FW-21 phase 4)", "office hours: a schedule (Q-FW-21 phase 3)", "url: alias blocklist of type urltable",
		"floaty (a floating rule, Q-FW-21 decision 3)", "outbound (direction out)", "loopback (interface opt2 is not mapped to a dmzd interface)",
		"lan v6 (IPv6 only, and lan0 has no IPv6 network: it matches nothing)",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q\n%s", want, md)
		}
	}
	// the rules keep the export's order
	if a, c := strings.Index(y, "comment: Default allow LAN to any"), strings.Index(y, "comment: all but one"); a < 0 || c < a {
		t.Error("the rules are not in the export's order")
	}
}

// report-168: pf evaluates an interface group's rules before the member interface's own rules (floating, groups, interfaces), so the migrator
// writes the group rules first; in export order the replay fixture's "no rdp from inside" came after the LAN's allow-all and never matched.
func TestConvert_Report168_GroupRulesBeforeInterfaceRules(t *testing.T) {
	b, err := os.ReadFile("../../netns/testdata/replay-opnsense.xml")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Convert(b, Options{MACs: map[string]string{"ix0": "02:00:00:00:00:01", "ix1": "02:00:00:00:00:02", "ix2": "02:00:00:00:00:03"}})
	if err != nil {
		t.Fatal(err)
	}
	grp := strings.Index(res.YAML, "comment: 'group: no rdp from inside")
	own := strings.Index(res.YAML, "comment: admins ssh to the servers")
	allow := strings.Index(res.YAML, "comment: Default allow LAN to any")
	if grp < 0 || own < 0 || allow < 0 || !(grp < own && grp < allow) {
		t.Errorf("the group rule is not before the interfaces' rules (group %d, first lan rule %d, allow-all %d)\n%s", grp, own, allow, res.YAML)
	}
	if res.Rules[8].ID != "r-1dbc1be8" { // the fates keep OPNsense's order (by sequence): migrate check lines them up by position and id
		t.Errorf("fate 8 is %+v", res.Rules[8])
	}
}

// report-169: OPNsense evaluates its MVC filter rules by `sequence`, not in the XML's order. The replay fixture's first rule in the XML has
// sequence 65, after the default allow (60): it is written after it, and its fate is in that place too.
func TestConvert_Report169_MVCRulesBySequence(t *testing.T) {
	b, err := os.ReadFile("../../netns/testdata/replay-opnsense.xml")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Convert(b, Options{MACs: map[string]string{"ix0": "02:00:00:00:00:01", "ix1": "02:00:00:00:00:02", "ix2": "02:00:00:00:00:03"}})
	if err != nil {
		t.Fatal(err)
	}
	allow := strings.Index(res.YAML, "comment: Default allow LAN to any")
	trap := strings.Index(res.YAML, "comment: first in the XML, after the default allow by sequence (report-169)")
	first := strings.Index(res.YAML, "comment: admins ssh to the servers")
	if allow < 0 || trap < 0 || first < 0 || !(first < allow && allow < trap) {
		t.Errorf("not in sequence order (admins ssh %d, default allow %d, the sequence-65 rule %d)\n%s", first, allow, trap, res.YAML)
	}
}

// report-170: a zone's "pass any to any" is lan_to_wan: allow, which is the internet only; on *Sense it also reached the other zones. The
// migrator writes that part in the rule's place, to the other zones' networks, and the fate names that rule.
func TestConvert_Report170_PassAnyReachesTheOtherZones(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs}, dropHA)
	if len(res.Report.Errors) > 0 {
		t.Fatalf("does not validate: %v", res.Report.Errors)
	}
	y := res.YAML
	if !strings.Contains(y, "lan_to_wan: allow") {
		t.Fatalf("the internet part is gone:\n%s", y)
	}
	i := strings.Index(y, "comment: 'Default allow LAN to any (to the other zones; the internet is lan_to_wan: allow)'")
	if i < 0 {
		t.Fatalf("no rule to the other zones:\n%s", y)
	}
	rule := y[strings.LastIndex(y[:i], "  - id: "):i]
	if !strings.Contains(rule, "interface: lan0\n") || !strings.Contains(rule, "action: pass\n") || !strings.Contains(rule, "to:\n    - 10.30.0.0/24\n") {
		t.Errorf("the rule:\n%s", rule)
	}
	found := false
	for _, f := range res.Rules {
		if f.Fate == "rule" && strings.Contains(rule, "id: "+f.ID+"\n") {
			found = true
		}
	}
	if !found {
		t.Errorf("no fate names the rule: %+v", res.Rules)
	}
}

// R-FW-59: "LAN to any" followed only by pass rules on the zone is still the lan_to_wan preset: a later pass was dead on *Sense and passes what the
// preset passes, so deciding it first changes nothing (field, 2026-12-22: per-group "Allow Egress" passes after the default rule gave
// lan_to_wan: deny, no way to the internet). A later block keeps deny (TestConvert_RFW59_FilterRulesInPlace).
func TestConvert_RFW59_PassAnyFollowedByPassesIsThePreset(t *testing.T) {
	b, err := os.ReadFile("testdata/pair.xml")
	if err != nil {
		t.Fatal(err)
	}
	x := strings.Replace(string(b), "</rules></Filter>", `
        <rule><enabled>1</enabled><action>pass</action><interface>lan</interface><ipprotocol>inet</ipprotocol><source_net>lan</source_net><destination_net>any</destination_net><description>Default allow LAN to any rule</description></rule>
        <rule><enabled>1</enabled><action>pass</action><interface>lan</interface><ipprotocol>inet</ipprotocol><source_net>bad_nets</source_net><destination_net>any</destination_net><description>Allow Egress Traffic</description></rule>
        <rule><enabled>1</enabled><action>pass</action><interface>lan</interface><ipprotocol>inet6</ipprotocol><source_net>lan</source_net><destination_net>any</destination_net><description>lan v6</description></rule>
      </rules></Filter>`, 1)
	x = strings.Replace(x, `<alias><enabled>1</enabled><name>web01</name>`, `<alias><enabled>1</enabled><name>bad_nets</name><type>network</type><content>10.20.0.64/26</content></alias>
        <alias><enabled>1</enabled><name>web01</name>`, 1)
	x = regexp.MustCompile(`(?s)`+dropHA).ReplaceAllString(x, "")
	for _, tc := range []struct {
		name, extra, want string
	}{
		{"passes after it", "", "lan_to_wan: allow"},
		{"a block after it", `<rule><enabled>1</enabled><action>block</action><interface>lan</interface><ipprotocol>inet</ipprotocol><source_net>any</source_net><destination_net>bad_nets</destination_net><description>late block</description></rule>`, "lan_to_wan: deny"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := strings.Replace(x, "</rules></Filter>", tc.extra+"</rules></Filter>", 1)
			res, err := Convert([]byte(in), Options{MACs: testMACs, Source: "pair.xml"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Report.Errors) > 0 {
				t.Fatalf("the result does not validate: %v", res.Report.Errors)
			}
			if !strings.Contains(res.YAML, tc.want) {
				t.Errorf("want %q:\n%s", tc.want, res.YAML)
			}
		})
	}
}
