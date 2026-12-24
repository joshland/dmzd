// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Q-MIG-6 A (R-MIG-4, R-FW-59): the access to the box comes from the export's rules, not dmzd's defaults. pair.xml: the LAN has "Default allow LAN
// to any" and DHCP, the guest zone has no rule, the WAN has a block rule.
func TestConvert_QMIG6_AccessToTheBoxFromTheRules(t *testing.T) {
	res := convertFile(t, "testdata/pair.xml", Options{MACs: testMACs, Source: "pair.xml"}, dropHA)
	if len(res.Report.Errors) > 0 {
		t.Fatalf("does not validate: %v\n%s", res.Report.Errors, res.YAML)
	}
	doc, err := config.Parse([]byte(res.YAML))
	if err != nil {
		t.Fatal(err)
	}
	m := doc.(*config.Map)
	fw := getMap(m, "firewall")
	list := func(v any) string {
		l, _ := v.([]any)
		var s []string
		for _, x := range l {
			s = append(s, x.(string))
		}
		return strings.Join(s, ",")
	}
	if v, _ := fw.Get("wan_to_local"); list(v) != "" {
		t.Errorf("wan_to_local: no WAN rule admitted ping, so nothing: %v", v)
	}
	if v, _ := fw.Get("lan_to_local"); list(v) != "" {
		t.Errorf("lan_to_local: a zone with no rule to the box gets nothing: %v", v)
	}
	lans, _ := m.Get("lan")
	zones, _ := lans.([]any)
	if len(zones) != 2 {
		t.Fatalf("two zones: %v", lans)
	}
	toLocal := map[string]string{}
	for _, z := range zones {
		zm := z.(*config.Map)
		n, ok := zm.Get("name")
		if !ok {
			n, _ = zm.Get("link")
		}
		name, _ := n.(string)
		tl, has := zm.Get("to_local")
		if !has {
			toLocal[name] = "(none)"
			continue
		}
		toLocal[name] = list(tl)
	}
	// the LAN keeps ssh (the lock-out guard, as *Sense's anti-lockout rule) and dhcp (which *Sense opens by itself); the guest zone has neither
	if toLocal["lan0"] != "ssh,dhcp" || toLocal["guest-net"] != "(none)" {
		t.Errorf("to_local by zone: %v", toLocal)
	}
	// "Default allow LAN to any" reached the firewall itself on *Sense: that part is a rule to self, on the LAN
	rules, _ := fw.Get("rules")
	self := 0
	for _, r := range rules.([]any) {
		rm := r.(*config.Map)
		to, _ := rm.Get("to")
		ifc, _ := rm.Get("interface")
		act, _ := rm.Get("action")
		if to == "self" {
			self++
			if ifc != "lan0" || act != "pass" {
				t.Errorf("the rule to self: %v", rm)
			}
			if _, has := rm.Get("proto"); has {
				t.Errorf("every protocol, as *Sense's any: %v", rm)
			}
		}
	}
	if self != 1 {
		t.Errorf("one rule to self, got %d:\n%s", self, res.YAML)
	}
	rep := res.Report.Markdown()
	for _, w := range []string{"Q-MIG-6", "guest-net", "wan_to_local: []"} {
		if !strings.Contains(rep, w) {
			t.Errorf("the report lacks %q:\n%s", w, rep)
		}
	}
}

func getMap(m *config.Map, k string) *config.Map {
	v, _ := m.Get(k)
	mm, _ := v.(*config.Map)
	return mm
}
