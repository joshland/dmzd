// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// R-WEB-60, R-API-8: API adds the api service to lan_to_local; the page's default leaves it out.
func TestDraft_RWEB60_APIServiceInLanToLocal(t *testing.T) {
	for _, api := range []bool{false, true} {
		f := standalone()
		f.API = api
		b, msgs, err := Draft(f)
		if err != nil || len(msgs) != 0 {
			t.Fatalf("%v %v", err, msgs)
		}
		var doc struct {
			Firewall struct {
				LanToLocal []string `yaml:"lan_to_local"`
			} `yaml:"firewall"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		has := false
		for _, s := range doc.Firewall.LanToLocal {
			has = has || s == "api"
		}
		if has != api {
			t.Errorf("api=%v: lan_to_local %v", api, doc.Firewall.LanToLocal)
		}
	}
}

// R-WEB-60: the HA link of a pair may be a VLAN on the LAN NIC; the draft validates and names the VLAN link.
func TestDraft_RWEB60_HALinkOnAVLAN(t *testing.T) {
	for name, base := range map[string]func() Form{"vip-ha": vipHA, "shared-ha": sharedHA} {
		t.Run(name, func(t *testing.T) {
			f := base()
			f.LANVLAN, f.HAVLAN, f.HAMAC = 10, 99, ""
			b, msgs, err := Draft(f)
			if err != nil || len(msgs) != 0 {
				t.Fatalf("%v %v\n%s", err, msgs, b)
			}
			if !strings.Contains(string(b), "link: v99") {
				t.Errorf("HA interface is not on v99:\n%s", b)
			}
			f.LANVLAN = 0
			if _, msgs, _ := Draft(f); len(msgs) == 0 {
				t.Error("a VLAN HA link on an untagged LAN was accepted")
			}
			f.LANVLAN, f.HAVLAN = 10, 10
			if _, msgs, _ := Draft(f); len(msgs) == 0 {
				t.Error("the HA VLAN shares the LAN's id")
			}
		})
	}
}
