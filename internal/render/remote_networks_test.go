// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"regexp"
	"strings"
	"testing"
)

// R-NAT-7 (Q-FW-13, owner 2026-11-17): the networks behind a router on a LAN zone (declared in `lan.remote_networks`, the static routes, the relay subnets) are the zone's clients:
// they are translated to the WAN like the zone's own networks ("all of the private networks require nat"), they may ask the resolver and the time service, they are legal sources on
// the zone, and a port forward may target a host on them. The fixture is the owner's first-site topology (testdata/remote-networks).
func TestRemoteNetworks_RNAT7_TheClientsBehindARouterAreTranslatedAndServed(t *testing.T) {
	_, p := renderShapingCase(t, "remote-networks")
	nft, ok := fileText(p, "/etc/dmz/nftables.nft")
	if !ok {
		t.Fatal("no ruleset")
	}
	set := regexp.MustCompile(`(?s)set lan_nets \{.*?elements = \{([^}]*)\}`).FindStringSubmatch(nft)
	if set == nil {
		t.Fatalf("no lan_nets set:\n%s", nft)
	}
	for _, want := range []string{"10.10.0.0/24", "10.40.0.0/16", "10.50.1.0/24", "10.60.1.0/24"} { // the zone, two remote networks, the relay subnet
		if !strings.Contains(set[1], want) {
			t.Errorf("lan_nets lacks %s (the masquerade source set): %s", want, set[1])
		}
	}
	if !strings.Contains(nft, `oifname "wan0" ip saddr @lan_nets counter masquerade comment "lan -> wan"`) {
		t.Errorf("the lan -> wan masquerade must match the set:\n%s", nft)
	}
	spoof := regexp.MustCompile(`iifname "lan0" ip saddr != \{[^}]*\} counter drop`).FindString(nft)
	if spoof != "" { // a zone with a BGP neighbor has no antispoof rule (R-RTG-5); if one is rendered the remote networks must be legal in it
		for _, want := range []string{"10.40.0.0/16", "10.50.1.0/24"} {
			if !strings.Contains(spoof, want) {
				t.Errorf("the antispoof rule drops the replies of %s:\n%s", want, spoof)
			}
		}
	}
	if !regexp.MustCompile(`ip daddr \{ 203\.0\.113\.2 \} tcp dport 8443 counter dnat ip to 10\.40\.0\.10:443`).MatchString(nft) {
		t.Errorf("the DNAT to the host behind the router is missing:\n%s", nft)
	}
	if !regexp.MustCompile(`iifname "wan0" oifname "lan0" ip daddr 10\.40\.0\.10 tcp dport 443 ct status dnat counter accept`).MatchString(nft) {
		t.Errorf("the forward of the DNAT target must leave on the zone that carries the remote network:\n%s", nft)
	}
	for _, path := range []string{"/etc/dmz/dns-overrides.lua", "/etc/chrony.conf"} { // the resolver's client networks (its ACL) and the time service's allow lines
		f, ok := fileText(p, path)
		if !ok {
			t.Fatalf("no %s", path)
		}
		for _, want := range []string{"10.40.0.0/16", "10.50.1.0/24", "10.60.1.0/24"} {
			if !strings.Contains(f, want) {
				t.Errorf("%s does not serve %s:\n%s", path, want, f)
			}
		}
	}
}

// Q-VAL-11 (R-NAT-7): a remote network equal to a relay subnet of its zone is rendered once in every list (an nft set or anonymous set
// holding the same interval twice fails to load).
func TestRemoteNetworks_QVAL11_EqualToARelaySubnetIsListedOnce(t *testing.T) {
	_, p := renderShapingCase(t, "remote-equals-relay")
	nft, ok := fileText(p, "/etc/dmz/nftables.nft")
	if !ok {
		t.Fatal("no ruleset")
	}
	set := regexp.MustCompile(`(?s)set lan_nets \{.*?elements = \{([^}]*)\}`).FindStringSubmatch(nft)
	if set == nil || strings.Count(set[1], "10.60.1.0/24") != 1 {
		t.Errorf("lan_nets must hold 10.60.1.0/24 exactly once: %v", set)
	}
	spoof := regexp.MustCompile(`iifname "lan0" ip saddr != \{[^}]*\} counter drop`).FindString(nft)
	if spoof == "" || strings.Count(spoof, "10.60.1.0/24") != 1 {
		t.Errorf("the antispoof rule must list 10.60.1.0/24 exactly once:\n%s", spoof)
	}
	for _, path := range []string{"/etc/dmz/dns-overrides.lua", "/etc/chrony.conf"} {
		f, ok := fileText(p, path)
		if !ok {
			t.Fatalf("no %s", path)
		}
		if n := strings.Count(f, "10.60.1.0/24"); n != 1 {
			t.Errorf("%s lists 10.60.1.0/24 %d times:\n%s", path, n, f)
		}
	}
}
