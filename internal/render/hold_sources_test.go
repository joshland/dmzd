// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// holdEdit renders an example with f applied to its text and returns the hold ruleset.
func holdEdit(t *testing.T, example string, f func(string) string) string {
	t.Helper()
	return rqFile(t, rqPlanEdit(t, example, f), paths.NftHold)
}

const holdPriv4 = `ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 }`

// R-FW-42 (Q-FW-18). TestHold_RFW42_LANSideAdmitsPrivateRanges: with hold_ssh lan the LAN side is admitted from the private ranges only, never from any source,
// and a LAN network inside them is not listed twice.
func TestHold_RFW42_LANSideAdmitsPrivateRanges(t *testing.T) {
	h := holdEdit(t, "gateway-standalone", func(s string) string { return s })
	for _, w := range []string{
		`iifname != "wan0" ` + holdPriv4 + ` tcp dport 22 accept`,
		`iifname != "wan0" ip6 saddr { fc00::/7, fe80::/10 } tcp dport 22 accept`,
	} {
		if !strings.Contains(h, w) {
			t.Errorf("missing %q in\n%s", w, h)
		}
	}
	if strings.Contains(h, `iifname != "wan0" tcp dport 22 accept`) {
		t.Errorf("the LAN side must not admit ssh from every source:\n%s", h)
	}
	if strings.Contains(h, "10.10.0.0/24") {
		t.Errorf("a network inside a private range is not listed on its own:\n%s", h)
	}
}

// R-FW-42 (Q-FW-18). TestHold_RFW42_APublicLANRangeIsAlwaysAdmitted: a LAN zone on public addresses is admitted next to the private ranges, so a lab on a public
// range is not locked out of its own hold (owner: "the hold should always allow whatever the lan's public range is").
func TestHold_RFW42_APublicLANRangeIsAlwaysAdmitted(t *testing.T) {
	h := holdEdit(t, "gateway-standalone", func(s string) string { return strings.ReplaceAll(s, "10.10.0.", "198.51.100.") })
	want := `iifname != "wan0" ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 198.51.100.0/24 } tcp dport 22 accept`
	if !strings.Contains(h, want) {
		t.Errorf("missing %q in\n%s", want, h)
	}
}

// R-FW-42 (Q-FW-18). TestHold_RFW42_StrictAdmitsOnlyTheConfiguredNetworks: hold_strict narrows the LAN side to the configured networks, says so in the header,
// and an IPv4-only box has no IPv6 ssh rule.
func TestHold_RFW42_StrictAdmitsOnlyTheConfiguredNetworks(t *testing.T) {
	h := holdEdit(t, "gateway-standalone", func(s string) string {
		return "schema_version: 2\n" + strings.Replace(s, "\nfirewall:\n", "\nfirewall:\n  hold_strict: true\n", 1)
	})
	for _, w := range []string{"# ssh only from the configured networks (firewall.hold_strict)", `iifname != "wan0" ip saddr { 10.10.0.0/24 } tcp dport 22 accept`} {
		if !strings.Contains(h, w) {
			t.Errorf("missing %q in\n%s", w, h)
		}
	}
	for _, n := range []string{"10.0.0.0/8", "192.168.0.0/16", "fc00::/7"} {
		if strings.Contains(h, n) {
			t.Errorf("strict must not admit %q:\n%s", n, h)
		}
	}
	for _, l := range strings.Split(h, "\n") {
		if strings.Contains(l, "dport 22") && strings.Contains(l, "ip6") {
			t.Errorf("an IPv4-only box has no IPv6 ssh rule in strict mode: %s", l)
		}
	}
}

// R-FW-42 (Q-FW-18). TestHold_RFW42_HALinkIsOwnedByItsPeer: with HA the HA link is out of the general LAN rule and admits ssh from its own network and from
// link-local addresses only.
func TestHold_RFW42_HALinkIsOwnedByItsPeer(t *testing.T) {
	h := holdEdit(t, "gateway-ha-vpn", func(s string) string { return s })
	if !strings.Contains(h, `iifname != { "wan0", "ha0" } `+holdPriv4) {
		t.Errorf("the general rule must exclude the WAN and the HA link:\n%s", h)
	}
	for _, w := range []string{`iifname "ha0" ip saddr `, `iifname "ha0" ip6 saddr fe80::/10 tcp dport 22 accept`} {
		if !strings.Contains(h, w) {
			t.Errorf("missing %q in\n%s", w, h)
		}
	}
}

// R-FW-42 (Q-FW-18). TestHold_RFW42_AllAndNoneAreUnchanged: hold_ssh all and none render as before: no source set.
func TestHold_RFW42_AllAndNoneAreUnchanged(t *testing.T) {
	if h := holdWith(t, "gateway-standalone", "all"); strings.Contains(h, "ip saddr { 10.0.0.0/8") || !strings.Contains(h, "\n        tcp dport 22 accept\n") {
		t.Errorf("all:\n%s", h)
	}
	if h := holdWith(t, "gateway-standalone", "none"); strings.Contains(h, "dport 22") {
		t.Errorf("none:\n%s", h)
	}
}
