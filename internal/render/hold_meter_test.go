// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// holdWith renders an example with firewall.hold_ssh set to mode ("" leaves the default) and returns the hold ruleset.
func holdWith(t *testing.T, example, mode string) string {
	t.Helper()
	p := rqPlanEdit(t, example, func(s string) string {
		if mode == "" {
			return s
		}
		return strings.Replace(s, "\nfirewall:\n", "\nfirewall:\n  hold_ssh: "+mode+"\n", 1)
	})
	return rqFile(t, p, paths.NftHold)
}

// R-FW-5, R-FW-6 (Q-FW-11). TestHold_RFW6_SSHModes: the default admits ssh from the LAN side only; `all` admits it from anywhere but
// meters the WAN side per source; `none` admits none.
func TestHold_RFW6_SSHModes(t *testing.T) {
	const (
		meter4 = `iifname "wan0" tcp dport 22 ct state new add @ssh4_src { ip saddr limit rate over 10/minute burst 5 packets } drop`
		meter6 = `iifname "wan0" tcp dport 22 ct state new add @ssh6_src { ip6 saddr limit rate over 10/minute burst 5 packets } drop`
	)
	for _, tc := range []struct {
		name, mode string
		want, not  []string
	}{
		{"default is lan", "", []string{`# ssh while it is in force (firewall.hold_ssh): lan`, `iifname != "wan0" ip saddr { 10.0.0.0/8`},
			[]string{"        tcp dport 22 accept", "ssh4_src", "ssh6_src"}},
		{"lan", "lan", []string{`iifname != "wan0" ip saddr { 10.0.0.0/8`}, []string{"        tcp dport 22 accept", "ssh4_src"}},
		{"all is metered on the WAN side", "all", []string{"set ssh4_src", "set ssh6_src", meter4, meter6, "\n        tcp dport 22 accept\n"}, nil},
		{"none", "none", nil, []string{"dport 22", "ssh4_src"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := holdWith(t, "gateway-standalone", tc.mode)
			for _, w := range tc.want {
				if !strings.Contains(h, w) {
					t.Errorf("missing %q in\n%s", w, h)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(h, n) {
					t.Errorf("unexpected %q in\n%s", n, h)
				}
			}
		})
	}
}

// R-FW-6 (Q-FW-11). TestHold_RFW6_AllMeterBeforeAccept: with `all` both meters come before the unmetered accept.
func TestHold_RFW6_AllMeterBeforeAccept(t *testing.T) {
	h := holdWith(t, "gateway-standalone", "all")
	rqOrder(t, "hold", h, "add @ssh4_src", "add @ssh6_src", "\n        tcp dport 22 accept\n")
}

// R-FW-6 (Q-FW-11). TestHold_RFW6_AllMeterCoversWANGroup: the meter names the whole WAN side (6in4 tunnel, shared-WAN underlay).
func TestHold_RFW6_AllMeterCoversWANGroup(t *testing.T) {
	for _, tc := range []struct{ example, group string }{
		{"gateway-6in4", `iifname { "wan0", "he-wan0" } tcp dport 22 ct state new add @ssh4_src`},
		{"gateway-ha-shared-wan", `iifname { "wan0", "wan0p" } tcp dport 22 ct state new add @ssh4_src`},
	} {
		t.Run(tc.example, func(t *testing.T) {
			h := holdWith(t, tc.example, "all")
			if !strings.Contains(h, tc.group) {
				t.Errorf("missing %q in\n%s", tc.group, h)
			}
		})
	}
}

// R-FW-5 (Q-FW-11). TestHold_RFW5_PerSourceICMPAndND: ICMP and ICMPv6 limits are per source, and ND is accepted only with hop limit 255.
func TestHold_RFW5_PerSourceICMPAndND(t *testing.T) {
	for _, mode := range []string{"", "all", "lan", "none"} {
		t.Run("hold_ssh="+mode, func(t *testing.T) {
			h := holdWith(t, "gateway-standalone", mode)
			for _, w := range []string{
				"set icmp4_src", "set icmp6_src",
				"icmp type echo-request add @icmp4_src { ip saddr limit rate over 10/second burst 10 packets } drop",
				"add @icmp6_src { ip6 saddr limit rate over 50/second burst 50 packets } drop",
				"{ nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept",
			} {
				if !strings.Contains(h, w) {
					t.Errorf("missing %q", w)
				}
			}
			if strings.Contains(h, "limit rate 5/second accept") || strings.Contains(h, "limit rate 50/second accept") {
				t.Error("a global limit is left in the hold")
			}
			// every ND type is under the hop-limit rule, never in an unconditional accept
			for _, l := range strings.Split(h, "\n") {
				if strings.Contains(l, "nd-") && strings.HasSuffix(l, "accept") && !strings.Contains(l, "hoplimit 255") {
					t.Errorf("ND accepted without hop limit 255: %s", l)
				}
			}
		})
	}
}
