// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"math/big"
	"net/netip"
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// routedBase is the 6in4 example: the tunnel client /64 is 2001:470:1f0e:abc::/64, the LAN prefix 2001:470:1f0f:abc::/64.
func routedBase(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-6in4.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const routedExplicit = `ipv6: {prefix: "2001:470:1f0f:abc::/64"}`

func routedDoc(t testing.TB, routed, lan string) string {
	s := routedBase(t)
	if routed != "" {
		s = strings.Replace(s, "      mtu: 1480\n", "      mtu: 1480\n      routed: "+routed+"\n", 1)
	}
	return strings.Replace(s, routedExplicit, lan, 1)
}

func validateText(t *testing.T, text string) string {
	t.Helper()
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(Validate(doc), "; ")
}

// TestRouted_RVAL445to448: wan.ipv6.tunnel.routed and lan ipv6.assign (Q-V6-4, Q-V6-5). Every error case fails on the
// old behaviour, which refused `routed` and `assign` as unknown keys, and every valid case was refused too.
func TestRouted_RVAL445to448(t *testing.T) {
	const r48 = `["2001:470:1f0f::/48"]`
	for _, tc := range []struct{ name, routed, lan, want string }{
		{"R-VAL-446 assign in a /48", r48, `ipv6: {assign: 2748}`, ""},
		{"R-VAL-446 assign slot 0", r48, `ipv6: {assign: 0}`, ""},
		{"R-VAL-447 explicit inside routed", r48, routedExplicit, ""},
		{"R-VAL-447 no routed, explicit as before", "", routedExplicit, ""},
		{"R-VAL-445 routed with a /64 and a /48", `["2001:470:1f0d:1::/64", "2001:470:1f0f::/48"]`, `ipv6: {assign: 2749}`, ""},

		{"R-VAL-445 routed not a list", `"2001:470:1f0f::/48"`, routedExplicit, "wan.ipv6.tunnel.routed: must be a non-empty list of IPv6 prefixes"},
		{"R-VAL-445 routed empty", `[]`, routedExplicit, "wan.ipv6.tunnel.routed: must be a non-empty list of IPv6 prefixes"},
		{"R-VAL-445 entry not IPv6", `["10.0.0.0/8"]`, routedExplicit, "wan.ipv6.tunnel.routed[0]: expected an IPv6 prefix"},
		{"R-VAL-445 entry too long", `["2001:470:1f0f:abc::/72"]`, routedExplicit, "wan.ipv6.tunnel.routed[0]: 2001:470:1f0f:abc::/72 must be a /64 or shorter, at least a /16 (a /48 or a /64 from the broker)"},
		{"R-VAL-445 entries overlap", `["2001:470:1f0f::/48", "2001:470:1f0f:abc::/64"]`, routedExplicit, "wan.ipv6.tunnel.routed[1]: 2001:470:1f0f:abc::/64 overlaps wan.ipv6.tunnel.routed[0] 2001:470:1f0f::/48"},
		{"R-VAL-445 overlaps the tunnel /64", `["2001:470:1f0e::/48"]`, routedExplicit, "wan.ipv6.tunnel.routed[0]: 2001:470:1f0e::/48 overlaps wan.ipv6.tunnel.client_ipv6 2001:470:1f0e:abc::/64 (the tunnel's own /64 is not routed space)"},

		{"R-VAL-446 assign and prefix", r48, `ipv6: {prefix: "2001:470:1f0f:abc::/64", assign: 1}`, "lan.ipv6.assign: use prefix or assign, not both"},
		{"R-VAL-446 assign not an integer", r48, `ipv6: {assign: "3"}`, "lan.ipv6.assign: an integer 0-65535"},
		{"R-VAL-446 assign negative", r48, `ipv6: {assign: -1}`, "lan.ipv6.assign: an integer 0-65535"},
		{"R-VAL-446 assign a boolean", r48, `ipv6: {assign: true}`, "lan.ipv6.assign: an integer 0-65535"},
		{"R-VAL-446 assign without routed", "", `ipv6: {assign: 1}`, "lan.ipv6.assign: needs wan.ipv6.tunnel.routed (the /64 is the n-th of the routed prefixes)"},
		{"R-VAL-446 assign beyond the space", `["2001:470:1f0f:1::/64"]`, `ipv6: {assign: 1}`, "lan.ipv6.assign: 1 is beyond wan.ipv6.tunnel.routed (1 /64 slots, 0-0)"},
		{"R-VAL-446 assign beyond two entries", `["2001:470:1f0f:1::/64", "2001:470:1f0f:2::/63"]`, `ipv6: {assign: 3}`, "lan.ipv6.assign: 3 is beyond wan.ipv6.tunnel.routed (3 /64 slots, 0-2)"},

		{"R-VAL-447 explicit outside routed", `["2001:470:1f0d::/48"]`, routedExplicit, "lan.ipv6.prefix: 2001:470:1f0f:abc::/64 is not inside wan.ipv6.tunnel.routed (2001:470:1f0d::/48)"},
		{"R-VAL-447 neither with routed", r48, `ipv6: {ra: true}`, "lan.ipv6.prefix: required (an explicit /64 inside wan.ipv6.tunnel.routed, or assign: <n>)"},
		{"R-VAL-447 neither without routed keeps the old text", "", `ipv6: {ra: true}`, "lan.ipv6.prefix: required (an explicit /64, e.g. 2001:db8:1::/64 or fd00:20::/64)"},
		{"R-VAL-447 prefix auto is not accepted", r48, `ipv6: {prefix: auto}`, "lan.ipv6.prefix:"},

		{"R-VAL-448 assigned overlaps the tunnel /64 is impossible by R-VAL-445", `["2001:470:1f0f::/48"]`, `ipv6: {assign: 0}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := validateText(t, routedDoc(t, tc.routed, tc.lan))
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// TestRoutedMulti_RVAL448: in a LAN list an assigned slot may not equal another zone's prefix, assigned or explicit, nor
// overlap a route destination; each error names the zone's index.
func TestRoutedMulti_RVAL448(t *testing.T) {
	head := strings.Replace(routedBase(t), "      mtu: 1480\n", "      mtu: 1480\n      routed: [\"2001:470:1f0f::/48\"]\n", 1)
	head = strings.Replace(head, "lan:\n  match:", "lan:\n- match:", 1)
	head = strings.Replace(head, routedExplicit, "ipv6: {assign: 5}", 1)
	// indent the remaining keys of the first zone under the list item
	var out []string
	inLan, seenFW := false, false
	for _, ln := range strings.Split(head, "\n") {
		switch {
		case ln == "lan:":
			inLan = true
			out = append(out, ln)
		case inLan && strings.HasPrefix(ln, "firewall:"):
			inLan, seenFW = false, true
			out = append(out, ln)
		case inLan && strings.HasPrefix(ln, "- match:"):
			out = append(out, ln)
		default:
			out = append(out, ln)
		}
	}
	if !seenFW {
		t.Fatal("example changed")
	}
	base := strings.Join(out, "\n")
	second := func(v6 string) string {
		return "- {name: lan1, match: {mac: \"aa:bb:cc:dd:ee:03\"}, address: 10.30.0.1/24, dhcp: {enabled: false}, " + v6 + "}\n"
	}
	withSecond := func(v6, extra string) string {
		return strings.Replace(base, "firewall:", second(v6)+extra+"firewall:", 1)
	}
	for _, tc := range []struct{ name, doc, want string }{
		{"two slots", withSecond("ipv6: {assign: 6}", ""), ""},
		{"explicit beside a slot", withSecond(`ipv6: {prefix: "2001:470:1f0f:7::/64"}`, ""), ""},
		{"same slot twice", withSecond("ipv6: {assign: 5}", ""), "lan[1].ipv6.assign: 5 (2001:470:1f0f:5::/64) overlaps lan[0].ipv6.assign 2001:470:1f0f:5::/64"},
		{"slot equals an explicit prefix", withSecond(`ipv6: {prefix: "2001:470:1f0f:5::/64"}`, ""), "lan[0].ipv6.assign: 5 (2001:470:1f0f:5::/64) overlaps lan[1].ipv6.prefix 2001:470:1f0f:5::/64"},
		{"explicit outside routed", withSecond(`ipv6: {prefix: "2001:470:1f10:7::/64"}`, ""), "lan[1].ipv6.prefix: 2001:470:1f10:7::/64 is not inside wan.ipv6.tunnel.routed (2001:470:1f0f::/48)"},
		{"slot inside a route destination", withSecond("ipv6: {assign: 6}", "") + "schema_version: 2\nroutes:\n  - {to: \"2001:470:1f0f:5::/64\", via: 10.30.0.2}\n", "lan[0].ipv6.assign: 5 (2001:470:1f0f:5::/64) overlaps routes[0].to 2001:470:1f0f:5::/64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := validateText(t, tc.doc)
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// TestSlotPrefix_RV613: the n-th /64 of the routed prefixes in order; the number is the file's, so it never moves.
func TestSlotPrefix_RV613(t *testing.T) {
	routed := []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("2001:db8:2::/63")}
	for _, tc := range []struct {
		n    int64
		want string
	}{{0, "2001:db8:1::/64"}, {1, "2001:db8:1:1::/64"}, {65535, "2001:db8:1:ffff::/64"}, {65536, "2001:db8:2::/64"}, {65537, "2001:db8:2:1::/64"}} {
		got, total, ok := slotPrefix(routed, big.NewInt(tc.n))
		if !ok || got.String() != tc.want || total.Int64() != 65538 {
			t.Errorf("slot %d: %v %v %v, want %s of 65538", tc.n, got, total, ok, tc.want)
		}
	}
	if _, _, ok := slotPrefix(routed, big.NewInt(65538)); ok {
		t.Error("slot 65538 exists")
	}
}
