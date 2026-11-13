// SPDX-License-Identifier: GPL-2.0-only

package leasezones

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// TestClassify_RDNSN12_AdminDenyNames: dns.deny_names (config -> model -> leased.json `deny`) extend the denylist (R-DNSN-12 (3), Q-DNS-8 = A, S-8).
func TestClassify_RDNSN12_AdminDenyNames(t *testing.T) {
	const doc = `hostname: fw-a
wan:
  match: {mac: '52:54:00:00:00:01'}
  address: 203.0.113.2/24
  gateway: 203.0.113.1
lan:
  match: {mac: '52:54:00:00:00:02'}
  address: 10.10.0.1/24
  domain: office.example.net
  dhcp: {range: 10.10.0.100 - 10.10.0.200}
  dns: {enabled: true, register_leases: true}
dns: {deny_names: [proxy, printer]}
`
	build := func(src string) *Table {
		d, err := config.Parse([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.Resolve(d)
		if err != nil {
			t.Fatal(err)
		}
		return FromModel(m)
	}
	tb := build(doc)
	if got := strings.Join(tb.Deny, ","); got != "printer,proxy" {
		t.Fatalf("Deny = %q", got)
	}
	if !strings.Contains(tb.JSON(), `"deny"`) {
		t.Errorf("leased.json has no deny list:\n%s", tb.JSON())
	}
	for _, h := range []string{"printer", "PRINTER.", "proxy.office.example.net"} {
		if _, _, why, ok := tb.Classify(h, "10.10.0.150"); ok || why != "that name may not be claimed through DHCP" {
			t.Errorf("%q: ok=%v why=%q", h, ok, why)
		}
	}
	if _, _, _, ok := tb.Classify("wpad", "10.10.0.150"); ok {
		t.Error("the built-in names stay denied")
	}
	if fq, _, _, ok := tb.Classify("pc1", "10.10.0.150"); !ok || fq != "pc1.office.example.net." {
		t.Errorf("pc1: %q %v", fq, ok)
	}
	// Without the key the table has no `deny` member, so every golden leased.json is unchanged.
	if strings.Contains(build(strings.Replace(doc, "dns: {deny_names: [proxy, printer]}\n", "", 1)).JSON(), "deny") {
		t.Error("deny member without the key")
	}
}
