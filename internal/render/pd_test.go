// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func pdModel(t *testing.T, example, extra string) *model.Model {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/" + example)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse([]byte(string(b) + "\nschema_version: 2\n" + extra))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPD_Render(t *testing.T) {
	m := pdModel(t, "gateway-standalone.yml", "ipv6_pd:\n  enabled: true\n  hint: 56\n  zones: {lan0: {subnet_id: 3, dns: true}}\n")
	p := Render(m)
	wan := p.File("/etc/systemd/network/10-dmz-wan.network")
	for _, want := range []string{"DHCP=ipv6", "IPv6AcceptRA=yes", "DHCPv6Client=always", "PrefixDelegationHint=::/56", "LinkLocalAddressing=ipv6"} {
		if wan == nil || !strings.Contains(wan.Content, want) {
			t.Errorf("the WAN network lacks %q:\n%v", want, wan)
		}
	}
	lan := p.File("/etc/systemd/network/10-dmz-lan.network")
	for _, want := range []string{"DHCPPrefixDelegation=yes", "IPv6SendRA=yes", "[DHCPPrefixDelegation]", "UplinkInterface=wan0", "SubnetId=3", "Announce=yes", "EmitDNS=yes"} {
		if lan == nil || !strings.Contains(lan.Content, want) {
			t.Errorf("the LAN network lacks %q:\n%v", want, lan)
		}
	}
	if sc := p.File("/etc/sysctl.d/90-dmz.conf"); sc != nil && !strings.Contains(sc.Content, "net.ipv6.conf.all.forwarding = 1") {
		t.Errorf("IPv6 forwarding is not on:\n%s", sc.Content)
	}
}

func TestPD_NoPDLeavesTheNetworkUntouched(t *testing.T) {
	m := pdModel(t, "gateway-standalone.yml", "")
	wan := Render(m).File("/etc/systemd/network/10-dmz-wan.network")
	if strings.Contains(wan.Content, "DHCPv6") || strings.Contains(wan.Content, "DHCP=ipv6") {
		t.Errorf("a document without ipv6_pd asks for a prefix:\n%s", wan.Content)
	}
}

func TestPD_DhcpWanAsksForBoth(t *testing.T) {
	m := pdModel(t, "gateway-standalone.yml", "ipv6_pd: {enabled: true, zones: {lan0: {subnet_id: 0}}}\n")
	m.Wan.DHCP = true
	wan := Render(m).File("/etc/systemd/network/10-dmz-wan.network")
	if !strings.Contains(wan.Content, "DHCP=yes") || strings.Contains(wan.Content, "DHCP=ipv4") {
		t.Errorf("a DHCP WAN with a delegated prefix wants DHCP=yes:\n%s", wan.Content)
	}
}

func TestPD_DnsdistAcceptsTheDelegatedRange(t *testing.T) {
	m := pdModel(t, "gateway-standalone.yml", "ipv6_pd: {enabled: true, zones: {lan0: {subnet_id: 0, dns: true}}}\n")
	var found bool
	for _, f := range Render(m).Files {
		if f.Path == "/etc/dmz/dns-overrides.lua" && strings.Contains(f.Content, "2000::/3") {
			found = true
		}
	}
	if !found {
		t.Error("the dnsdist zone data does not accept the delegated prefix's clients")
	}
}
