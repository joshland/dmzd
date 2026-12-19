// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"os"
	"strings"
	"testing"
)

// pfRes converts testdata/pfsense.xml, a synthetic export in pfSense's shape (Q-MIG-3, R-MIG-11).
func pfRes(t *testing.T) *Result {
	t.Helper()
	return convertFile(t, "testdata/pfsense.xml", Options{MACs: map[string]string{"vtnet0": "02:00:00:00:00:01"}, Source: "pfsense.xml"})
}

// TestConvert_RMIG11_PfSense: a <pfsense> export converts (the old converter dereferenced a missing <OPNsense> section and panicked), the dotted VLAN device
// names and the zone names that start with a digit become valid names, and the result validates.
func TestConvert_RMIG11_PfSense(t *testing.T) {
	res := pfRes(t)
	if len(res.Report.Errors) > 0 {
		t.Fatalf("gateway.yml should validate, got %v\n%s", res.Report.Errors, res.YAML)
	}
	for _, bad := range []string{"vtnet0.11", "'10gbfiber'", "name: 44net"} {
		if strings.Contains(res.YAML, bad) {
			t.Errorf("an invalid name %q is in gateway.yml\n%s", bad, res.YAML)
		}
	}
	for _, want := range []string{"id: 150", "id: 2001", "name: z10gbfiber", "name: z44net", "link: office"} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("gateway.yml lacks %q\n%s", want, res.YAML)
		}
	}
	if md := res.Report.Markdown(); !strings.Contains(md, "`tun_wg0` (Mesh) is a tunnel or virtual interface with an address: not a LAN zone") || strings.Contains(res.YAML, "tun_wg0") {
		t.Errorf("a WireGuard device assigned as an interface is no LAN zone, and the report says so\n%s", md)
	}
	if !strings.HasPrefix(res.Report.Markdown(), "# pfSense migration report") {
		t.Errorf("the report names the product it read: %q", strings.SplitN(res.Report.Markdown(), "\n", 2)[0])
	}
}

// TestConvert_RMIG11_PfSenseGatewaysAndAliases: pfSense keeps gateways and aliases as root elements: the WAN gateway name resolves to its address, a static route
// by gateway name becomes `routes:`, and a port forward by port alias and host alias is written with its ports.
func TestConvert_RMIG11_PfSenseGatewaysAndAliases(t *testing.T) {
	res := pfRes(t)
	for _, want := range []string{"gateway: 198.51.100.1", "to: 10.88.0.0/16\n  via: 10.20.0.9", "port: 80\n", "port: 443\n", "to: 10.20.0.70"} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("gateway.yml lacks %q\n%s", want, res.YAML)
		}
	}
	if md := res.Report.Markdown(); strings.Contains(md, "no IPv4 gateway found") || strings.Contains(md, "is not a port, a port range") {
		t.Errorf("the report still lists what the root gateways and aliases resolve\n%s", md)
	}
}

// TestConvert_RMIG11_PfSenseDNSAndDHCP: pfSense's <unbound> turns the zone's DNS on and its host overrides (an empty host is the domain itself) become
// dns.overrides.hosts, and a <staticmap> of the ISC DHCP server becomes a reservation.
func TestConvert_RMIG11_PfSenseDNSAndDHCP(t *testing.T) {
	res := pfRes(t)
	for _, want := range []string{"name: wiki.example.net", "address: 10.20.0.71", "name: apex.example.net", "address: 10.20.0.72", "hostname: printer", "ip: 10.20.0.20", "dns:\n    enabled: true"} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("gateway.yml lacks %q\n%s", want, res.YAML)
		}
	}
	if len(res.Report.Errors) > 0 {
		t.Errorf("must still validate: %v", res.Report.Errors)
	}
}

// TestConvert_RMIG11_PfSenseDHCPCleanup: the real pfSense exports hold static maps the validator refuses (upper case or repeated host names, a repeated address, a
// pool that holds the box's own address): each is fixed or left out, and the report says which (the file still validates).
func TestConvert_RMIG11_PfSenseDHCPCleanup(t *testing.T) {
	res := pfRes(t)
	if len(res.Report.Errors) > 0 {
		t.Fatalf("must validate: %v\n%s", res.Report.Errors, res.YAML)
	}
	for _, want := range []string{"hostname: fish-server", "ip: 10.20.0.21", "ip: 10.20.0.22", "ip: 10.20.0.23"} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("gateway.yml lacks %q\n%s", want, res.YAML)
		}
	}
	for _, bad := range []string{"hostname: Fish-Server", "hostname: twin", "hostname: bad_name"} {
		if strings.Contains(res.YAML, bad) {
			t.Errorf("gateway.yml must not hold %q", bad)
		}
	}
	if strings.Count(res.YAML, "hostname: printer") != 1 {
		t.Errorf("the repeated host name is written once\n%s", res.YAML)
	}
	md := res.Report.Markdown()
	for _, want := range []string{"the host name `printer` is used by an earlier map", "`bad_name` is not a valid host name", "the address or the MAC repeats an earlier map", "the pool 10.30.0.1 - 10.30.0.50 holds the interface's own address"} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q\n%s", want, md)
		}
	}
}

// TestConvert_RMIG6_Report53_LegacyFilterRules: pfSense keeps its rules in the legacy list (filter/rule). The default "LAN to any" rule there gives
// lan_to_wan: allow (it gave deny), and every other enabled legacy rule is listed under "filter rules"; a disabled one is not.
func TestConvert_RMIG6_Report53_LegacyFilterRules(t *testing.T) {
	res := pfRes(t)
	if !strings.Contains(res.YAML, "lan_to_wan: allow") {
		t.Errorf("the legacy LAN rule did not give lan_to_wan: allow:\n%s", res.YAML)
	}
	b, err := os.ReadFile("testdata/pfsense.xml")
	if err != nil {
		t.Fatal(err)
	}
	x := strings.Replace(string(b), "</filter>", `<rule><type>block</type><interface>wan</interface><protocol>tcp</protocol><source><any/></source><destination><network>wanip</network><port>22</port></destination><descr>no ssh</descr></rule>
<rule><type>pass</type><interface>wan</interface><disabled></disabled><source><any/></source><destination><any/></destination><descr>off</descr></rule>
</filter>`, 1)
	if x == string(b) {
		t.Fatal("fixture has no </filter>")
	}
	res, err = Convert([]byte(x), Options{Source: "pfsense.xml"})
	if err != nil {
		t.Fatal(err)
	}
	// R-FW-59: the legacy rule is a rule in its place (its destination the WAN's static address); the disabled one is not read
	if !strings.Contains(res.YAML, "action: block\n    proto: tcp\n    to: ") || !strings.Contains(res.YAML, "ports: 22\n    comment: no ssh") || strings.Contains(res.YAML, "comment: off") {
		t.Errorf("the legacy rule:\n%s", res.YAML)
	}
}
