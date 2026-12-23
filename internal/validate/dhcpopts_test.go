// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-DHCP-16, Q-DHCP-8: the `options` of the zone's DHCP, of a relay subnet and of a reservation: the keys each level takes, and the error each
// mistake gets.
func TestDhcpOptions_RDHCP16_Validation(t *testing.T) {
	const printer = `      - {hostname: printer, mac: "aa:bb:cc:00:00:01", ip: 10.10.0.20}` + "\n"
	res := func(opts string) string {
		return `      - {hostname: printer, mac: "aa:bb:cc:00:00:01", ip: 10.10.0.20, options: ` + opts + "}\n"
	}
	relay := func(opts string) string {
		return "    relay_subnets:\n      - {subnet: 10.200.1.0/24, range: 10.200.1.10 - 10.200.1.250, via: 10.10.0.9, options: " + opts + "}\n"
	}
	cases := []struct {
		name, zone, reservation, want string // want "" = valid
	}{
		{"zone: every key", "    options: {dns_servers: [10.10.0.53, 192.0.2.53], tftp_server: 10.10.0.5, boot_file: pxelinux.0}\n", "", ""},
		{"zone: tftp by name, boot by URL", "    options: {tftp_server: boot.example.net, boot_file: 'http://10.10.0.5/boot.ipxe'}\n", "", ""},
		{"zone: no ntp here", "    options: {ntp_servers: [10.10.0.2]}\n", "", "lan.dhcp.options.ntp_servers: unknown key"},
		{"zone: no domain here", "    options: {domain: a.example}\n", "", "lan.dhcp.options.domain: unknown key"},
		{"zone: not a mapping", "    options: [10.10.0.53]\n", "", "lan.dhcp.options: must be a mapping"},
		{"zone: empty dns", "    options: {dns_servers: []}\n", "", "lan.dhcp.options.dns_servers: must be a non-empty list of IPv4 addresses"},
		{"zone: bad dns", "    options: {dns_servers: [dns.example]}\n", "", "lan.dhcp.options.dns_servers[0]"},
		{"zone: bad tftp", "    options: {tftp_server: 'Boot Server'}\n", "", `lan.dhcp.options.tftp_server: "Boot Server" is neither an IPv4 address nor a host name`},
		{"zone: boot file with a space", "    options: {boot_file: 'pxe linux.0'}\n", "", "lan.dhcp.options.boot_file: must be a file name or URL"},
		{"zone: boot file with a comma", "    options: {boot_file: 'a,b'}\n", "", "lan.dhcp.options.boot_file: must be a file name or URL"},
		{"zone: boot file too long", "    options: {boot_file: " + strings.Repeat("a", 128) + "}\n", "", "lan.dhcp.options.boot_file: must be a file name or URL"},
		{"relay: tftp and boot", relay("{dns_servers: [10.10.0.53], tftp_server: 10.10.0.5, boot_file: ipxe.efi}"), "", ""},
		{"relay: bad boot", relay("{boot_file: ''}"), "", "lan.dhcp.relay_subnets[0].options.boot_file: must be a file name or URL"},
		{"reservation: every key", "", res("{dns_servers: [192.0.2.53], ntp_servers: [192.0.2.123], domain: lab.example, tftp_server: 10.10.0.6, boot_file: bootx64.efi}"), ""},
		{"reservation: unknown key", "", res("{router: 10.10.0.2}"), "lan.dhcp.reservations[0].options.router: unknown key"},
		{"reservation: bad dns", "", res("{dns_servers: [300.1.1.1]}"), "lan.dhcp.reservations[0].options.dns_servers[0]"},
		{"reservation: bad domain", "", res("{domain: 'Lab Example'}"), "lan.dhcp.reservations[0].options.domain: must be a domain name"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			text := relayDoc(t, true, c.zone, "")
			if c.reservation != "" {
				if !strings.Contains(text, printer) {
					t.Fatal("example changed")
				}
				text = strings.Replace(text, printer, c.reservation, 1)
			}
			doc, err := config.Parse([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			errs := strings.Join(Validate(doc), "\n")
			if c.want == "" && errs != "" || c.want != "" && !strings.Contains(errs, c.want) {
				t.Errorf("errors:\n%s\nwant %q", errs, c.want)
			}
		})
	}
}
