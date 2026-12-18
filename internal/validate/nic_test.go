// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestValidate_RNET16_NICBlock: Q-LINK-5's nic block on a declared ethernet link and under performance: the fixed list as booleans and ring
// rx/tx 1-65536; anything else is refused, and other link kinds take no nic block.
func TestValidate_RNET16_NICBlock(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-dns-site.yml")
	if err != nil {
		t.Fatal(err)
	}
	base := string(b)
	const link = `nic: {tso: false, ring: {rx: 4096, tx: 4096}}`
	const perf = "  nic: {lro: false}"
	for _, c := range []struct{ name, old, new, want string }{
		{"the example is valid", link, link, ""},
		{"every listed feature", perf, "  nic: {gro: true, gso: true, tso: true, lro: false, rx_checksum: true, tx_checksum: true, rx_vlan: true, tx_vlan: true, rx_udp_gro_forwarding: false}", ""},
		{"an unknown feature", perf, "  nic: {sg: false}", "performance.nic.sg: unknown NIC feature"},
		{"not a boolean", link, `nic: {tso: "off"}`, "links[0].nic.tso: must be true or false"},
		{"a ring out of range", link, `nic: {ring: {rx: 0}}`, "links[0].nic.ring.rx: must be an integer 1-65536"},
		{"an unknown ring key", link, `nic: {ring: {both: 512}}`, "links[0].nic.ring.both: unknown key (rx or tx)"},
		{"not a mapping", perf, "  nic: off", "performance.nic: must be a mapping"},
		{"a bond takes none", "primary: eth-a, members: [eth-a, eth-b], mtu: 9000}", "primary: eth-a, members: [eth-a, eth-b], mtu: 9000, nic: {gro: false}}", "links[2].nic: unknown key for kind 'bond'"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(base, c.old) {
				t.Fatalf("%q not in the example", c.old)
			}
			doc, err := config.Parse([]byte(strings.Replace(base, c.old, c.new, 1)))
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
