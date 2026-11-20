// SPDX-License-Identifier: GPL-2.0-only

package vpn

import "testing"

// R-VPN-32, R-VPN-29: `vpn site add --remote` takes IPv6 networks next to IPv4 ones (it refused them with the IPv4 parser, so a dual-stack site could
// only be written into the file by hand); an invalid IPv6 network and `::/0` are still refused.
func TestSiteAdd_RVPN32_RemoteBothFamilies(t *testing.T) {
	e := newEnv(t, "gateway-ha-vpn.yml")
	e.addSite("dual", "--remote", "192.168.60.0/24,2001:db8:60::/48")
	p := firstPeer(findTunnel(e.doc(), "dual").t)
	rp := glist(gget(p, "remote_prefixes"))
	if len(rp) != 2 || rp[1] != "2001:db8:60::/48" {
		t.Errorf("remote_prefixes %v", rp)
	}
	pub := genkey(t)
	base := []string{"vpn", "site", "add", "bad6", "--endpoint", "x.example.org:1", "--pubkey", pub, "--no-apply"}
	e.bad("--remote 2001:db8:60::1/48", append(append([]string{}, base...), "--remote", "2001:db8:60::1/48")...)
	e.bad("::/0 is not allowed", append(append([]string{}, base...), "--remote", "::/0")...)
	e.valid()
}
