// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func sharedTunnelModel(t *testing.T, file string) *model.Model {
	t.Helper()
	b, err := testutil.ReadExample("../../examples/shared-ha/" + file)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(b)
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

// An HE tunnel on a shared WAN (schema v2): the tunnel is held down by networkd, brought up by the VRRP notify chain after the WAN pivot, follows the lease, and
// the firewall treats it as a WAN side.
func TestSharedWANTunnel(t *testing.T) {
	for _, f := range []string{"node-a-he.yml", "node-b-he.yml"} {
		p := Render(sharedTunnelModel(t, f))
		nd := p.File("/etc/systemd/network/05-dmz-tunnel-he-wan0.netdev")
		if nd == nil || !strings.Contains(nd.Content, "Local=any") || !strings.Contains(nd.Content, "Remote=216.66.22.2") {
			t.Errorf("%s: the tunnel ends on whatever address the active node holds (Local=any): %v", f, nd)
		}
		if nw := p.File("/etc/systemd/network/10-dmz-tunnel-he-wan0.network"); nw == nil || !strings.Contains(nw.Content, "ActivationPolicy=manual") {
			t.Errorf("%s: the tunnel must not come up by itself on the standby", f)
		}
		v6 := p.File("/usr/lib/dmz/ha/ipv6.sh")
		if v6 == nil || !strings.Contains(v6.Content, "ip link set he-wan0 up") || !strings.Contains(v6.Content, "ip link set he-wan0 down") ||
			!strings.Contains(v6.Content, "dmzctl ipv6 tunnel update") || !strings.Contains(v6.Content, "radvd") {
			t.Errorf("%s: ipv6.sh must move the tunnel, the broker update and radvd with the VRRP state:\n%v", f, v6)
		}
		notify := p.File("/usr/lib/dmz/ha/notify.sh").Content
		if wan, v6 := strings.Index(notify, "wan.sh"), strings.Index(notify, "ipv6.sh"); wan < 0 || v6 < 0 || wan > v6 {
			t.Errorf("%s: the WAN pivot must run before the IPv6 pieces:\n%s", f, notify)
		}
		hook := p.File("/usr/lib/dmz/ha/dhcpcd-hook.sh").Content
		if !strings.Contains(hook, "dmzctl ipv6 tunnel update --if-changed") {
			t.Errorf("%s: a new lease must tell the broker at once:\n%s", f, hook)
		}
		fw := p.File("/etc/dmz/nftables.nft").Content
		if !strings.Contains(fw, `iifname "wan0" ip saddr 216.66.22.2 meta l4proto 41 accept`) || !strings.Contains(fw, `oifname { "wan0", "he-wan0" }`) {
			t.Errorf("%s: the firewall must accept protocol 41 from the broker and treat the tunnel as a WAN side", f)
		}
	}
}

func TestSharedWANWithoutATunnelHasNoBrokerUpdateInTheHook(t *testing.T) {
	hook := Render(sharedTunnelModel(t, "node-a.yml")).File("/usr/lib/dmz/ha/dhcpcd-hook.sh").Content
	if strings.Contains(hook, "tunnel update") || strings.Contains(hook, "@@") {
		t.Errorf("the hook of a plain shared WAN is unchanged:\n%s", hook)
	}
}
