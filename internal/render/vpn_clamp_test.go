// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// TestVPNNs_RFW36_ClampBeforeEstablished (Q-FW-6): the namespace forward chain clamps a tunnel SYN as the main ruleset does: before
// `ct state established,related accept`, matching SYN without RST (the mask), so a SYN that conntrack already knows is clamped too.
func TestVPNNs_RFW36_ClampBeforeEstablished(t *testing.T) {
	const old = "remote_prefixes: [192.168.60.0/24]"
	nss := v6netsModel(t, old, old).Namespaces
	if len(nss) == 0 {
		t.Fatal("no namespace in the model")
	}
	for _, ns := range nss {
		txt := vpnNsNft(ns)
		fwd := txt[strings.Index(txt, "chain forward {"):]
		est := strings.Index(fwd, "ct state established,related accept")
		for _, tu := range ns.Tunnels {
			want := `oifname "` + tu.Name + `" meta l4proto tcp tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu`
			i := strings.Index(fwd, want)
			if i < 0 || est < 0 || i > est {
				t.Errorf("%s: the clamp for %s is missing, unmasked or after established accept:\n%s", ns.Name, tu.Name, fwd)
			}
		}
		if strings.Contains(fwd, "tcp flags syn tcp option") {
			t.Errorf("%s: an unmasked clamp is left:\n%s", ns.Name, fwd)
		}
	}
}
