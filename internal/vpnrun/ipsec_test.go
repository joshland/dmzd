// SPDX-License-Identifier: GPL-2.0-only

package vpnrun

import (
	"reflect"
	"strings"
	"testing"
)

const xfrmStateJSON = `{"version":1,"namespace":"ipsec","host_config":"networkd","veth_host":"vh-ipsec","veth_ns":"host0","host_ip":"10.99.254.1","ns_ip":"10.99.254.2","prefixlen":30,
"host_routes":["10.2.0.0/24"],"nft_file":"/etc/dmz/vpn/ipsec.nft","tunnels":[],
"xfrm":[{"name":"hq","if_id":7,"dev":"lo","mtu":1400,"routes":["10.2.0.0/24"]}]}`

// TestConverge_RIPSEC6_XfrmInterface: the XFRM interface is made in the main namespace (where charon runs) with its if_id, moved into the namespace, brought up
// there, and the far networks are routed to it; the order is namespace, ruleset, veth, interface, routes, forwarding (R-VPN-10, R-IPSEC-6).
func TestConverge_RIPSEC6_XfrmInterface(t *testing.T) {
	f := &fakeEnv{ns: "ipsec", files: map[string]string{"/etc/dmz/vpn/ipsec.json": xfrmStateJSON, "/etc/dmz/vpn/ipsec.nft": "x"}}
	if rc := Main([]string{"up", "ipsec"}, f, "/etc/dmz/vpn", func(s string) { t.Log(s) }); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	var got []string
	for _, c := range f.cmds {
		got = append(got, strings.Join(c, " "))
	}
	i := -1
	for n, c := range got {
		if strings.HasPrefix(c, "ip link add hq type xfrm") {
			i = n
		}
	}
	if i < 0 {
		t.Fatalf("no xfrm creation in %q", got)
	}
	want := []string{
		"ip link add hq type xfrm dev lo if_id 7", "ip link set hq netns ipsec", "ip -n ipsec link set hq mtu 1400 up", "ip -n ipsec -j link show type xfrm",
		"ip -n ipsec route replace default via 10.99.254.1 dev host0", "ip -n ipsec route replace 10.2.0.0/24 dev hq",
	}
	if !reflect.DeepEqual(got[i:i+len(want)], want) {
		t.Errorf("from the interface on:\n got %q\nwant %q", got[i:i+len(want)], want)
	}
	for _, c := range got[:i] {
		if strings.Contains(c, "route replace") || strings.Contains(c, "ip_forward") {
			t.Errorf("%q runs before the interface exists", c)
		}
	}
}
