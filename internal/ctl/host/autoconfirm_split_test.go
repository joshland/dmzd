// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// TestVerifyBox_RSPLIT12_SplitNodeWithoutIPv4: the takeover's verification (R-CLI-71) of a split-ha node holding no slice passes with only the node's fixed
// link-local on the LAN and no IPv4 anywhere, and checks the gateway with an ARP probe instead of a ping; it fails, naming the check, when the link-local is
// missing or the gateway does not answer the probe. Bed S1 rolled back before this: "203.0.113.0/29 is not on wan0".
func TestVerifyBox_RSPLIT12_SplitNodeWithoutIPv4(t *testing.T) {
	doc, err := config.Load(filepath.Join("..", "..", "render", "testdata", "split-ha-primary", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	const withLL = `[{"ifname":"wan0","addr_info":[]},{"ifname":"lan0","addr_info":[{"family":"inet6","local":"fe80::1","prefixlen":64}]},{"ifname":"ha0","addr_info":[{"family":"inet","local":"192.168.255.1","prefixlen":30}]}]`
	const noLL = `[{"ifname":"wan0","addr_info":[]},{"ifname":"lan0","addr_info":[]}]`
	for _, tc := range []struct {
		name, addrs string
		probe       error
		fail        string
	}{
		{"holds no slice: passes", withLL, nil, ""},
		{"link-local missing", noLL, nil, "addresses"},
		{"gateway silent", withLL, errors.New("no ARP reply"), "gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.run = &apply.FakeRunner{}
			e.run.On(`^ip -j addr show`, apply.Result{Stdout: tc.addrs})
			e.run.On(`^ip -j route show default`, apply.Result{Stdout: `[{"dst":"default","gateway":"203.0.113.1","dev":"wan0"}]`})
			e.run.On(`^systemctl is-active sshd`, apply.Result{Stdout: "active\n"})
			e.run.On(`^ss -Hltn`, apply.Result{Stdout: "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"})
			probed, orig := "", arpProbe
			arpProbe = func(dev string, gw netip.Addr, _ time.Duration) (net.HardwareAddr, error) {
				probed = dev + " " + gw.String()
				return net.HardwareAddr{2, 0, 0, 0, 0, 1}, tc.probe
			}
			t.Cleanup(func() { arpProbe = orig })
			got := VerifyBox(newCtx(e), m)
			switch {
			case tc.fail == "" && got != nil:
				t.Errorf("want a pass, got %q: %s", got.Name, got.Err)
			case tc.fail != "" && (got == nil || got.Name != tc.fail):
				t.Errorf("want the check %q to fail, got %+v", tc.fail, got)
			}
			if tc.fail != "addresses" && probed != "wan0 203.0.113.1" {
				t.Errorf("the gateway is probed by ARP on wan0: %q", probed)
			}
			if len(e.run.Ran("ping")) != 0 {
				t.Errorf("a split node does not ping the gateway: %s", strings.Join(e.run.Log, "\n"))
			}
		})
	}
}
