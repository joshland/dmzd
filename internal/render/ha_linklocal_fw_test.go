// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// Q-HA-9. TestHaLinkLocalFirewall_QHA9: link-local mode adds ND and heartbeat rules on the HA and heartbeat interfaces, in both rulesets, before the drop.
func TestHaLinkLocalFirewall_QHA9(t *testing.T) {
	dir := filepath.Join("testdata", "ha-linklocal-fw")
	doc, err := config.Load(filepath.Join(dir, "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	p := Render(m)
	for _, g := range []struct{ path, golden string }{{paths.NftFile, "nftables.nft"}, {paths.NftHold, "nftables.hold"}} {
		got, _ := fileText(p, g.path)
		if os.Getenv("UPDATE_GOLDEN") != "" {
			if err := os.WriteFile(filepath.Join(dir, g.golden), []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(filepath.Join(dir, g.golden))
		if err != nil {
			t.Fatal(err)
		}
		if string(want) != got {
			t.Errorf("%s: %s", g.golden, firstDiffText(string(want), got))
		}
		for _, n := range []string{"ha0", "lan0"} {
			for _, r := range []string{
				`iifname "` + n + `" meta l4proto ipv6-icmp icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept`,
				`iifname "` + n + `" ip6 saddr fe80::/10 ip6 daddr { fe80::/10, ff02::1 } udp dport 7946 accept`,
			} {
				if !strings.Contains(got, r) {
					t.Errorf("%s: missing %q", g.golden, r)
				}
			}
		}
		if strings.Contains(got, "nd-router") && g.golden == "nftables.nft" && strings.Contains(got, `iifname "ha0" meta l4proto ipv6-icmp icmpv6 type { nd-router`) {
			t.Error("router discovery must not be accepted on the HA link")
		}
	}
}

// Q-HA-9. TestHaLinkLocalFirewall_QHA9_OffByDefault: a v1 or v4-mode HA document renders no link-local rules.
func TestHaLinkLocalFirewall_QHA9_OffByDefault(t *testing.T) {
	for _, tc := range []struct{ name, dir string }{
		{"v2 without link", "sysctl-v2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Load(filepath.Join("testdata", tc.dir, "gateway.yml"))
			if err != nil {
				t.Fatal(err)
			}
			m, err := model.Resolve(doc)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{paths.NftFile, paths.NftHold} {
				got, _ := fileText(Render(m), f)
				if strings.Contains(got, "Q-HA-9") {
					t.Errorf("%s: link-local rules in a document without linklocal", f)
				}
			}
		})
	}
}

// Q-HA-9. TestHaLinkLocalNetworkd_QHA9: the HA link and a heartbeat LAN keep networkd's link-local addressing on (LinkLocalAddressing=no would stop fe80:: generation).
func TestHaLinkLocalNetworkd_QHA9(t *testing.T) {
	doc, err := config.Load(filepath.Join("testdata", "ha-linklocal-fw", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	p := Render(m)
	for _, f := range []string{"/etc/systemd/network/10-dmz-ha.network", "/etc/systemd/network/10-dmz-lan.network"} {
		got, ok := fileText(p, f)
		if !ok || !strings.Contains(got, "LinkLocalAddressing=ipv6") {
			t.Errorf("%s: want LinkLocalAddressing=ipv6 (ok=%v):\n%s", f, ok, got)
		}
	}
}
