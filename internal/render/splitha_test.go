// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// split-ha (R-SPLIT, Q-HA-48). No reference example carries ha.mode: split (the reference tree is the owner's), so the two nodes' documents are testdata, like the
// shaping cases; UPDATE_GOLDEN=1 go test ./internal/render -run Split rewrites the golden files from the renderer.

func renderSplit(t *testing.T, node string) (*model.Model, *plan.Plan) {
	t.Helper()
	doc, err := config.Load(filepath.Join("testdata", "split-ha-"+node, "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m, Render(m)
}

func splitFile(t *testing.T, p *plan.Plan, path string) string {
	t.Helper()
	s, ok := fileText(p, path)
	if !ok {
		t.Fatalf("%s is not rendered", path)
	}
	return s
}

// R-SPLIT-4, R-SPLIT-7, R-SPLIT-11. TestSplit_RSPLIT4_Golden: the split-ha files of both nodes are the golden bytes.
func TestSplit_RSPLIT4_Golden(t *testing.T) {
	files := []string{kaNotify, keaConf, ctConf, "/etc/dmz/nftables.nft", sharedwanGuardUnit, sharedwanGuardSetting}
	for _, node := range []string{"primary", "secondary"} {
		t.Run(node, func(t *testing.T) {
			_, p := renderSplit(t, node)
			for _, f := range files {
				got := splitFile(t, p, f)
				gp := filepath.Join("testdata", "split-ha-"+node, plan.FileName(f))
				if os.Getenv("UPDATE_GOLDEN") != "" {
					if err := os.WriteFile(gp, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				want, err := os.ReadFile(gp)
				if err != nil {
					t.Fatal(err)
				}
				if string(want) != got {
					t.Errorf("%s: %s", f, firstDiffText(string(want), got))
				}
			}
		})
	}
}

// R-SPLIT-11, R-SPLIT-4. TestSplit_RSPLIT11_NoKeepalivedTheGuardElects: a split node renders no keepalived.conf and no drop-in, does not install
// keepalived and stops it; the guard unit and its settings are rendered and started (the guard elects, one election per slice: the elections
// themselves are TestSplitConfig_RSPLIT11_OneElectionPerSliceOverTheLinkLocalPaths); the notify chain stays.
func TestSplit_RSPLIT11_NoKeepalivedTheGuardElects(t *testing.T) {
	for _, node := range []string{"primary", "secondary"} {
		t.Run(node, func(t *testing.T) {
			m, p := renderSplit(t, node)
			for _, f := range []string{kaConf, kaDropin} {
				if _, ok := fileText(p, f); ok {
					t.Errorf("%s is rendered in split-ha", f)
				}
			}
			for _, pk := range p.Packages {
				if pk == "keepalived" {
					t.Error("keepalived is installed in split-ha")
				}
			}
			var ka, guard bool
			for _, sv := range p.Services {
				if sv.Name == "keepalived.service" {
					ka = true
					if sv.Enabled || sv.State == nil || *sv.State != "stopped" {
						t.Errorf("keepalived is not disabled and stopped: %+v", sv)
					}
				}
				if sv.Name == "dmz-ha-guard.service" {
					guard = sv.Enabled && sv.State != nil && *sv.State == "started"
				}
			}
			if !ka || !guard {
				t.Errorf("keepalived listed %v, the guard enabled and started %v", ka, guard)
			}
			set := splitFile(t, p, sharedwanGuardSetting)
			for _, want := range []string{`"mode": "split"`, `"role": "` + node + `"`, `"name": "a"`, `"name": "b"`, `"wan": "203.0.113.3/29"`} {
				if !strings.Contains(set, want) {
					t.Errorf("ha-guard.json lacks %s:\n%s", want, set)
				}
			}
			splitFile(t, p, sharedwanGuardUnit)
			splitFile(t, p, kaNotify)
			if vipGuarded(m) || kaGuarded(m) || !splitGuarded(m) {
				t.Error("a split node is guarded as a VIP pair")
			}
		})
	}
}

// R-SPLIT-11, R-ELECT-17. TestSplit_RSPLIT11_ElectorFramesOnTheHALinkAndTheLANsOnly: nft admits UDP 7946 from fe80::/10 on the HA link and each LAN
// zone, never on the WAN.
func TestSplit_RSPLIT11_ElectorFramesOnTheHALinkAndTheLANsOnly(t *testing.T) {
	_, p := renderSplit(t, "primary")
	nft := splitFile(t, p, "/etc/dmz/nftables.nft")
	for _, want := range []string{`iifname "ha0" ip6 saddr fe80::/10 ip6 daddr { fe80::/10, ff02::1 } udp dport 7946 accept`,
		`iifname "lan0" ip6 saddr fe80::/10 ip6 daddr fe80::/10 udp dport 7946 accept`} {
		if !strings.Contains(nft, want) {
			t.Errorf("no elector rule: %s", want)
		}
	}
	if strings.Contains(nft, `iifname "wan0" ip6 saddr fe80::/10 ip6 daddr fe80::/10 udp dport 7946`) {
		t.Error("the WAN admits elector frames (R-ELECT-17)")
	}
}

// R-SPLIT-4. TestSplit_RSPLIT4_NotifyRecordsTheSliceAndTheAggregate: the hook takes the slice, writes ha.slice.<name> and the aggregate ha.state, names the slice in the
// history, and does not commit or flush conntrackd state (R-SPLIT-7).
func TestSplit_RSPLIT4_NotifyRecordsTheSliceAndTheAggregate(t *testing.T) {
	_, p := renderSplit(t, "primary")
	s := splitFile(t, p, kaNotify)
	for _, want := range []string{`SLICE="${1:-}"`, `STATE="${2:-}"`, "SF=/run/dmz/ha.slice.$SLICE", `"slice":"%s"`, "AGG=MASTER", "/run/dmz/ha.state", "$CT -B", "$CT -n"} {
		if !strings.Contains(s, want) {
			t.Errorf("notify.sh lacks %q", want)
		}
	}
	for _, not := range []string{"$CT -f", "$CT -c", "$CT -R", "$CT -t"} {
		if strings.Contains(s, not) {
			t.Errorf("notify.sh has %q: a split-ha node's table holds the peer's flows and must keep them", not)
		}
	}
}

// R-SPLIT-3. TestSplit_RSPLIT3_KeaHandsEachSlicesClientsItsVIP: a pool per slice range with its slice's router, DNS server; a reservation of the second slice carries
// the second slice's router; one of the first slice carries none (the subnet's own router is the first slice's VIP).
func TestSplit_RSPLIT3_KeaHandsEachSlicesClientsItsVIP(t *testing.T) {
	for _, node := range []string{"primary", "secondary"} {
		t.Run(node, func(t *testing.T) {
			_, p := renderSplit(t, node)
			var c struct {
				Dhcp4 struct {
					Subnet4 []struct {
						Pools []struct {
							Pool       string
							OptionData []struct{ Name, Data string } `json:"option-data"`
						}
						OptionData   []struct{ Name, Data string } `json:"option-data"`
						Reservations []struct {
							IP         string                        `json:"ip-address"`
							OptionData []struct{ Name, Data string } `json:"option-data"`
						}
					}
				}
			}
			if err := json.Unmarshal([]byte(splitFile(t, p, keaConf)), &c); err != nil {
				t.Fatal(err)
			}
			sn := c.Dhcp4.Subnet4[0]
			router := func(o []struct{ Name, Data string }) string {
				for _, x := range o {
					if x.Name == "routers" {
						return x.Data
					}
				}
				return ""
			}
			if got := router(sn.OptionData); got != "10.30.0.2" {
				t.Errorf("subnet router %q, want the first slice's VIP 10.30.0.2", got)
			}
			if len(sn.Pools) != 2 {
				t.Fatalf("pools %+v, want one per slice", sn.Pools)
			}
			for i, want := range []struct{ pool, router string }{{"10.30.0.100 - 10.30.0.149", "10.30.0.2"}, {"10.30.0.150 - 10.30.0.199", "10.30.0.3"}} {
				if sn.Pools[i].Pool != want.pool || router(sn.Pools[i].OptionData) != want.router {
					t.Errorf("pool %d = %s via %s, want %s via %s", i, sn.Pools[i].Pool, router(sn.Pools[i].OptionData), want.pool, want.router)
				}
			}
			for _, r := range sn.Reservations {
				want := map[string]string{"10.30.0.20": "", "10.30.0.21": "10.30.0.3"}[r.IP]
				if got := router(r.OptionData); got != want {
					t.Errorf("reservation %s router %q, want %q", r.IP, got, want)
				}
			}
		})
	}
}

// R-SPLIT-6. TestSplit_RSPLIT6_SnatPerSliceBeforeTheGenericRule: each slice's clients are source-NATed to the slice's WAN VIP, before the generic rule; both nodes carry
// both rules, so the survivor keeps the source address of the slice it took over. The port-forward and destination matches know every WAN VIP.
func TestSplit_RSPLIT6_SnatPerSliceBeforeTheGenericRule(t *testing.T) {
	for _, node := range []string{"primary", "secondary"} {
		t.Run(node, func(t *testing.T) {
			_, p := renderSplit(t, node)
			nft := splitFile(t, p, "/etc/dmz/nftables.nft")
			ra := `oifname "wan0" ip saddr { 10.30.0.100-10.30.0.149, 10.30.0.20 } counter snat ip to 203.0.113.3`
			rb := `oifname "wan0" ip saddr { 10.30.0.150-10.30.0.199, 10.30.0.21 } counter snat ip to 203.0.113.4`
			generic := `oifname "wan0" ip saddr @lan_nets counter snat ip to 203.0.113.3`
			ia, ib, ig := strings.Index(nft, ra), strings.Index(nft, rb), strings.Index(nft, generic)
			if ia < 0 || ib < 0 || ig < 0 || !(ia < ib && ib < ig) {
				t.Errorf("want slice a's rule, slice b's rule, then the generic rule (positions %d %d %d) in:\n%s", ia, ib, ig, nft)
			}
		})
	}
}

// R-SPLIT-7. TestSplit_RSPLIT7_ConntrackdIgnoresEverySlicesVIPs: the sync neither replicates traffic to a VIP nor to a node's own address, whichever slice owns it.
func TestSplit_RSPLIT7_ConntrackdIgnoresEverySlicesVIPs(t *testing.T) {
	_, p := renderSplit(t, "primary")
	ct := splitFile(t, p, ctConf)
	for _, a := range []string{"10.30.0.2", "10.30.0.3", "203.0.113.3", "203.0.113.4"} {
		if !strings.Contains(ct, "IPv4_address "+a+"\n") {
			t.Errorf("conntrackd.conf does not ignore %s", a)
		}
	}
	// R-SPLIT-12: there is no node address on a live interface, so the network the document names is not ignored as if it were one
	for _, a := range []string{"10.30.0.0", "203.0.113.0"} {
		if strings.Contains(ct, "IPv4_address "+a+"\n") {
			t.Errorf("conntrackd.conf ignores the network address %s as a node address", a)
		}
	}
	if !strings.Contains(ct, "DisableExternalCache on") {
		t.Error("the peer's flows must go straight into the kernel table (no external cache)")
	}
}

// R-SPLIT-1. TestSplit_RSPLIT1_OtherModesUnchanged: a pair without ha.mode renders no slice (the existing goldens prove the bytes).
func TestSplit_RSPLIT1_OtherModesUnchanged(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-ha-vpn.yml"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	if m.Ha.IsSplit() || strings.Contains(kaConfText(m), "DMZ_") {
		t.Error("an active-standby pair renders split-ha instances")
	}
}

// R-SPLIT-12 (Q-HA-49, Q-HA-58). TestNetwork_RSPLIT12_NoNodeIPv4OnLiveInterfaces: on a split-ha node networkd puts no IPv4 address on the LAN or the WAN (every IPv4
// address there is a slice VIP, which the elector adds); the LAN and the HA link carry the node's fixed link-local (fe80::1 primary, fe80::2 secondary) and no
// generated one; the WAN's default route is on-link through the gateway, so the kernel takes the held WAN VIP as its source, and the WAN counts as online with carrier.
func TestNetwork_RSPLIT12_NoNodeIPv4OnLiveInterfaces(t *testing.T) {
	for _, tc := range []struct{ node, ll string }{{"primary", "fe80::1/64"}, {"secondary", "fe80::2/64"}} {
		t.Run(tc.node, func(t *testing.T) {
			_, p := renderSplit(t, tc.node)
			lan := splitFile(t, p, "/etc/systemd/network/10-dmz-lan.network")
			wan := splitFile(t, p, "/etc/systemd/network/10-dmz-wan.network")
			ha := splitFile(t, p, "/etc/systemd/network/10-dmz-ha.network")
			for name, text := range map[string]string{"lan": lan, "wan": wan} {
				for _, l := range strings.Split(text, "\n") {
					if strings.HasPrefix(l, "Address=") && !strings.HasPrefix(l, "Address=fe80:") {
						t.Errorf("%s: %q: a live interface has no node IPv4 address", name, l)
					}
				}
			}
			for name, text := range map[string]string{"lan": lan, "ha": ha} {
				if !strings.Contains(text, "Address="+tc.ll+"\n") || !strings.Contains(text, "IPv6LinkLocalAddressGenerationMode=none\n") {
					t.Errorf("%s: want the fixed link-local %s and no generated one:\n%s", name, tc.ll, text)
				}
			}
			if !strings.Contains(lan, "LinkLocalAddressing=ipv6\n") {
				t.Errorf("lan: IPv6 link-local must be on:\n%s", lan)
			}
			if !strings.Contains(wan, "[Route]\nGateway=203.0.113.1\nGatewayOnLink=yes\n") || strings.Contains(wan, "RequiredForOnline=routable") {
				t.Errorf("wan: want an on-link default route and carrier as online:\n%s", wan)
			}
		})
	}
}

// TestKea_RSPLIT3_Report148_AcceptsARequestThatNamesAnySlice: Kea answers a REQUEST only when the server it names is an address the node holds or one set on a subnet,
// a shared network, the globals or a class the query is in, never one set on a pool or a reservation. The node that answers DHCP holds one slice in normal operation, so
// every slice's VIP needs a class that matches exactly the queries naming it.
func TestKea_RSPLIT3_Report148_AcceptsARequestThatNamesAnySlice(t *testing.T) {
	for _, node := range []string{"primary", "secondary"} {
		_, p := renderSplit(t, node)
		var conf struct {
			Dhcp4 struct {
				Classes []struct {
					Name, Test string
					Opts       []struct{ Name, Data string } `json:"option-data"`
				} `json:"client-classes"`
			}
		}
		if err := json.Unmarshal([]byte(splitFile(t, p, keaConf)), &conf); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, c := range conf.Dhcp4.Classes {
			if len(c.Opts) == 1 && c.Opts[0].Name == "dhcp-server-identifier" {
				got[c.Opts[0].Data] = c.Test
			}
		}
		for vip, test := range map[string]string{"10.30.0.2": "option[54].hex == 0x0a1e0002", "10.30.0.3": "option[54].hex == 0x0a1e0003"} {
			if got[vip] != test {
				t.Errorf("%s: a request that names %s is dropped: class test %q, want %q", node, vip, got[vip], test)
			}
		}
	}
}

// R-SPLIT-12. TestKea_RSPLIT12_ServerIDPerSliceAndRetriesWithoutEnd: with no node address on the LAN, each slice's pool and reservations name the slice's VIP as
// server identifier (option 54), so a client's renewal goes to the node that carries its slice; and Kea retries opening its socket without end, so a node that starts
// holding no VIP serves once it takes a slice. A pair without a mode keeps 20 retries and no option 54.
func TestKea_RSPLIT12_ServerIDPerSliceAndRetriesWithoutEnd(t *testing.T) {
	_, p := renderSplit(t, "primary")
	var conf struct {
		Dhcp4 struct {
			Interfaces struct {
				Retries int64 `json:"service-sockets-max-retries"`
			} `json:"interfaces-config"`
			Subnet4 []struct {
				Pools []struct {
					Pool string                        `json:"pool"`
					Opts []struct{ Name, Data string } `json:"option-data"`
				} `json:"pools"`
				Opts         []struct{ Name, Data string } `json:"option-data"`
				Reservations []struct {
					IP   string                        `json:"ip-address"`
					Opts []struct{ Name, Data string } `json:"option-data"`
				} `json:"reservations"`
			} `json:"subnet4"`
		}
	}
	if err := json.Unmarshal([]byte(splitFile(t, p, keaConf)), &conf); err != nil {
		t.Fatal(err)
	}
	if conf.Dhcp4.Interfaces.Retries != 4294967295 {
		t.Errorf("service-sockets-max-retries = %d, want 4294967295", conf.Dhcp4.Interfaces.Retries)
	}
	id := func(opts []struct{ Name, Data string }) string {
		for _, o := range opts {
			if o.Name == "dhcp-server-identifier" {
				return o.Data
			}
		}
		return ""
	}
	sub := conf.Dhcp4.Subnet4[0]
	want := map[string]string{"10.30.0.100 - 10.30.0.149": "10.30.0.2", "10.30.0.150 - 10.30.0.199": "10.30.0.3"}
	for _, pl := range sub.Pools {
		if got := id(pl.Opts); got != want[pl.Pool] {
			t.Errorf("pool %s: server identifier %q, want %q", pl.Pool, got, want[pl.Pool])
		}
	}
	if got := id(sub.Opts); got != "10.30.0.2" {
		t.Errorf("subnet: server identifier %q, want the first slice's VIP", got)
	}
	for _, r := range sub.Reservations {
		if len(r.Opts) > 0 && id(r.Opts) != "10.30.0.3" {
			t.Errorf("reservation %s of slice b: server identifier %q, want 10.30.0.3", r.IP, id(r.Opts))
		}
	}
	if keaSocketRetries(&model.Model{}) != 20 {
		t.Error("a node without split-ha keeps 20 retries")
	}
}
