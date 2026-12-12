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

// R-SPLIT-4, R-SPLIT-7. TestSplit_RSPLIT4_Golden: the split-ha files of both nodes are the golden bytes.
func TestSplit_RSPLIT4_Golden(t *testing.T) {
	files := []string{kaConf, kaNotify, kaDropin, keaConf, ctConf, "/etc/dmz/nftables.nft"}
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

// R-SPLIT-4. TestSplit_RSPLIT4_OneInstancePerSliceOppositePriorities: each node is MASTER-eligible first (priority 150) for its own slice and 100 for the peer's, every
// slice has its own VRID and carries all its VIPs on their devices, nothing preempts, and no sync group is needed.
func TestSplit_RSPLIT4_OneInstancePerSliceOppositePriorities(t *testing.T) {
	for _, tc := range []struct {
		node         string
		prioA, prioB string
	}{
		{"primary", "priority 150", "priority 100"},
		{"secondary", "priority 100", "priority 150"},
	} {
		t.Run(tc.node, func(t *testing.T) {
			_, p := renderSplit(t, tc.node)
			conf := splitFile(t, p, kaConf)
			a := between(conf, "vrrp_instance DMZ_A {", "\n}")
			b := between(conf, "vrrp_instance DMZ_B {", "\n}")
			for _, c := range []struct{ name, body string }{{"a", a}, {"b", b}} {
				if c.body == "" {
					t.Fatalf("instance of slice %s is missing:\n%s", c.name, conf)
				}
				for _, want := range []string{"state BACKUP", "nopreempt", "unicast_peer", "notify_master \"" + kaNotify + " " + c.name + " MASTER\""} {
					if !strings.Contains(c.body, want) {
						t.Errorf("slice %s lacks %q:\n%s", c.name, want, c.body)
					}
				}
			}
			for _, want := range []string{tc.prioA, "virtual_router_id 20", "10.30.0.2/24 dev lan0", "203.0.113.3/29 dev wan0"} {
				if !strings.Contains(a, want) {
					t.Errorf("slice a lacks %q:\n%s", want, a)
				}
			}
			for _, want := range []string{tc.prioB, "virtual_router_id 21", "10.30.0.3/24 dev lan0", "203.0.113.4/29 dev wan0"} {
				if !strings.Contains(b, want) {
					t.Errorf("slice b lacks %q:\n%s", want, b)
				}
			}
			for _, not := range []string{"vrrp_sync_group", "dmz_hold", "preempt_delay"} {
				if strings.Contains(conf, not) {
					t.Errorf("keepalived.conf has %q", not)
				}
			}
			if strings.Contains(a, "10.30.0.3/24") || strings.Contains(b, "10.30.0.2/24") {
				t.Error("a slice carries another slice's VIP")
			}
		})
	}
}

// R-SPLIT-5. TestSplit_RSPLIT5_PreemptIsAutomaticFailbackAfterAHoldDown: ha.preempt true replaces nopreempt by a hold-down.
func TestSplit_RSPLIT5_PreemptIsAutomaticFailbackAfterAHoldDown(t *testing.T) {
	m, _ := renderSplit(t, "primary")
	m.Ha.Preempt = true
	conf := kaConfText(m)
	if strings.Contains(conf, "nopreempt") || strings.Count(conf, "preempt_delay 300") != 2 {
		t.Errorf("want a hold-down on both slices and no nopreempt:\n%s", conf)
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

// R-SPLIT-4. TestSplit_RSPLIT4_NoGuardInSplit: the guard and its hold file are not part of a split-ha node.
func TestSplit_RSPLIT4_NoGuardInSplit(t *testing.T) {
	m, p := renderSplit(t, "primary")
	if vipGuarded(m) || kaGuarded(m) {
		t.Error("the guard must not run in split-ha")
	}
	if _, ok := fileText(p, "/etc/dmz/ha-guard.json"); ok {
		t.Error("ha-guard.json is rendered in split-ha")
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

func between(s, from, to string) string {
	i := strings.Index(s, from)
	if i < 0 {
		return ""
	}
	s = s[i:]
	if j := strings.Index(s, to); j >= 0 {
		return s[:j]
	}
	return s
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
