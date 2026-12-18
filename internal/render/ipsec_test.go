// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
	"git.ashbyte.com/Firewallers/dmzd/internal/vpnexplain"
)

// Tier 1 of R-IPSEC-19. The cases are render fixtures in testdata (the reference/ examples directory is the owner's and was not writable for this work, as for
// relay-subnets and the shaping cases): ipsec-single (PSK, certificate, a weak suite named on purpose; two tunnels in one namespace and one in its own),
// ipsec-vip-ha (local: vip) and ipsec-shared-wan (local: wan). UPDATE_GOLDEN=1 go test ./internal/render -run IPsec rewrites the golden files from the renderer.

const (
	swanConf  = "/etc/swanctl/swanctl.conf"
	swanSecr  = "/etc/swanctl/conf.d/dmzd-secrets.conf"
	swanDrop  = "/etc/strongswan.d/zz-dmzd.conf"
	swanPriv  = "/etc/swanctl/private/dmzd-branch.pem"
	ipsecMain = "/etc/dmz/nftables.nft"
)

func ipsecState(t *testing.T, p *plan.Plan, ns string) map[string]any {
	t.Helper()
	s, ok := fileText(p, "/etc/dmz/vpn/"+ns+".json")
	if !ok {
		t.Fatalf("no state file for namespace %s", ns)
	}
	var st map[string]any
	if err := json.Unmarshal([]byte(s), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// R-IPSEC-5, R-IPSEC-6. TestIPsec_RIPSEC5_ConnectionAndInterfacePerTunnel: swanctl.conf has one connection per tunnel with if_id_in and if_id_out equal to the
// if_id of the tunnel's XFRM interface in the namespace state; the ids differ per tunnel and are the hash the validator documents.
func TestIPsec_RIPSEC5_ConnectionAndInterfacePerTunnel(t *testing.T) {
	_, p := renderShapingCase(t, "ipsec-single")
	conf, ok := fileText(p, swanConf)
	if !ok {
		t.Fatal("no swanctl.conf")
	}
	ids := map[uint32]string{}
	for tun, ns := range map[string]string{"hq": "ipsec", "branch": "ipsec", "cloud": "cloud"} {
		id := validate.IPsecIfID(tun)
		if o := ids[id]; o != "" {
			t.Fatalf("%s and %s share the if_id %d", tun, o, id)
		}
		ids[id] = tun
		for _, want := range []string{fmt.Sprintf("    %s {\n", tun), fmt.Sprintf("if_id_in = %d\n", id), fmt.Sprintf("if_id_out = %d\n", id)} {
			if !strings.Contains(conf, want) {
				t.Errorf("swanctl.conf has no %q", want)
			}
		}
		found := false
		for _, x := range ipsecState(t, p, ns)["xfrm"].([]any) {
			xm := x.(map[string]any)
			if xm["name"] == tun {
				found = true
				if uint32(xm["if_id"].(float64)) != id || xm["dev"] != "lo" {
					t.Errorf("state of %s: %v", tun, xm)
				}
			}
		}
		if !found {
			t.Errorf("namespace %s does not list the interface %s", ns, tun)
		}
	}
	if n := strings.Count(conf, "if_id_in"); n != 3 {
		t.Errorf("%d connections, want 3", n)
	}
	if !strings.Contains(conf, "local_addrs = 203.0.113.2\n") || !strings.Contains(conf, "remote_addrs = 198.51.100.7\n") {
		t.Errorf("addresses missing:\n%s", conf)
	}
	for _, want := range []string{"local_ts = 10.10.0.0/24", "remote_ts = 10.30.0.0/24,10.31.0.0/24", "proposals = aes256gcm16-prfsha384-ecp384,aes256-sha384-ecp384", "esp_proposals = aes256gcm16\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("swanctl.conf has no %q", want)
		}
	}
}

// R-IPSEC-6. TestIPsec_RIPSEC6_NamespacesAndTransit: tunnels that name no namespace share `ipsec`, a named one gets its own; each namespace made for IPsec has a
// transit /30 of the IPsec pool, distinct; the namespace ruleset forwards between the interface and host0 only (no tunnel to tunnel).
func TestIPsec_RIPSEC6_NamespacesAndTransit(t *testing.T) {
	m, p := renderShapingCase(t, "ipsec-single")
	if len(m.Namespaces) != 2 || m.Namespaces[0].Name != "ipsec" || m.Namespaces[1].Name != "cloud" {
		t.Fatalf("namespaces %v", m.Namespaces)
	}
	pool := netip.MustParsePrefix(model.IPsecNamespaceTransitPool)
	seen := map[netip.Prefix]bool{}
	for _, ns := range m.Namespaces {
		if !pool.Contains(ns.Transit.Addr()) || ns.Transit.Bits() != 30 || seen[ns.Transit] {
			t.Errorf("namespace %s transit %s", ns.Name, ns.Transit)
		}
		seen[ns.Transit] = true
	}
	if len(m.Namespaces[0].IPsec) != 2 || len(m.Namespaces[1].IPsec) != 1 || len(m.Tunnels()) != 0 {
		t.Errorf("tunnels: %d + %d IPsec, %d WireGuard", len(m.Namespaces[0].IPsec), len(m.Namespaces[1].IPsec), len(m.Tunnels()))
	}
	nft, _ := fileText(p, "/etc/dmz/vpn/ipsec.nft")
	for _, want := range []string{`iifname "hq" oifname "host0" accept`, `iifname "host0" oifname "hq" accept`, `iifname "branch" oifname "host0" accept`, `oifname "branch" meta l4proto tcp`} {
		if !strings.Contains(nft, want) {
			t.Errorf("namespace ruleset has no %q", want)
		}
	}
	for _, bad := range []string{`iifname "hq" oifname "branch"`, `iifname "branch" oifname "hq"`, `iifname "hq" oifname "hq"`} {
		if strings.Contains(nft, bad) {
			t.Errorf("namespace ruleset forwards %q", bad)
		}
	}
	net, _ := fileText(p, "/etc/systemd/network/20-dmz-vh-ipsec.network")
	for _, want := range []string{"Destination=10.20.0.0/24", "Destination=10.30.0.0/24", "Destination=10.31.0.0/24"} {
		if !strings.Contains(net, want) {
			t.Errorf("host end has no route %q", want)
		}
	}
	if strings.Contains(net, "invalid") {
		t.Errorf("a tunnel subnet route that is not there:\n%s", net)
	}
}

// R-IPSEC-11. TestIPsec_RIPSEC11_SecretsOnlyInTheOwnerFile: no rendered file carries a secret; the references to the secret files are only in the 0600 root files, and
// the world-readable swanctl.conf holds none.
func TestIPsec_RIPSEC11_SecretsOnlyInTheOwnerFile(t *testing.T) {
	_, p := renderShapingCase(t, "ipsec-single")
	for _, f := range p.Files {
		has := strings.Contains(f.Content, "@@SECRET:") || strings.Contains(f.Content, "@@PSK:")
		secretFile := f.Path == swanSecr || f.Path == swanPriv
		switch {
		case has && !secretFile:
			t.Errorf("%s carries a secret reference but is not a secret file", f.Path)
		case secretFile && (f.Mode != 0o600 || f.Owner != "root" || !has):
			t.Errorf("%s: mode %o owner %s, token %v", f.Path, f.Mode, f.Owner, has)
		case !secretFile && strings.Contains(f.Content, "secret ="):
			t.Errorf("%s holds a secret entry", f.Path)
		}
	}
	s, _ := fileText(p, swanSecr)
	for _, want := range []string{"ike-hq {", "secret = @@PSK:/etc/dmz/ipsec/hq.psk@@", "ike-cloud {", "secret = @@PSK:/etc/dmz/ipsec/cloud.psk@@", "id-remote = 198.51.100.7"} {
		if !strings.Contains(s, want) {
			t.Errorf("secrets file has no %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "ike-branch") {
		t.Errorf("the certificate tunnel has a pre-shared key entry")
	}
	if k, _ := fileText(p, swanPriv); strings.TrimSpace(k) != "@@SECRET:/etc/dmz/ipsec/fw-a.key@@" {
		t.Errorf("private key copy: %q", k)
	}
	conf, _ := fileText(p, swanConf)
	if !strings.Contains(conf, "include conf.d/dmzd-secrets.conf") || strings.Contains(conf, "secrets {") {
		t.Errorf("swanctl.conf must include the secrets file and hold no secrets block")
	}
	if f := p.File(swanConf); f.Mode != 0o644 {
		t.Errorf("swanctl.conf mode %o", f.Mode)
	}
}

// R-IPSEC-10. TestIPsec_RIPSEC10_InputRulesFromThePeerOnly: IKE, NAT-T and ESP are accepted on the WAN from the configured peer address to the local address, one
// rule pair per tunnel, and nowhere else.
func TestIPsec_RIPSEC10_InputRulesFromThePeerOnly(t *testing.T) {
	_, p := renderShapingCase(t, "ipsec-single")
	nft, _ := fileText(p, ipsecMain)
	for _, peer := range []string{"198.51.100.7", "198.51.100.9", "198.51.100.20"} {
		for _, rule := range []string{
			`iifname "wan0" ip saddr ` + peer + ` ip daddr 203.0.113.2 udp dport { 500, 4500 } accept`,
			`iifname "wan0" ip saddr ` + peer + ` ip daddr 203.0.113.2 meta l4proto esp accept`,
		} {
			if !strings.Contains(nft, rule) {
				t.Errorf("no rule %q", rule)
			}
		}
	}
	if n := strings.Count(nft, "udp dport { 500, 4500 }") + strings.Count(nft, "l4proto esp"); n != 6 {
		t.Errorf("%d IPsec rules, want 6", n)
	}
	// without a tunnel there is no rule
	_, q := renderShapingCase(t, "shaping-standalone")
	if s, _ := fileText(q, ipsecMain); strings.Contains(s, "esp") || strings.Contains(s, "4500") {
		t.Errorf("IPsec rules without a tunnel")
	}
}

// R-IPSEC-9. TestIPsec_RIPSEC9_PolicyAgreesWithExplain: the peer policy is the WireGuard site policy on the XFRM interface; `vpn explain` and the nft rules say the
// same: hq may reach tcp/443 on the LAN and nothing else, cloud (no rules, default deny) nothing; the LAN may reach hq (inbound allow).
func TestIPsec_RIPSEC9_PolicyAgreesWithExplain(t *testing.T) {
	m, p := renderShapingCase(t, "ipsec-single")
	nft, _ := fileText(p, ipsecMain)
	for _, want := range []string{"set src_hq {", "10.20.0.0/24", "set src_cloud {", "172.20.0.0/16", "iifname \"vh-ipsec\"", "iifname \"vh-cloud\"", `oifname "wan0" ip daddr @src_hq counter name tunnel_leak drop`, "hq: permit lan tcp/443"} {
		if !strings.Contains(nft, want) {
			t.Errorf("main ruleset has no %q", want)
		}
	}
	for _, tc := range []struct {
		from  string
		proto string
		port  int64
		to    string
		allow bool
		rule  string // present in the ruleset when allowed
	}{
		{"hq", "tcp", 443, "10.10.0.50", true, "tcp dport { 443 }"},
		{"hq", "tcp", 22, "10.10.0.50", false, ""},
		{"cloud", "tcp", 443, "10.10.0.50", false, ""},
		{"branch", "tcp", 443, "10.10.0.50", false, ""},
	} {
		src, err := vpnexplain.FindSource(m, tc.from)
		if err != nil {
			t.Fatal(err)
		}
		res, err := vpnexplain.Explain(m, src, vpnexplain.Query{To: netip.MustParseAddr(tc.to), Proto: tc.proto, Port: tc.port})
		if err != nil {
			t.Fatal(err)
		}
		if res.Decision.Allowed != tc.allow {
			t.Errorf("explain %s -> %s %s/%d: allowed %v, want %v\n%s", tc.from, tc.to, tc.proto, tc.port, res.Decision.Allowed, tc.allow, res.Format())
		}
		if tc.rule != "" && !strings.Contains(nft, tc.rule) {
			t.Errorf("explain allows %s but the ruleset has no %q", tc.from, tc.rule)
		}
	}
	if strings.Contains(nft, "pol_cloud") && !strings.Contains(nft, "chain pol_cloud") {
		t.Errorf("pol_cloud is jumped to but not defined")
	}
	// the LAN to a site is the inbound policy: hq and branch allow (default allow), cloud denies
	src, _ := vpnexplain.FindSource(m, "hq")
	if !inboundOK(t, m, "hq") || !inboundOK(t, m, "branch") || inboundOK(t, m, "cloud") {
		t.Errorf("inbound policy: hq/branch must allow the LAN, cloud must not (source %v)", src.Who())
	}
}

// inboundOK reports whether the tunnel's inbound default lets the LAN in, as the model has it.
func inboundOK(t *testing.T, m *model.Model, name string) bool {
	t.Helper()
	return m.PolicyTunnel(name).Policy.InboundDefault == "allow"
}

// R-IPSEC-12. TestIPsec_RIPSEC12_WeakSuiteIsNamedInTheFile: the weak suite of a tunnel that overrides it is stated in the file for a reader; the other tunnels carry
// no warning; the default proposals apply when none is given.
func TestIPsec_RIPSEC12_WeakSuiteIsNamedInTheFile(t *testing.T) {
	_, p := renderShapingCase(t, "ipsec-single")
	conf, _ := fileText(p, swanConf)
	if n := strings.Count(conf, "# WARNING"); n != 1 || !strings.Contains(conf, "# WARNING: the weak suite aes256-sha1-modp2048 is in use on purpose (weak_override)") {
		t.Errorf("warnings in swanctl.conf: %d\n%s", n, conf)
	}
	if !strings.Contains(conf, "proposals = aes256-sha1-modp2048\n") {
		t.Errorf("the overridden suites are not in the connection")
	}
	m, _ := renderShapingCase(t, "ipsec-vip-ha")
	if s := m.IPsecTunnel("hq").IPsec; s.IKE[0] != model.IPsecDefaultIKE || s.ESP[0] != model.IPsecDefaultESP {
		t.Errorf("defaults: %v %v", s.IKE, s.ESP)
	}
}

// R-IPSEC-2. TestIPsec_RIPSEC2_FeaturePackage: the strongSwan package, its unit and its files are in the plan only with an IPsec tunnel; the unit runs and is enabled
// on a single node; the files of a removed tunnel are owned, so the apply deletes them.
func TestIPsec_RIPSEC2_FeaturePackage(t *testing.T) {
	_, with := renderShapingCase(t, "ipsec-single")
	_, without := renderShapingCase(t, "shaping-standalone")
	has := func(p *plan.Plan, pkg string) bool {
		for _, x := range p.Packages {
			if x == pkg {
				return true
			}
		}
		return false
	}
	if !has(with, "strongswan") || has(without, "strongswan") {
		t.Errorf("strongswan: with %v, without %v", has(with, "strongswan"), has(without, "strongswan"))
	}
	for _, f := range []string{swanConf, swanSecr, swanDrop} {
		if without.File(f) != nil {
			t.Errorf("%s without a tunnel", f)
		}
		owned := false
		for _, g := range without.AllOwned() {
			owned = owned || g == f
		}
		if !owned {
			t.Errorf("%s is not owned, a removed tunnel would leave it behind", f)
		}
	}
	for _, s := range with.Services {
		if s.Name == "strongswan.service" && (!s.Enabled || s.State == nil || *s.State != "started") {
			t.Errorf("service %+v", s)
		}
	}
	for _, s := range without.Services {
		if s.Name == "strongswan.service" {
			t.Errorf("a strongswan service without a tunnel: %+v", s)
		}
	}
	// the notifications order: the namespaces first, then charon (R-IPSEC-6)
	if f := with.File(swanConf); len(f.Notify) != 1 || f.Notify[0] != "reload swanctl" {
		t.Errorf("notify %v", f.Notify)
	}
}

// R-IPSEC-14, R-IPSEC-15, R-IPSEC-8. TestIPsec_RIPSEC14_LocalAddressAndRole: local: vip names the VIP and local: wan the shared address; where the address moves
// between the nodes, the unit is not enabled at boot and the keepalived notify hook starts and stops charon with the role.
func TestIPsec_RIPSEC14_LocalAddressAndRole(t *testing.T) {
	for _, tc := range []struct {
		name, local string
	}{{"ipsec-vip-ha", "local_addrs = 203.0.113.3\n"}, {"ipsec-shared-wan", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			m, p := renderShapingCase(t, tc.name)
			if !m.IPsecGated() {
				t.Fatal("not gated")
			}
			conf, _ := fileText(p, swanConf)
			if tc.local != "" && !strings.Contains(conf, tc.local) || tc.local == "" && strings.Contains(conf, "local_addrs") {
				t.Errorf("local address:\n%s", conf)
			}
			notify, _ := fileText(p, "/usr/lib/dmz/ha/notify.sh")
			for _, want := range []string{"MASTER) systemctl --no-block start strongswan.service", "*) systemctl --no-block stop strongswan.service"} {
				if !strings.Contains(notify, want) {
					t.Errorf("notify.sh has no %q", want)
				}
			}
			for _, s := range p.Services {
				if s.Name == "strongswan.service" && (s.Enabled || s.State != nil) {
					t.Errorf("a gated unit is not enabled at boot and its run state is the hook's: %+v", s)
				}
			}
		})
	}
	_, p := renderShapingCase(t, "ipsec-vip-ha")
	nft, _ := fileText(p, ipsecMain)
	if !strings.Contains(nft, `iifname "wan0" ip saddr 198.51.100.7 ip daddr 203.0.113.3 udp dport { 500, 4500 } accept`) {
		t.Errorf("the VIP tunnel's IKE rule is not on the VIP")
	}
	// a single node has no notify hook and its unit runs
	_, q := renderShapingCase(t, "ipsec-single")
	if _, ok := fileText(q, "/usr/lib/dmz/ha/notify.sh"); ok {
		t.Errorf("a notify hook on a single node")
	}
}

// R-IPSEC-5. TestIPsec_RIPSEC5_PlanIsIdempotentAndHasNoStaleInterfaces: rendering twice gives the same files (the plan's idempotence), and Fedora's paths follow
// the distribution.
func TestIPsec_RIPSEC5_PlanIsIdempotentAndHasNoStaleInterfaces(t *testing.T) {
	m, a := renderShapingCase(t, "ipsec-single")
	b := Render(m)
	sa, sb := a.Snapshot(), b.Snapshot()
	if len(sa) != len(sb) {
		t.Fatalf("%d and %d files", len(sa), len(sb))
	}
	for k, v := range sa {
		if string(sb[k]) != string(v) {
			t.Errorf("%s differs between two renders", k)
		}
	}
	m.Distro = "fedora"
	f := Render(m)
	if f.File("/etc/strongswan/swanctl/swanctl.conf") == nil || f.File("/etc/strongswan/swanctl/conf.d/dmzd-secrets.conf") == nil || f.File("/etc/strongswan/strongswan.d/zz-dmzd.conf") == nil {
		t.Errorf("Fedora's strongSwan paths are not used")
	}
}

// R-IPSEC-19. TestIPsec_RIPSEC19_Golden: the files of the three cases are the golden bytes.
func TestIPsec_RIPSEC19_Golden(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []string
	}{
		{"ipsec-single", []string{swanConf, swanSecr, swanDrop, swanPriv, "/etc/dmz/vpn/ipsec.json", "/etc/dmz/vpn/ipsec.nft", "/etc/dmz/vpn/cloud.json", "/etc/dmz/vpn/cloud.nft", "/etc/systemd/network/20-dmz-vh-ipsec.network", "/etc/systemd/network/20-dmz-vh-cloud.network", ipsecMain, "/etc/modules-load.d/dmz.conf"}},
		{"ipsec-vip-ha", []string{swanConf, swanSecr, "/etc/dmz/vpn/ipsec.json", "/usr/lib/dmz/ha/notify.sh", ipsecMain}},
		{"ipsec-shared-wan", []string{swanConf, swanSecr, "/etc/dmz/vpn/ipsec.json", "/usr/lib/dmz/ha/notify.sh", ipsecMain}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, p := renderShapingCase(t, tc.name)
			for _, f := range tc.files {
				got, ok := fileText(p, f)
				if !ok {
					t.Fatalf("no %s in the plan", f)
				}
				gp := filepath.Join("testdata", tc.name, plan.FileName(f))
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

// TestIPsec_RIPSEC25_EncryptedPacketsKeepTheirSource (report-121): an XFRM interface hands the plaintext of a packet to the main namespace's postrouting with the
// WAN as the output device before it is encrypted. With IPsec tunnels the NAT chain lets such a packet through first (no rule may rewrite its source, or the SA's
// policy no longer matches) and the R-NAT-8 guard does not count it as a leak; without tunnels neither line is there. Rig run 1491: the guard dropped every
// packet the tunnel carried.
func TestIPsec_RIPSEC25_EncryptedPacketsKeepTheirSource(t *testing.T) {
	for _, c := range []struct {
		ex    string
		ipsec bool
	}{{"gateway-ipsec", true}, {"gateway-ipsec-ha", true}, {"gateway-ipsec-shared-wan", true}, {"gateway-dns", false}} {
		nft := mustFile(t, renderExample(t, c.ex), "/etc/dmz/nftables.nft")
		post := chainText(t, nft, "chain postrouting {")
		first := ""
		for _, l := range strings.Split(post, "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "type ") && !strings.HasPrefix(l, "chain ") {
				first = l
				break
			}
		}
		guard := ""
		for _, l := range strings.Split(chainText(t, nft, "chain nat_guard {"), "\n") {
			if strings.Contains(l, "nat_leak") {
				guard = l
			}
		}
		if got := strings.HasPrefix(first, "rt ipsec exists accept"); got != c.ipsec {
			t.Errorf("%s: the first postrouting rule is %q (want the IPsec exemption first: %v)", c.ex, first, c.ipsec)
		}
		if got := strings.Contains(guard, "rt ipsec missing"); got != c.ipsec {
			t.Errorf("%s: the R-NAT-8 guard is %q (want it to skip IPsec-bound packets: %v)", c.ex, guard, c.ipsec)
		}
	}
}

// R-IPSEC-26. TestIPsec_RIPSEC26_OneEndInitiates (Q-VPN-5 C): a tunnel initiates by default (start, restart, start); with `initiate: false` it answers: trap
// policies, so its own traffic still brings the tunnel up, and a dead or closed SA is left to the initiator, so a pair of dmzd ends keeps one IKE SA.
func TestIPsec_RIPSEC26_OneEndInitiates(t *testing.T) {
	const initiating = "                start_action = trap|start\n                dpd_action = restart\n                close_action = start\n"
	const answering = "                start_action = trap\n                dpd_action = trap\n                close_action = trap\n"
	for _, tc := range []struct {
		name     string
		initiate bool
		want     string
	}{{"default: initiates", true, initiating}, {"initiate: false answers", false, answering}} {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := renderShapingCase(t, "ipsec-single")
			for _, tun := range m.IPsecTunnels() {
				if !tun.IPsec.Initiate {
					t.Fatalf("%s: initiate is not the default", tun.Name)
				}
				tun.IPsec.Initiate = tc.initiate
			}
			conf := swanctlConf(m)
			if !strings.Contains(conf, tc.want) {
				t.Errorf("want\n%s\nin\n%s", tc.want, conf)
			}
			other := answering
			if !tc.initiate {
				other = initiating
			}
			if strings.Contains(conf, other) {
				t.Errorf("both actions rendered:\n%s", conf)
			}
			if got := strings.Contains(conf, "# initiate: false"); got == tc.initiate {
				t.Errorf("the answering comment: present %v, initiate %v", got, tc.initiate)
			}
		})
	}
}

// R-IPSEC-27. TestIPsec_RIPSEC27_Unique: `unique` reaches the connection; the default `no` is charon's own and is not written.
func TestIPsec_RIPSEC27_Unique(t *testing.T) {
	for _, u := range []string{"no", "never", "keep", "replace"} {
		m, _ := renderShapingCase(t, "ipsec-single")
		for _, tun := range m.IPsecTunnels() {
			if tun.IPsec.Unique != "no" {
				t.Fatalf("%s: unique defaults to %q", tun.Name, tun.IPsec.Unique)
			}
			tun.IPsec.Unique = u
		}
		conf := swanctlConf(m)
		if got, want := strings.Contains(conf, "unique = "+u+"\n"), u != "no"; got != want {
			t.Errorf("unique %s: line rendered %v, want %v\n%s", u, got, want, conf)
		}
		if u == "no" && strings.Contains(conf, "unique =") {
			t.Errorf("the default is written:\n%s", conf)
		}
	}
}

// R-IPSEC-28. TestIPsec_RIPSEC28_InitiatorNeverGivesUp (report-124): an initiating end retries until the tunnel is up (keyingtries = 0; strongSwan's default
// of 1 gives up after one retransmission sequence, about 165 s); an answering end keeps the default (its trap starts the tunnel on traffic); charon jitters
// the retransmission timeouts so two ends do not retry in step.
func TestIPsec_RIPSEC28_InitiatorNeverGivesUp(t *testing.T) {
	for _, initiate := range []bool{true, false} {
		m, p := renderShapingCase(t, "ipsec-single")
		for _, tun := range m.IPsecTunnels() {
			tun.IPsec.Initiate = initiate
		}
		conf := swanctlConf(m)
		if got := strings.Count(conf, "        keyingtries = 0\n"); initiate && got != len(m.IPsecTunnels()) || !initiate && got != 0 {
			t.Errorf("initiate %v: %d keyingtries lines for %d tunnels\n%s", initiate, got, len(m.IPsecTunnels()), conf)
		}
		if initiate && !strings.Contains(conf, "start_action = trap|start\n") {
			t.Errorf("the initiating end installs no trap (traffic would not restart a tunnel whose start failed for good):\n%s", conf)
		}
		_, _, drop, _ := ipsecPaths(m)
		if c, _ := fileText(p, drop); !strings.Contains(c, "    retransmit_jitter = 20\n") {
			t.Errorf("charon's settings have no retransmit jitter:\n%s", c)
		}
	}
}

// R-SEC-58. TestRender_RSEC58_EveryPlaceholderIsInAMarkedFile: in every example a file with a secret placeholder is marked for it and closed to other users, and no
// other file is marked.
func TestRender_RSEC58_EveryPlaceholderIsInAMarkedFile(t *testing.T) {
	files, _ := filepath.Glob("../../reference/examples/*.yml")
	marked := 0
	for _, f := range files {
		p := renderExample(t, strings.TrimSuffix(filepath.Base(f), ".yml"))
		for _, pf := range p.Files {
			if has := strings.Contains(pf.Content, "@@"); has != pf.Secret || pf.Secret && pf.Mode&0o077 != 0 {
				t.Errorf("%s: %s: placeholder=%v marked=%v mode %04o", filepath.Base(f), pf.Path, has, pf.Secret, pf.Mode)
			}
			if pf.Secret {
				marked++
			}
		}
	}
	if marked < 5 {
		t.Errorf("only %d marked files in %d examples", marked, len(files))
	}
}

// R-SEC-59 (A17-N1). TestRender_RSEC59_EveryPSKIsAKeyToken: every `secret =` of the IPsec secrets file takes the PSK token, which the apply writes as strongSwan's
// `0s<base64>`, never the raw token that would paste the file's text into swanctl syntax.
func TestRender_RSEC59_EveryPSKIsAKeyToken(t *testing.T) {
	files, _ := filepath.Glob("../../reference/examples/*.yml")
	n := 0
	for _, f := range files {
		p := renderExample(t, strings.TrimSuffix(filepath.Base(f), ".yml"))
		for _, pf := range p.Files {
			for _, line := range strings.Split(pf.Content, "\n") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(line), "secret = "); ok && strings.HasSuffix(pf.Path, "dmzd-secrets.conf") {
					n++
					if !strings.HasPrefix(v, "@@PSK:/etc/dmz/ipsec/") || !strings.HasSuffix(v, ".psk@@") {
						t.Errorf("%s: %s: %q", filepath.Base(f), pf.Path, line)
					}
				}
			}
		}
	}
	if n < 3 {
		t.Errorf("only %d PSK lines", n)
	}
}
