// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"encoding/json"
	"strings"
	"testing"
)

const netd = "/etc/systemd/network/"

// R-HE-1. TestHE_RHE1_NetdevAndNetwork: the sit device file has Independent=yes, Local= per R-HE-2, the server, the TTL and the MTU; the .network routes ::/0 via the server.
func TestHE_RHE1_NetdevAndNetwork(t *testing.T) {
	tests := []struct {
		example, local string
	}{
		{"gateway-6in4", "Local=any\n"},
		{"gateway-ha-6in4", "Local=203.0.113.3\n"},
	}
	for _, tc := range tests {
		t.Run(tc.example, func(t *testing.T) {
			p := renderExample(t, tc.example)
			nd := mustFile(t, p, netd+"05-dmz-tunnel-he-wan0.netdev")
			checkLines(t, "netdev", nd, []string{"[NetDev]\nName=he-wan0\nKind=sit\nMTUBytes=1480\n", "[Tunnel]\nMode=ip6ip\nIndependent=yes\n", tc.local, "Remote=216.66.22.2\n", "TTL=255\n"}, nil)
			if !strings.HasPrefix(nd, "# dmzd (6in4 tunnel ") {
				t.Errorf("first line: %q", strings.SplitN(nd, "\n", 2)[0])
			}
			checkLines(t, "network", mustFile(t, p, netd+"10-dmz-tunnel-he-wan0.network"),
				[]string{"[Match]\nName=he-wan0\n", "Address=2001:470:1f0e:abc::2/64\n", "LinkLocalAddressing=ipv6\n", "IPv6AcceptRA=no\n", "ConfigureWithoutCarrier=yes\n",
					"Destination=::/0\n", "Gateway=2001:470:1f0e:abc::1\n", "GatewayOnLink=yes\n", "RequiredForOnline=no\n"}, nil)
		})
	}
}

// R-HE-5. TestHE_RHE5_UpdateFilesAndUnits: with tunnel.update set the plan has he-update.json (no secrets, keys in order), the service and the timer; with HA the timer is not enabled by the apply.
func TestHE_RHE5_UpdateFilesAndUnits(t *testing.T) {
	p := renderExample(t, "gateway-6in4")
	j := mustFile(t, p, "/etc/dmz/he-update.json")
	var keys []string
	dec := json.NewDecoder(strings.NewReader(j))
	if _, err := dec.Token(); err != nil {
		t.Fatal(err)
	}
	for dec.More() {
		k, _ := dec.Token()
		keys = append(keys, k.(string))
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
	}
	if want := "tunnel_id,username,password_file,url,device,wan,server,follow_wan,state"; strings.Join(keys, ",") != want {
		t.Errorf("keys %v, want %s", keys, want)
	}
	checkLines(t, "he-update.json", j, []string{`"url": "https://ipv4.tunnelbroker.net/nic/update"`, `"follow_wan": true`, `"state": "/var/lib/dmz/he-update.json"`}, []string{"s3cr3t"})
	if f := p.File("/etc/dmz/he-update.json"); f == nil || f.Mode != 0o644 || f.Component != "network" {
		t.Errorf("he-update.json: %+v", f)
	}
	svc := mustFile(t, p, "/etc/systemd/system/dmz-he-update.service")
	checkLines(t, "service", svc, []string{"Type=oneshot\n", "ExecStart=/usr/bin/dmzctl ipv6 tunnel update --if-changed\n", "After=network-online.target systemd-networkd.service\n"}, nil)
	checkLines(t, "timer", mustFile(t, p, "/etc/systemd/system/dmz-he-update.timer"), []string{"OnBootSec=1min\n", "OnUnitActiveSec=5min\n", "AccuracySec=10s\n", "WantedBy=timers.target\n"}, nil)
	for _, path := range []string{"/etc/systemd/system/dmz-he-update.service", "/etc/systemd/system/dmz-he-update.timer"} {
		if f := p.File(path); f == nil || len(f.Notify) != 1 || f.Notify[0] != "daemon-reload" {
			t.Errorf("%s notify %+v", path, f)
		}
	}
	timer := func(ex string) (enabled, found bool, state *string) {
		for _, s := range renderExample(t, ex).Services {
			if s.Name == "dmz-he-update.timer" {
				return s.Enabled, true, s.State
			}
		}
		return
	}
	if en, ok, st := timer("gateway-6in4"); !ok || !en || st == nil || *st != "started" {
		t.Errorf("standalone: timer enabled=%v found=%v state=%v, want enabled and started", en, ok, st)
	}
	if en, ok, st := timer("gateway-ha-6in4"); !ok || en || (st != nil && *st == "started") {
		t.Errorf("HA: timer enabled=%v found=%v state=%v, want not enabled and not started (ipv6.sh starts it on MASTER)", en, ok, st)
	}
	mods := mustFile(t, p, "/etc/modules-load.d/dmz.conf")
	checkLines(t, "modules", mods, []string{"sit\n", "tunnel4\n"}, nil)
}

// R-LINK-1. TestLink_RLINK1_RenameFiles: a matched entry gets a .link file renaming it, matched by MAC when given; the first line carries the label.
func TestLink_RLINK1_RenameFiles(t *testing.T) {
	tests := []struct {
		example, file, want string
	}{
		{"gateway-standalone", "10-dmz-wan.link", "# dmzd (wan).\n[Match]\nMACAddress=aa:bb:cc:dd:ee:01\nType=!vlan bridge bond\n\n[Link]\nName=wan0\n"},
		{"gateway-standalone", "10-dmz-lan.link", "# dmzd (lan).\n[Match]\nMACAddress=aa:bb:cc:dd:ee:02\nType=!vlan bridge bond\n\n[Link]\nName=lan0\n"},
		{"gateway-ha-vpn", "10-dmz-ha.link", "[Match]\nMACAddress=aa:bb:cc:dd:ee:03\nType=!vlan bridge bond\n\n[Link]\nName=ha0\n"},
		{"gateway-vlan", "10-dmz-link-trunk0.link", "[Match]\nMACAddress=aa:bb:cc:dd:ee:02\nType=!vlan bridge bond\n\n[Link]\nName=trunk0\n"}, // a declared ethernet link
	}
	for _, tc := range tests {
		t.Run(tc.example+"/"+tc.file, func(t *testing.T) {
			got := mustFile(t, renderExample(t, tc.example), netd+tc.file)
			if !strings.Contains(got, tc.want) {
				t.Errorf("want %q in\n%s", tc.want, got)
			}
			if !strings.HasPrefix(got, "# dmzd (") {
				t.Errorf("first line %q", strings.SplitN(got, "\n", 2)[0])
			}
		})
	}
	// a LAN that rides a declared link has no .link of its own
	if _, ok := fileText(renderExample(t, "gateway-vlan"), netd+"10-dmz-lan.link"); ok {
		t.Error("gateway-vlan renders 10-dmz-lan.link although the NIC is named by its own link file")
	}
}

// R-LINK-1, report-134. TestLink_RLINK1_MacMatchExcludesVirtualChildren: a VLAN, a bridge or a bond carries its parent's (or first member's) MAC,
// so a .link that matches by MAC alone matched it too and udev tried to rename it to the NIC's name, failed ("File exists"), dropped the
// device's event and networkd left the VLAN unconfigured (rig run 1652, v10 on ens21). Every MAC match excludes those types.
func TestLink_RLINK1_MacMatchExcludesVirtualChildren(t *testing.T) {
	for _, tc := range []struct{ example, file string }{
		{"gateway-standalone", "10-dmz-wan.link"}, {"gateway-standalone", "10-dmz-lan.link"}, {"gateway-ha-vpn", "10-dmz-ha.link"},
		{"gateway-vlan", "10-dmz-link-trunk0.link"},
	} {
		t.Run(tc.example+"/"+tc.file, func(t *testing.T) {
			got := mustFile(t, renderExample(t, tc.example), netd+tc.file)
			if !strings.Contains(got, "\nMACAddress=") || !strings.Contains(got, "\nType=!vlan bridge bond\n") {
				t.Errorf("a MAC match without the virtual types excluded:\n%s", got)
			}
		})
	}
}

// R-LINK-6. TestLink_RLINK6_VirtualNetdevs: a declared vlan, bond or bridge renders 05-dmz-link-<name>.netdev with the kind and its parameters.
func TestLink_RLINK6_VirtualNetdevs(t *testing.T) {
	tests := []struct {
		example, name string
		want          []string
	}{
		{"gateway-vlan", "v20", []string{"# dmzd (link v20).\n[NetDev]\nName=v20\nKind=vlan\n", "[VLAN]\nId=20\n"}},
		{"gateway-bond-bridge", "bond0", []string{"Kind=bond\n", "[Bond]\nMode=802.3ad\n", "LACPTransmitRate=fast\n", "TransmitHashPolicy=layer3+4\n", "MIIMonitorSec=100ms\n"}},
		{"gateway-bond-bridge", "br0", []string{"Kind=bridge\n", "[Bridge]\nSTP=no\n", "VLANFiltering=yes\n"}},
	}
	for _, tc := range tests {
		t.Run(tc.example+"/"+tc.name, func(t *testing.T) {
			checkLines(t, tc.name, mustFile(t, renderExample(t, tc.example), netd+"05-dmz-link-"+tc.name+".netdev"), tc.want, nil)
		})
	}
	// bonds, bridges and VLANs get no .link file: networkd creates them
	p := renderExample(t, "gateway-bond-bridge")
	for _, n := range []string{"bond0", "br0", "v20"} {
		if _, ok := fileText(p, netd+"10-dmz-link-"+n+".link"); ok {
			t.Errorf("%s has a .link file", n)
		}
	}
}

// R-NAT-1. TestNAT_RNAT1_PortForwardDestination: a port forward renders in chain prerouting with ip daddr of the wan_ip alone, else of the WAN address set (address then secondary), else nothing on a DHCP WAN.
func TestNAT_RNAT1_PortForwardDestination(t *testing.T) {
	fwd := "port_forwards:\n    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443}"
	tests := []struct {
		name   string
		edits  [][2]string
		want   string
		absent string
	}{
		{"wan address set", nil, `iifname "wan0" ip daddr { 203.0.113.2 } tcp dport 443 counter dnat ip to 10.10.0.10:443 comment "port forward tcp/443"`, ""},
		{"secondary joins the set", [][2]string{{"  gateway: 203.0.113.1\n", "  gateway: 203.0.113.1\n  secondary: [203.0.113.3/29]\n"}},
			`iifname "wan0" ip daddr { 203.0.113.2, 203.0.113.3 } tcp dport 443 counter dnat ip to 10.10.0.10:443`, ""},
		{"wan_ip alone", [][2]string{{"  gateway: 203.0.113.1\n", "  gateway: 203.0.113.1\n  secondary: [203.0.113.3/29]\n"}, {fwd, "port_forwards:\n    - {proto: tcp, port: 443, to: 10.10.0.10, to_port: 443, wan_ip: 203.0.113.3}"}},
			`iifname "wan0" ip daddr 203.0.113.3 tcp dport 443 counter dnat ip to 10.10.0.10:443 comment "port forward tcp/443 on 203.0.113.3"`, "ip daddr {"},
		{"dhcp wan has no daddr", [][2]string{{"  address: 203.0.113.2/29\n  gateway: 203.0.113.1\n", "  address: dhcp\n"}},
			`iifname "wan0" tcp dport 443 counter dnat ip to 10.10.0.10:443`, "ip daddr {"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			nft := mustFile(t, renderMut(t, "gateway-standalone", tc.edits...), nftPath)
			pre := nft[strings.Index(nft, "chain prerouting {\n        type nat"):]
			pre = pre[:strings.Index(pre, "\n    }")]
			if !strings.Contains(pre, tc.want) {
				t.Errorf("want %q in\n%s", tc.want, pre)
			}
			if tc.absent != "" && strings.Contains(pre, tc.absent) {
				t.Errorf("unexpected %q in\n%s", tc.absent, pre)
			}
		})
	}
	// no port forward, no prerouting nat chain
	if nft := mustFile(t, renderExample(t, "gateway-multi-lan"), nftPath); strings.Contains(nft, "type nat hook prerouting") {
		t.Error("a prerouting nat chain without port forwards")
	}
}

// TestHE_RHE5_Report119_UpdateSkippedWithoutItsSecret: the update job runs only when its password file exists. A password left for later is a
// warning (R-APPLY-63); without the condition the job failed at every boot and the doctor raised the critical AL-BOOT-4 (rig-sa run 1468).
func TestHE_RHE5_Report119_UpdateSkippedWithoutItsSecret(t *testing.T) {
	for _, ex := range []string{"gateway-6in4", "gateway-ha-6in4"} {
		svc := mustFile(t, renderExample(t, ex), "/etc/systemd/system/dmz-he-update.service")
		unit := svc[strings.Index(svc, "[Unit]"):strings.Index(svc, "[Service]")]
		if !strings.Contains(unit, "\nConditionPathExists=/etc/dmz/he/update.secret\n") {
			t.Errorf("%s: the [Unit] section does not condition the job on its password file:\n%s", ex, unit)
		}
	}
}

// R-LINK-3, Q-LINK-4 C. TestLink_RLINK3_MTUInNetwork: the .network that configures a declared link with mtu ends its [Link] with MTUBytes=, so
// networkd sets the MTU at the apply's reconfigure (the .link or .netdev line acts only when udev or networkd creates the device: report-138); a
// bond or bridge member's .network has none (the member takes the master's MTU).
func TestLink_RLINK3_MTUInNetwork(t *testing.T) {
	p := renderExample(t, "gateway-dns-site")
	for _, tc := range []struct{ file, want string }{
		{"10-dmz-lan.network", "[Link]\nRequiredForOnline=no\nMTUBytes=1500\n"},        // the LAN is carried by v20 (mtu 1500)
		{"10-dmz-link-bond0.network", "[Link]\nRequiredForOnline=no\nMTUBytes=9000\n"}, // a declared bond, neither carried nor a member
	} {
		if s := mustFile(t, p, netd+tc.file); !strings.HasSuffix(s, tc.want) {
			t.Errorf("%s does not end with %q:\n%s", tc.file, tc.want, s)
		}
	}
	for _, f := range []string{"10-dmz-link-eth-a.network", "10-dmz-link-eth-b.network"} {
		if s, ok := fileText(p, netd+f); ok && strings.Contains(s, "MTUBytes=") {
			t.Errorf("bond member %s carries MTUBytes=:\n%s", f, s)
		}
	}
	q := renderExample(t, "gateway-bond-bridge")
	if s := mustFile(t, q, netd+"10-dmz-link-eth-x.network"); strings.Contains(s, "MTUBytes=") {
		t.Errorf("bridge member eth-x carries MTUBytes=:\n%s", s)
	}
}
