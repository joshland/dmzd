// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"net/netip"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// R-DHCP-3, R-DNS-1 (Q-FED-1): where a family differs, the renderers read the family from the model. The Kea control socket in the file is
// the directory that family's Kea accepts, and dnsdist's file is the one its unit reads. A model with no family is Arch: the goldens stay as they are.
func TestRender_RDHCP3_RDNS1_FamilyValues(t *testing.T) {
	for _, tc := range []struct {
		name, id         string
		socket, dnsdist  string
		notDnsdist, note string
	}{
		{"default is Arch", "", "/run/kea/kea4-ctrl-socket", "/etc/dnsdist.conf", "/etc/dnsdist/dnsdist.conf", ""},
		{"arch", "arch", "/run/kea/kea4-ctrl-socket", "/etc/dnsdist.conf", "/etc/dnsdist/dnsdist.conf", ""},
		{"fedora", "fedora", "/var/run/kea/kea4-ctrl-socket", "/etc/dnsdist/dnsdist.conf", "/etc/dnsdist.conf", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := renderExampleModel(t, "gateway-dns-site")
			m.Distro = tc.id
			p := Render(m)
			kea := p.File("/etc/kea/kea-dhcp4.conf")
			if kea == nil || !strings.Contains(kea.Content, `"socket-name": "`+tc.socket+`"`) {
				t.Errorf("kea-dhcp4.conf lacks socket-name %s", tc.socket)
			}
			if f := p.File(tc.dnsdist); f == nil || f.Notify[0] != "restart dnsdist" {
				t.Errorf("no dnsdist file at %s", tc.dnsdist)
			}
			if p.File(tc.notDnsdist) != nil {
				t.Errorf("a dnsdist file at %s as well", tc.notDnsdist)
			}
		})
	}
}

// R-DHCP-3: Arch's socket in the file is the path the readers use.
func TestRender_RDHCP3_ArchSocketIsThePathsOne(t *testing.T) {
	if distro.Arch.KeaSocket() != paths.KeaSocket {
		t.Errorf("%s != %s", distro.Arch.KeaSocket(), paths.KeaSocket)
	}
}

// R-DNS-31 (Q-FED-3): on Fedora the DNS path is dnsdist forwarding only. The upstream servers are dnsdist's pool, and nothing of Knot is in the plan.
func TestRender_RDNS31_FedoraForwardOnly(t *testing.T) {
	for _, tc := range []struct {
		name, example string
		wantServers   []string
		strip         bool // remove dns.upstream before resolving is not possible here; the model is edited instead
		servers       []string
		wan           []string
	}{
		{"forward with servers", "gateway-dns", []string{"9.9.9.9:53", "149.112.112.112:53"}, false, nil, nil},
		{"recurse falls back to wan.dns", "gateway-dns-site", []string{"9.9.9.9:53"}, true, nil, nil},
		{"no servers at all", "gateway-dns-site", nil, true, nil, []string{}},
		{"ipv6 upstream", "gateway-dns", []string{"[2620:fe::fe]:53"}, false, []string{"2620:fe::fe"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := renderExampleModel(t, tc.example)
			m.Distro = "fedora"
			if tc.strip {
				m.DnsConf.Servers, m.DnsConf.Mode = nil, "recurse"
			}
			if tc.wan != nil {
				m.Wan.Dns = nil
			}
			if tc.servers != nil {
				m.DnsConf.Servers = nil
				for _, s := range tc.servers {
					m.DnsConf.Servers = append(m.DnsConf.Servers, netip.MustParseAddr(s))
				}
			}
			p := Render(m)
			f := p.File("/etc/dnsdist/dnsdist.conf")
			if f == nil {
				t.Fatal("no dnsdist.conf")
			}
			if strings.Contains(f.Content, "5301") || strings.Contains(f.Content, "dmz-health") {
				t.Errorf("the Knot backend is still in dnsdist.conf:\n%s", f.Content)
			}
			n := strings.Count(f.Content, "newServer({address")
			if n != len(tc.wantServers) {
				t.Errorf("%d newServer lines, want %d:\n%s", n, len(tc.wantServers), f.Content)
			}
			for i, a := range tc.wantServers {
				if !strings.Contains(f.Content, `address = "`+a+`", pool = "rec", name = "upstream`+string(rune('1'+i))+`"`) {
					t.Errorf("no server %s as upstream%d", a, i+1)
				}
			}
			if len(tc.wantServers) > 0 && !strings.Contains(f.Content, `checkName = ".", checkType = "NS"`) {
				t.Error("the forwarders are not health-checked with the root NS query")
			}
			if len(tc.wantServers) == 0 && !strings.Contains(f.Content, "no upstream server is configured") {
				t.Error("no comment about the missing upstream")
			}
			if p.File("/etc/knot-resolver/config.yaml") != nil {
				t.Error("knot config.yaml rendered")
			}
			for _, o := range p.OwnedGlobs {
				if strings.Contains(o, "knot-resolver") {
					t.Errorf("owned path %s", o)
				}
			}
			for _, pk := range p.Packages {
				if pk == "knot-resolver" {
					t.Error("package knot-resolver in the plan")
				}
			}
			for _, s := range p.Services {
				if strings.Contains(s.Name, "knot") {
					t.Errorf("service %s in the plan", s.Name)
				}
			}
			for _, fl := range p.Files {
				for _, nf := range fl.Notify {
					if strings.Contains(nf, "knot") {
						t.Errorf("%s notifies %s", fl.Path, nf)
					}
				}
			}
		})
	}
}

// R-DNS-31: Arch, Debian-like and an unset family keep Knot Resolver and the golden dnsdist.conf; only Fedora forwards.
func TestRender_RDNS31_FamiliesWithKnotUnchanged(t *testing.T) {
	for _, id := range []string{"", "arch"} {
		m := renderExampleModel(t, "gateway-dns")
		m.Distro = id
		p := Render(m)
		f := p.File("/etc/dnsdist.conf")
		if f == nil || !strings.Contains(f.Content, `newServer({address = "127.0.0.1:5301", pool = "rec", name = "resolver",`) {
			t.Errorf("family %q: dnsdist.conf lost its Knot backend", id)
		}
		if p.File("/etc/knot-resolver/config.yaml") == nil {
			t.Errorf("family %q: no knot config", id)
		}
	}
}
