// SPDX-License-Identifier: GPL-2.0-only

package render

import (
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
