// SPDX-License-Identifier: GPL-2.0-only

// Package examples checks that every example configuration in this directory is valid, that the two nodes of a pair agree on what must be shared, and that the
// limits the READMEs describe are real.
package examples

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func load(t *testing.T, path string) (any, string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(b)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc, string(b)
}

func TestEveryExampleValidatesAndRenders(t *testing.T) {
	files, _ := filepath.Glob("*/*.yml")
	var n int
	for _, f := range files {
		if strings.HasPrefix(f, "rig"+string(filepath.Separator)) {
			continue // the rig's own configurations belong to the rig suite
		}
		n++
		doc, _ := load(t, f)
		if errs := validate.Validate(doc); len(errs) > 0 {
			t.Errorf("%s: %v", f, errs)
			continue
		}
		m, err := model.Resolve(doc)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if p := render.Render(m); len(p.Files) == 0 {
			t.Errorf("%s renders nothing", f)
		}
	}
	if n != 8 {
		t.Errorf("expected 8 examples (standalone 2, vip-ha 4, shared-ha 2), found %d", n)
	}
}

// pair: the settings the two nodes must agree on, and the ones that must differ.
func TestPairsAgree(t *testing.T) {
	for _, dir := range [][2]string{{"vip-ha/node-a.yml", "vip-ha/node-b.yml"}, {"vip-ha/node-a-he.yml", "vip-ha/node-b-he.yml"}, {"shared-ha/node-a.yml", "shared-ha/node-b.yml"}} {
		da, _ := load(t, dir[0])
		db, _ := load(t, dir[1])
		a, err := model.Resolve(da)
		if err != nil {
			t.Fatal(err)
		}
		b, err := model.Resolve(db)
		if err != nil {
			t.Fatal(err)
		}
		if a.Ha.Role != "primary" || b.Ha.Role != "secondary" {
			t.Errorf("%v: roles %s/%s", dir, a.Ha.Role, b.Ha.Role)
		}
		if a.Ha.Vrid != b.Ha.Vrid || a.Ha.VipLan.String() != b.Ha.VipLan.String() || a.Ha.SecretFile != b.Ha.SecretFile {
			t.Errorf("%v: vrid, the LAN VIP and the secret file must be the same on both nodes", dir)
		}
		if (a.Ha.VipWan == nil) != (b.Ha.VipWan == nil) || (a.Ha.VipWan != nil && a.Ha.VipWan.String() != b.Ha.VipWan.String()) {
			t.Errorf("%v: the WAN VIP must be the same on both nodes", dir)
		}
		if a.Ha.Peer != b.Ha.Link.Addr.Addr || b.Ha.Peer != a.Ha.Link.Addr.Addr {
			t.Errorf("%v: each node's ha.peer is the other's ha address", dir)
		}
		if a.Lan0().Addr.Addr == b.Lan0().Addr.Addr || a.Hostname == b.Hostname || a.Wan.Mac == b.Wan.Mac {
			t.Errorf("%v: own LAN address, hostname and NIC MACs must differ between the nodes", dir)
		}
		if a.Ha.Shared != nil {
			if a.Ha.Shared.Mac != b.Ha.Shared.Mac || a.Ha.Shared.SyncPort != b.Ha.Shared.SyncPort {
				t.Errorf("%v: ha.wan.mac and sync_port are the same on both nodes", dir)
			}
		}
	}
}

// The shared-ha README says there is no HE tunnel example: the validator refuses IPv6 on a shared WAN. If that changes, this test fails and the README must follow.
func TestSharedWANRefusesAnIPv6Tunnel(t *testing.T) {
	_, text := load(t, "shared-ha/node-a.yml")
	withTunnel := strings.Replace(text, "  dns: [9.9.9.9, 149.112.112.112]\nlan:", `  dns: [9.9.9.9, 149.112.112.112]
  ipv6:
    mode: tunnel
    tunnel:
      type: he
      server_ipv4: 216.66.22.2
      client_ipv6: "2001:470:1f0e:abc::2/64"
      server_ipv6: "2001:470:1f0e:abc::1"
      update: {tunnel_id: 1, username: u, password_file: /etc/dmz/he.secret}
lan:`, 1)
	doc, err := config.Parse([]byte(withTunnel))
	if err != nil {
		t.Fatal(err)
	}
	errs := strings.Join(validate.Validate(doc), "; ")
	if !strings.Contains(errs, "wan.ipv6") || !strings.Contains(errs, "shared WAN") {
		t.Errorf("expected IPv6 on a shared WAN to be refused, got: %s", errs)
	}
}
