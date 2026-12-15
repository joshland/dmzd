// SPDX-License-Identifier: GPL-2.0-only

// Package examples checks that every example configuration in this directory is valid, that the two nodes of a pair agree on what must be shared, and that the
// limits the READMEs describe are real.
package examples

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// sharedFor names the dmzd.yml that goes with a node file: dmzd-he.yml beside a standalone node-he.yml, else dmzd.yml (R-CFG-58).
func sharedFor(node string) string {
	if filepath.Base(node) == "node-he.yml" {
		return "dmzd-he.yml"
	}
	return "dmzd.yml"
}

func load(t *testing.T, path string) (any, string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if shared, e := os.ReadFile(filepath.Join(filepath.Dir(path), sharedFor(path))); e == nil {
		if b, err = config.Merge(b, shared); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	doc, err := config.Parse(b)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc, string(b)
}

func TestEveryExampleValidatesAndRenders(t *testing.T) {
	files, _ := filepath.Glob("*/node*.yml")
	var n int
	for _, f := range files {
		if strings.HasPrefix(f, "rig"+string(filepath.Separator)) {
			continue // the rig's own configurations belong to the rig suite
		}
		if strings.HasSuffix(f, "-idea.yml") {
			continue // a design sketch, not a valid config (Q-HA-49)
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
	if n != 13 {
		t.Errorf("expected 13 node files (standalone 2, home 1, vip-ha 4, shared-ha 4, split-ha 2), found %d", n)
	}
}

// pair: the settings the two nodes must agree on, and the ones that must differ.
func TestPairsAgree(t *testing.T) {
	for _, dir := range [][2]string{{"vip-ha/node-a.yml", "vip-ha/node-b.yml"}, {"vip-ha/node-a-he.yml", "vip-ha/node-b-he.yml"}, {"shared-ha/node-a.yml", "shared-ha/node-b.yml"}, {"shared-ha/node-a-he.yml", "shared-ha/node-b-he.yml"}, {"split-ha/node-a.yml", "split-ha/node-b.yml"}} {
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
		if a.SplitLive() { // R-SPLIT-12: no node address on the LAN; both nodes name the same network
			if a.Lan0().Addr.Net != b.Lan0().Addr.Net || a.Hostname == b.Hostname || a.Wan.Mac == b.Wan.Mac {
				t.Errorf("%v: the LAN network must be the same, hostname and NIC MACs must differ between the nodes", dir)
			}
		} else if a.Lan0().Addr.Addr == b.Lan0().Addr.Addr || a.Hostname == b.Hostname || a.Wan.Mac == b.Wan.Mac {
			t.Errorf("%v: own LAN address, hostname and NIC MACs must differ between the nodes", dir)
		}
		if a.Ha.Shared != nil {
			if a.Ha.Shared.Mac != b.Ha.Shared.Mac || a.Ha.Shared.SyncPort != b.Ha.Shared.SyncPort {
				t.Errorf("%v: ha.wan.mac and sync_port are the same on both nodes", dir)
			}
		}
	}
}

// The HE tunnel on a shared WAN is a schema v2 feature: a v1 document keeps the formula's refusal, and the v2 example carries the settings the README tells you to keep.
func TestSharedWANTunnelNeedsSchemaV2(t *testing.T) {
	_, text := load(t, "shared-ha/node-a-he.yml")
	v1 := strings.Replace(text, "schema_version: 2", "schema_version: 1", 1)
	doc, err := config.Parse([]byte(v1))
	if err != nil {
		t.Fatal(err)
	}
	if errs := strings.Join(validate.Validate(doc), "; "); !strings.Contains(errs, "not allowed with ha.wan.shared") {
		t.Errorf("a v1 document must keep the refusal, got: %s", errs)
	}
	for name, edit := range map[string]func(string) string{
		"no update job": func(s string) string {
			return regexp.MustCompile(`(?m)^ +update: \{.*\n`).ReplaceAllString(s, "")
		},
		"a fixed local address": func(s string) string {
			return strings.Replace(s, "      type: he\n", "      type: he\n      local_ipv4: 198.51.100.7\n", 1)
		},
	} {
		d, err := config.Parse([]byte(edit(text)))
		if err != nil {
			t.Fatal(err)
		}
		if errs := validate.Validate(d); len(errs) == 0 {
			t.Errorf("%s must be refused on a shared WAN", name)
		}
	}
}
