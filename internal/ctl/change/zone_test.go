// SPDX-License-Identifier: GPL-2.0-only

package change

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func nic(t *testing.T, root, name, mac string) {
	t.Helper()
	d := filepath.Join(root, "sys/class/net", name)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "address"), []byte(mac+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func refExample(t *testing.T, name string) string {
	b, err := os.ReadFile("../../../reference/examples/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sub(m *config.Map, k string) *config.Map {
	s, _ := get(m, k).(*config.Map)
	if s == nil {
		return config.NewMap()
	}
	return s
}

// loadZones reads the written gateway.yml, checks that the validator accepts it and returns the document and its lan: entries.
func loadZones(t *testing.T, cfg string) (*config.Map, []*config.Map) {
	t.Helper()
	m, err := cli.LoadConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(m); len(errs) > 0 {
		t.Fatalf("the validator refuses the result: %v", errs)
	}
	z, err := zonesOf(m)
	if err != nil {
		t.Fatal(err)
	}
	return m, z
}

// R-CLI-94: a zone on a NIC given by name turns the single lan: into a list, keeps the first zone and appends the new one with the NIC's MAC and
// the default DHCP range; the result validates.
func TestZoneAdd_RCLI94_NicByName(t *testing.T) {
	root := t.TempDir()
	cfg := put(t, root, example(t))
	nic(t, root, "enp3s0", "AA:BB:CC:DD:EE:03")
	rc, out, e := runIt(t, root, "change", "zone", "add", "guest", "--address", "10.30.0.1/24", "--nic", "enp3s0", "--domain", "guest.example.net", "--no-apply")
	if rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out, e)
	}
	_, z := loadZones(t, cfg)
	if len(z) != 2 || zoneName(z[0]) != "lan0" || get(z[0], "address") != "10.10.0.1/24" {
		t.Fatalf("zones: %d, first %s", len(z), zoneName(z[0]))
	}
	n := z[1]
	mac, rng := get(sub(n, "match"), "mac"), get(sub(n, "dhcp"), "range")
	if get(n, "name") != "guest" || mac != "aa:bb:cc:dd:ee:03" || rng != "10.30.0.100 - 10.30.0.199" || get(n, "domain") != "guest.example.net" {
		t.Errorf("new zone: %v %v %v", get(n, "name"), mac, rng)
	}
}

// R-CLI-94: a zone on a VLAN adds a vlan link and refuses an unknown parent link.
func TestZoneAdd_RCLI94_Vlan(t *testing.T) {
	root := t.TempDir()
	cfg := put(t, root, refExample(t, "gateway-vlan.yml"))
	rc, out, e := runIt(t, root, "change", "zone", "add", "guest", "--address", "10.30.0.1/24", "--vlan", "40", "--on", "trunk0", "--no-dhcp", "--no-dns", "--no-apply")
	if rc != 0 {
		t.Fatalf("%d\n%s\n%s", rc, out, e)
	}
	m, z := loadZones(t, cfg)
	links, _ := get(m, "links").([]any)
	if len(z) != 2 || get(z[1], "link") != "v40" || len(links) != 4 {
		t.Errorf("zones %d link %v links %d", len(z), get(z[1], "link"), len(links))
	}
	if get(sub(z[1], "dhcp"), "enabled") != false {
		t.Error("--no-dhcp left DHCP on")
	}
	rc, _, e = runIt(t, root, "change", "zone", "add", "x", "--address", "10.31.0.1/24", "--vlan", "41", "--on", "nolink", "--no-apply")
	if rc == 0 || !strings.Contains(e, "no such link") || !strings.Contains(e, "trunk0") {
		t.Errorf("unknown --on: %d %s", rc, e)
	}
}

// R-CLI-94: the refusals. A name that is no NIC lists the free NICs with their MACs (the one in use is not listed), a prefix longer than /24
// needs --range or --no-dhcp, a name that exists, and HA. A refusal and --dry-run leave gateway.yml as it was.
func TestZoneAdd_RCLI94_Refusals(t *testing.T) {
	root := t.TempDir()
	cfg := put(t, root, example(t))
	nic(t, root, "enp3s0", "aa:bb:cc:dd:ee:03")
	nic(t, root, "enp4s0", "aa:bb:cc:dd:ee:02") // the LAN's own NIC
	before, _ := os.ReadFile(cfg)
	for _, tc := range []struct {
		name string
		argv []string
		want []string
		not  string
	}{
		{"no such nic", []string{"guest", "--address", "10.30.0.1/24", "--nic", "eth9"}, []string{"no such interface", "enp3s0  aa:bb:cc:dd:ee:03"}, "enp4s0"},
		{"small network", []string{"guest", "--address", "10.30.0.1/26", "--nic", "enp3s0"}, []string{"--range", "--no-dhcp"}, ""},
		{"exists", []string{"lan0", "--address", "10.30.0.1/24", "--nic", "enp3s0"}, []string{"exists already"}, ""},
		{"nowhere", []string{"guest", "--address", "10.30.0.1/24"}, []string{"--nic"}, ""},
		{"both", []string{"guest", "--address", "10.30.0.1/24", "--nic", "enp3s0", "--vlan", "5", "--on", "x"}, []string{"not both"}, ""},
		{"no address", []string{"guest", "--nic", "enp3s0"}, []string{"--address"}, ""},
	} {
		rc, _, e := runIt(t, root, append([]string{"change", "zone", "add"}, append(tc.argv, "--no-apply")...)...)
		if rc == 0 {
			t.Errorf("%s: accepted", tc.name)
		}
		for _, w := range tc.want {
			if !strings.Contains(e, w) {
				t.Errorf("%s: %q missing from %s", tc.name, w, e)
			}
		}
		if tc.not != "" && strings.Contains(e, tc.not) {
			t.Errorf("%s: %q listed though gateway.yml uses it", tc.name, tc.not)
		}
	}
	if rc, _, e := runIt(t, root, "change", "zone", "add", "g", "--address", "10.30.0.1/26", "--nic", "enp3s0", "--range", "10.30.0.10-10.30.0.50", "--dry-run"); rc != 0 {
		t.Errorf("--range on a /26: %d %s", rc, e)
	}
	if after, _ := os.ReadFile(cfg); string(after) != string(before) {
		t.Error("a refusal or --dry-run changed gateway.yml")
	}
	put(t, root, example(t)+"ha:\n  role: primary\n")
	if rc, _, e := runIt(t, root, "change", "zone", "add", "guest", "--address", "10.30.0.1/24", "--nic", "enp3s0", "--no-apply"); rc == 0 || !strings.Contains(e, "HA is configured") {
		t.Errorf("HA: %d %s", rc, e)
	}
}
