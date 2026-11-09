// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func leasedModel(t *testing.T, v2 bool, edit func(string) string) *model.Model {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-dns.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if edit != nil {
		s = edit(s)
	}
	if v2 {
		s = "schema_version: 2\n" + s
	}
	doc, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

const leasedWant = `{
  "version": 1,
  "ha": false,
  "zones": [
    {
      "zone": "office",
      "domain": "office.example.net",
      "register": true,
      "networks": [
        "10.20.0.0/24"
      ]
    }
  ],
  "fixed": [
    "fw-a.office.example.net.",
    "intranet.example.net.",
    "nas.office.example.net.",
    "printer.office.example.net."
  ]
}
`

// TestLeased_RDNSN7: leased.json, the Kea run_script entry, the hook script and the unit exist for a v2 document with register_leases, and for nothing else.
func TestLeased_RDNSN7(t *testing.T) {
	p := Render(leasedModel(t, true, nil))
	f := p.File(paths.LeasedJSON)
	if f == nil {
		t.Fatal("no leased.json in the plan")
	}
	got := f.Content
	if d := rtgFirstDiff(got, leasedWant); d != "" {
		t.Fatal(d)
	}
	kea := p.File("/etc/kea/kea-dhcp4.conf")
	if kea == nil || !strings.Contains(kea.Content, `"libdhcp_run_script.so"`) || !strings.Contains(kea.Content, paths.KeaHookScript) ||
		!strings.Contains(kea.Content, `"sync": false`) {
		t.Fatalf("no run_script hook in the Kea config:\n%v", kea)
	}
	if h := p.File(paths.KeaHookScript); h == nil || h.Mode != 0o755 || !strings.Contains(h.Content, "dns-hook") {
		t.Fatalf("hook script: %+v", h)
	}
	if u := p.File(leasedUnit); u == nil || !strings.Contains(u.Content, "ExecStart=/usr/bin/dmzd dns-names") {
		t.Fatalf("unit: %+v", u)
	}
}

func TestLeased_GatedByV2AndRegister(t *testing.T) {
	cases := []struct {
		name string
		v2   bool
		edit func(string) string
	}{
		{"v1 with register_leases renders nothing new", false, nil},
		{"v2 without register_leases", true, func(s string) string { return strings.Replace(s, ", register_leases: true", "", 1) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := Render(leasedModel(t, c.v2, c.edit))
			for _, path := range []string{paths.LeasedJSON, paths.KeaHookScript, leasedUnit} {
				if p.File(path) != nil {
					t.Errorf("%s is rendered", path)
				}
			}
			if kea := p.File("/etc/kea/kea-dhcp4.conf"); kea != nil && strings.Contains(kea.Content, "run_script") {
				t.Error("the Kea config has the run_script hook")
			}
		})
	}
}

func exampleKea(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("%s: %v", path, errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	f := Render(m).File("/etc/kea/kea-dhcp4.conf")
	if f == nil {
		t.Fatal("no kea config")
	}
	return f.Content
}

// TestAdvertisePeer_RDNSN6: option 6 is the VIP, then both real LAN addresses in address order: the same list on both nodes (shared-ha too).
func TestAdvertisePeer_RDNSN6(t *testing.T) {
	const want = `"data": "10.20.0.1, 10.20.0.2, 10.20.0.3"`
	for _, f := range []string{"vip-ha/node-a.yml", "vip-ha/node-b.yml", "shared-ha/node-a.yml", "shared-ha/node-b.yml"} {
		t.Run(f, func(t *testing.T) {
			if got := exampleKea(t, "../../examples/"+f); !strings.Contains(got, want) {
				t.Errorf("option 6 of %s is not %s:\n%s", f, want, got)
			}
		})
	}
	// off: the VIP only
	b, _ := os.ReadFile("../../examples/vip-ha/node-a.yml")
	off := strings.Replace(string(b), ", advertise_peer: true", "", 1)
	doc, _ := config.Parse([]byte(off))
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	if got := Render(m).File("/etc/kea/kea-dhcp4.conf").Content; !strings.Contains(got, `"data": "10.20.0.1"`) || strings.Contains(got, "10.20.0.3") {
		t.Errorf("default is not the VIP only:\n%s", got)
	}
}

// TestLeased_QDNS6_UnitIsSmallAndLowPriority: the names daemon's unit carries the owner's limits (Q-DNS-6): low priority, a memory ceiling, a Go memory limit.
func TestLeased_QDNS6_UnitIsSmallAndLowPriority(t *testing.T) {
	for _, want := range []string{"Nice=10", "CPUWeight=20", "IOWeight=10", "MemoryHigh=24M", "MemoryMax=48M", "Environment=GOMEMLIMIT=20MiB GOGC=50"} {
		if !strings.Contains(leasedUnitText, want) {
			t.Errorf("dmz-dnsnames.service lacks %q", want)
		}
	}
}
