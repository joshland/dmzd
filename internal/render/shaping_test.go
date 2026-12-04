// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// F-1, Q-NET-5: no reference example sets wan.shaping, so the shaping examples live in testdata (the reference/ tree is the owner's). The three cases render
// the standalone, VIP-pair and shared-WAN-pair shapes; UPDATE_GOLDEN=1 go test ./internal/render -run Shaping rewrites their golden files from the renderer.

func renderShapingCase(t *testing.T, name string) (*model.Model, *plan.Plan) {
	t.Helper()
	doc, err := config.Load(filepath.Join("testdata", name, "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m, Render(m)
}

var shapingFiles = []string{paths_ShapingScript, shapingUnit, shapingSampleUnit, shapingTimer}

const paths_ShapingScript = "/usr/lib/dmz/shaping.sh"

// R-NET-12 and R-HA-40. TestShaping_RNET12_Golden: the shaping files (and, in a pair, the notify script) of the three cases are the golden bytes.
func TestShaping_RNET12_Golden(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []string
	}{
		{"shaping-standalone", shapingFiles},
		{"shaping-vip-ha", []string{paths_ShapingScript, shapingSampleUnit, shapingTimer, kaNotify}},
		{"shaping-shared-ha", []string{paths_ShapingScript, kaNotify}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, p := renderShapingCase(t, tc.name)
			for _, f := range tc.files {
				got, ok := fileText(p, f)
				if !ok {
					t.Fatalf("%s is not rendered", f)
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

// R-NET-12. TestShaping_RNET12_Commands: the script carries the egress CAKE at `up` on the WAN, the IFB device with CAKE at `down` and the ingress
// redirect; the ACK filter is on the egress only; the overhead word and the nat word follow the keys.
func TestShaping_RNET12_Commands(t *testing.T) {
	for _, tc := range []struct {
		name                string
		must, mustNot       []string
		units               bool // the boot unit is rendered (no HA)
		wantIFB, wantTarget string
	}{
		{"shaping-standalone", []string{
			"WAN=wan0\n", "IFB=ifb-wan0\n", "type ifb",
			`tc qdisc replace dev "$WAN" root cake bandwidth 40mbit ethernet nat dual-srchost ||`,
			`tc qdisc replace dev "$IFB" root cake bandwidth 450mbit ethernet nat dual-dsthost ingress ||`,
			`tc qdisc replace dev "$WAN" handle ffff: ingress`,
			`tc filter add dev "$WAN" parent ffff: protocol all prio 10 matchall action mirred egress redirect dev "$IFB"`,
			"HA=0\n",
		}, []string{"ack-filter"}, true, "", ""},
		{"shaping-vip-ha", []string{
			"WAN=wan0\n", "bandwidth 38.5mbit docsis nat dual-srchost ack-filter ||", "bandwidth 450mbit docsis nat dual-dsthost ingress ||", "HA=1\n",
		}, []string{"dual-dsthost ack-filter", "ingress ack-filter"}, false, "", ""},
		{"shaping-shared-ha", []string{
			"WAN=wan0p\n", "IFB=ifb-wan0p\n", "bandwidth 100mbit overhead 38 nonat dual-srchost ||", "bandwidth 900mbit overhead 38 nonat dual-dsthost ingress ||", "HA=1\n",
		}, []string{"ack-filter"}, false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, p := renderShapingCase(t, tc.name)
			s, ok := fileText(p, paths_ShapingScript)
			if !ok {
				t.Fatal("no shaping script")
			}
			for _, w := range tc.must {
				if !strings.Contains(s, w) {
					t.Errorf("script lacks %q", w)
				}
			}
			for _, w := range tc.mustNot {
				if strings.Contains(s, w) {
					t.Errorf("script has %q", w)
				}
			}
			if f := p.File(paths_ShapingScript); f.Mode != 0o755 || f.Component != "network" || strings.Join(f.Notify, ",") != "apply shaping" {
				t.Errorf("script: mode %o component %s notify %v", f.Mode, f.Component, f.Notify)
			}
			_, hasUnit := fileText(p, shapingUnit)
			if hasUnit != tc.units {
				t.Errorf("boot unit rendered = %v, want %v", hasUnit, tc.units)
			}
			owned := strings.Join(p.OwnedGlobs, " ")
			for _, g := range shapingFiles {
				if !strings.Contains(owned, g) {
					t.Errorf("%s is not owned", g)
				}
			}
		})
	}
}

// R-NET-12. TestShaping_RNET12_OffByDefault: a document without wan.shaping renders no shaping file, no shaping service, no `cake` and no `ifb` anywhere:
// the reference examples (and so their goldens) are as before.
func TestShaping_RNET12_OffByDefault(t *testing.T) {
	ents, err := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	if err != nil || len(ents) == 0 {
		t.Fatal("no examples", err)
	}
	more, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "rig", "*.yml"))
	for _, f := range append(ents, more...) {
		doc, err := config.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.Resolve(doc)
		if err != nil {
			t.Fatal(err)
		}
		p := Render(m)
		for _, fl := range p.Files {
			if strings.Contains(fl.Path, "shaping") || strings.Contains(fl.Content, "cake") || strings.Contains(fl.Content, "shaping.sh") {
				t.Errorf("%s: %s mentions shaping", filepath.Base(f), fl.Path)
			}
		}
		for _, s := range p.Services {
			if strings.Contains(s.Name, "shaping") {
				t.Errorf("%s: service %s", filepath.Base(f), s.Name)
			}
		}
		for _, g := range p.OwnedGlobs {
			if strings.Contains(g, "shaping") {
				t.Errorf("%s: owns %s", filepath.Base(f), g)
			}
		}
	}
}

// R-NET-12. TestShaping_RNET12_StandaloneServiceAndPackage: a standalone node runs the shaper from a boot unit and the unit is enabled and started.
func TestShaping_RNET12_StandaloneServiceAndPackage(t *testing.T) {
	_, p := renderShapingCase(t, "shaping-standalone")
	found := false
	for _, s := range p.Services {
		if s.Name == "dmz-shaping.service" {
			found = s.Enabled && s.State != nil && *s.State == "started" && s.Component == "network"
		}
	}
	if !found {
		t.Error("dmz-shaping.service is not enabled and started in the network component")
	}
	u, _ := fileText(p, shapingUnit)
	for _, w := range []string{"ExecStart=/usr/lib/dmz/shaping.sh up", "ExecStop=/usr/lib/dmz/shaping.sh down", "Wants=sys-subsystem-net-devices-wan0.device", "Type=oneshot"} {
		if !strings.Contains(u, w) {
			t.Errorf("unit lacks %q", w)
		}
	}
	pk := strings.Join(p.Packages, " ")
	if !strings.Contains(pk, "iproute2") {
		t.Errorf("packages %q lack iproute2 (tc)", pk)
	}
}

// R-HA-40. TestShaping_RHA40_OnlyTheActiveNodeShapes: in a pair no boot unit starts the shaper; the notify script runs `shaping.sh role "$STATE"` (MASTER
// shapes, the other states take the qdiscs and the IFB device off), after the WAN pivot in the shared-WAN case; `reapply` follows the state file.
func TestShaping_RHA40_OnlyTheActiveNodeShapes(t *testing.T) {
	for _, name := range []string{"shaping-vip-ha", "shaping-shared-ha"} {
		t.Run(name, func(t *testing.T) {
			_, p := renderShapingCase(t, name)
			for _, s := range p.Services {
				if strings.Contains(s.Name, "dmz-shaping.service") {
					t.Errorf("a pair node has the boot service %s", s.Name)
				}
			}
			n, _ := fileText(p, kaNotify)
			call := `/usr/lib/dmz/shaping.sh role "$STATE"`
			i := strings.Index(n, call)
			if i < 0 {
				t.Fatalf("notify.sh does not call %s:\n%s", call, n)
			}
			if name == "shaping-shared-ha" && strings.Index(n, kaWanSh+` "$STATE"`) > i {
				t.Error("the shaper runs before the WAN pivot")
			}
			if strings.Index(n, "$CT -f") < i { // the commit itself starts beside the pivot (R-HA-49); the flush and the rest come after the shaper
				t.Error("the shaper runs after the conntrackd handling: it belongs with the pivot, first")
			}
			s, _ := fileText(p, paths_ShapingScript)
			for _, w := range []string{"MASTER) up ;;", "BACKUP|FAULT|STOP) down ;;", `= MASTER ]; then up; else down; fi`, "STATEFILE=/run/dmz/ha.state"} {
				if !strings.Contains(s, w) {
					t.Errorf("script lacks %q", w)
				}
			}
		})
	}
	// a pair that does not shape has no shaping in notify.sh
	p := renderExample(t, "gateway-ha-vpn")
	if n, _ := fileText(p, kaNotify); strings.Contains(n, "shaping") {
		t.Error("notify.sh of a pair without wan.shaping mentions shaping")
	}
}
