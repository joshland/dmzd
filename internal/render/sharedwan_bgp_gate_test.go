// SPDX-License-Identifier: GPL-2.0-only
package render

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// sharedBGPSection: BGP on the shared-WAN example (LAN 10.20.0.0/24).
const sharedBGPSection = `
routing:
  router_id: 10.20.0.2
  bgp:
    enabled: true
    asn: 64512
    neighbors:
      - {name: core0, address: 10.20.0.9, asn: 64513, source: lan0, redistribute: [connected]}
`

// R-RTG-8, R-HA-25: on a shared-WAN pair a planned stop of keepalived runs `wan.sh STOP`, which can wait out the pivot rate limit for seconds (rig SA run 585: 12 s),
// and systemd kills the notify script when the unit has stopped, so the BIRD gate that came after the pivot never ran and the stopped node kept announcing itself as the
// active one (DMZ_STANDBY=false next to the new MASTER's false: equal paths). The gate therefore runs BEFORE the pivot on every state but MASTER (the pivot stays first
// where the outage is measured) and after it on MASTER.
func TestRouting_RRTG8_SharedWanGateRunsBeforeTheSlowPivotOffMaster(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-ha-shared-wan.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse([]byte(string(b) + sharedBGPSection))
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
	f := Render(m).File("/usr/lib/dmz/ha/notify.sh")
	if f == nil {
		t.Fatal("no notify.sh")
	}
	s := f.Content
	wan := strings.Index(s, kaWanSh+` "$STATE"`)
	first := strings.Index(s, kaBirdGate)
	last := strings.LastIndex(s, kaBirdGate)
	if wan < 0 || first < 0 {
		t.Fatalf("pivot at %d, gate at %d; script:\n%s", wan, first, s)
	}
	if first > wan {
		t.Errorf("the BIRD gate (at %d) comes after the WAN pivot (at %d): a STOP would be killed before it ran", first, wan)
	}
	if !strings.Contains(s[:wan], `"$STATE" != MASTER`) {
		t.Errorf("the gate before the pivot must skip MASTER:\n%s", s[:wan])
	}
	if last <= wan {
		t.Errorf("on MASTER the gate must also run after the pivot (last gate call at %d, pivot at %d)", last, wan)
	}
}

// R-RTG-8: a VIP pair (no shared WAN) keeps the gate where it was, last.
func TestRouting_RRTG8_VipPairGateStaysLast(t *testing.T) {
	p := haBGPPlan(t, "primary")
	s := p.File("/usr/lib/dmz/ha/notify.sh").Content
	if n := strings.Count(s, kaBirdGate); n != 2 { // `[ -x gate ] && gate` is one call: the path appears twice on that line
		t.Errorf("the gate line appears %d times, want 1 call (2 mentions)", n)
	}
}
