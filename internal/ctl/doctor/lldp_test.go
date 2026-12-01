// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// TestDoctor_RLINK14_WanAdvertiseWarns: a warning (exit 1) naming AL-LINK-1 while the WAN sends LLDP; nothing otherwise.
func TestDoctor_RLINK14_WanAdvertiseWarns(t *testing.T) {
	yes, no := true, false
	wan := func(l *model.LLDP) *model.Model {
		return &model.Model{Wan: &model.Wan{Link: model.Link{Name: "wan0", LLDP: l}}}
	}
	fs := checkLLDPWan(wan(&model.LLDP{Advertise: &yes}))
	if len(fs) != 1 || fs[0].Level != Warn || fs[0].Alert != "AL-LINK-1" || fs[0].Check != "lldp.wan" {
		t.Errorf("%+v", fs)
	}
	if fs := checkLLDPWan(wan(&model.LLDP{Advertise: &no})); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
	m := wan(nil)
	m.LLDP = &model.LLDP{Advertise: &yes} // the top-level default never reaches the WAN
	if fs := checkLLDPWan(m); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
}
