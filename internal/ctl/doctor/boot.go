// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"fmt"
	"strings"
)

// checkBoot is the boot section (R-DOC-8, Q-ALERT-2): the stages of the current boot, each AL-BOOT finding with what to do, and the known notes. A critical
// finding (a unit of the dmzd stack failed at boot) is a defect, a warning is a warning, and an info finding or a note is an ok line that says it.
func checkBoot(env Env) []Finding {
	if env.Boot == nil {
		return nil
	}
	r := env.Boot()
	if r == nil {
		return []Finding{{Check: "boot", Level: OK, Text: "the boot is still starting: the boot check runs once it has finished"}}
	}
	var st []string
	for _, k := range []struct{ key, name string }{{"kernel", "kernel"}, {"userspace", "userspace"}, {"pre_networkd", "networkd started at"},
		{"online_after_networkd", "online after networkd"}, {"total", "total"}} {
		if v, ok := r.Stages[k.key]; ok {
			st = append(st, fmt.Sprintf("%s %.1f s", k.name, v))
		}
	}
	text := strings.Join(st, ", ")
	if text == "" {
		text = "the journal has no startup records of this boot"
	}
	if r.Virt != "" {
		text += " (" + r.Virt + ")"
	}
	out := []Finding{{Check: "boot", Level: OK, Text: text}}
	for _, f := range r.Findings {
		lv := map[string]Level{"critical": Defect, "warning": Warn}[f.Severity]
		if lv == "" {
			lv = OK
		}
		out = append(out, Finding{Check: "boot", Level: lv, Alert: f.ID, Text: f.Text + "; do: " + f.Do})
	}
	for _, n := range r.Notes {
		out = append(out, Finding{Check: "boot.note", Level: OK, Text: n})
	}
	return out
}
