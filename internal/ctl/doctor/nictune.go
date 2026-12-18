// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// nicTuneStatus is one device's report of `dmzctl ifconfig tune` (/run/dmz/nic-tune/DEV.json, R-NET-16).
type nicTuneStatus struct {
	Dev     string `json:"dev"`
	Time    string `json:"time"`
	Results []struct {
		Setting, State, Why string
	} `json:"results"`
}

// checkNICTune is AL-NET-10 (R-NET-16, owner 2026-12-16: a setting the NIC cannot take is neither a fault nor silent): each tuned device's
// configured settings that were refused (the NIC cannot), failed (ethtool refused) or not applied (the NIC kept its value), from the report the
// unit's last run left; a device whose settings are all in place is ok.
func checkNICTune(root string) []Finding {
	files, _ := filepath.Glob(filepath.Join(root, "run/dmz/nic-tune", "*.json"))
	if len(files) == 0 {
		return []Finding{{Check: "nic.tune", Level: OK, Text: "dmz-nic-tune has not reported since the last boot (it runs at boot and after an apply that changes it)"}}
	}
	sort.Strings(files)
	var out []Finding
	for _, f := range files {
		b, err := os.ReadFile(f)
		var s nicTuneStatus
		if err != nil || json.Unmarshal(b, &s) != nil || s.Dev == "" {
			out = append(out, Finding{Check: "nic.tune", Level: Warn, Alert: "AL-NET-10", Text: filepath.Base(f) + ": the report of dmz-nic-tune is unreadable"})
			continue
		}
		var bad []string
		n := 0
		for _, r := range s.Results {
			switch r.State {
			case "refused", "failed", "not-applied":
				bad = append(bad, r.Setting+" "+r.State+" ("+r.Why+")")
			default:
				n++
			}
		}
		check := "nic.tune " + s.Dev
		if len(bad) == 0 {
			out = append(out, Finding{Check: check, Level: OK, Text: fmt.Sprintf("%d configured %s in place", n, plural("setting", n))})
			continue
		}
		out = append(out, Finding{Check: check, Level: Warn, Alert: "AL-NET-10",
			Text: s.Dev + " did not take " + strings.Join(bad, ", ") + "; do: `dmzctl ifconfig features " + s.Dev + "` shows what this NIC can change; remove the setting from its nic block (or performance.nic), or set it to what the driver has fixed"})
	}
	return out
}
