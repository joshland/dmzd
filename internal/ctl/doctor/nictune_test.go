// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckNICTune_RNET16_RefusalsAreAlerted: AL-NET-10. A device whose configured settings are in place is ok; one with a refused, failed or
// not-applied setting is a warning that names the setting, the reason and the command that shows what the NIC can change; no report yet is ok.
func TestCheckNICTune_RNET16_RefusalsAreAlerted(t *testing.T) {
	root := t.TempDir()
	if fs := checkNICTune(root); len(fs) != 1 || fs[0].Level != OK || !strings.Contains(fs[0].Text, "has not reported") {
		t.Errorf("no report: %+v", fs)
	}
	dir := filepath.Join(root, "run/dmz/nic-tune")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"wan0.json": `{"dev":"wan0","results":[{"setting":"rx-udp-gro-forwarding=on","state":"applied"},{"setting":"lro=off","state":"already"}]}`,
		"lan0.json": `{"dev":"lan0","results":[{"setting":"tso=off","state":"refused","why":"the driver has it fixed on"},{"setting":"ring-rx=8192","state":"refused","why":"above the NIC's maximum 4096"},{"setting":"gro=off","state":"not-applied","why":"ethtool accepted it, the NIC kept its value"}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]Finding{}
	for _, f := range checkNICTune(root) {
		got[f.Check] = f
	}
	if f := got["nic.tune wan0"]; f.Level != OK || f.Text != "2 configured settings in place" {
		t.Errorf("wan0: %+v", f)
	}
	f := got["nic.tune lan0"]
	for _, w := range []string{"tso=off refused (the driver has it fixed on)", "ring-rx=8192 refused (above the NIC's maximum 4096)", "gro=off not-applied", "dmzctl ifconfig features lan0"} {
		if f.Level != Warn || f.Alert != "AL-NET-10" || !strings.Contains(f.Text, w) {
			t.Errorf("lan0 lacks %q: %+v", w, f)
		}
	}
}
