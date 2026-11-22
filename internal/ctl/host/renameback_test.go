// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// R-CLI-64, Q-CLI-18: `dmzctl takeover` renames every NIC, so the rollback gives them their old names back (by MAC) after dmzd's .link files are
// removed and before the previous network manager returns; virtual links, hostile names and malformed MACs are never written into the script.
func TestRollbackScript_RCLI64_RenamesTheNICsBackFirst(t *testing.T) {
	addr := `[{"ifname":"ens18","link_type":"ether","address":"BC:24:11:E9:3B:23","addr_info":[{"family":"inet","local":"10.77.5.10","prefixlen":24,"scope":"global"}]},
{"ifname":"ens19","link_type":"ether","address":"bc:24:11:00:00:02","addr_info":[]},
{"ifname":"docker0","link_type":"ether","address":"2e:95:cb:a4:2d:81","addr_info":[]},
{"ifname":"x;reboot","link_type":"ether","address":"bc:24:11:00:00:03","addr_info":[]},
{"ifname":"ens20","link_type":"ether","address":"bc:24:11:00:00:04$(id)","addr_info":[]},
{"ifname":"lo","link_type":"loopback","address":"00:00:00:00:00:00","addr_info":[]}]`
	r := renameBack(addr)
	for _, want := range []string{"= bc:24:11:e9:3b:23 ]", "name ens18;", "= bc:24:11:00:00:02 ]", "name ens19;"} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in:\n%s", want, r)
		}
	}
	for _, bad := range []string{"docker0", "reboot", "$(id)", "ens20", "00:00:00:00:00:00"} {
		if strings.Contains(r, bad) {
			t.Errorf("%q must not reach the script:\n%s", bad, r)
		}
	}
	script := assembleRollbackScript("0", r, "\nexit 0\n")
	iLink := strings.Index(script, "*-dmz-*.link")
	iRename := strings.Index(script, "name ens18;")
	iNetworkd := strings.Index(script, "systemctl disable --now systemd-networkd")
	iNM := strings.Index(script, "NetworkManager.service")
	if !(iLink < iRename && iRename < iNetworkd && iRename < iNM) {
		t.Errorf("order: .link %d, rename %d, networkd %d, NetworkManager %d", iLink, iRename, iNetworkd, iNM)
	}
	p := filepath.Join(t.TempDir(), "rb.sh")
	if err := os.WriteFile(p, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-n", p).CombinedOutput(); err != nil {
		t.Errorf("the script does not parse: %v %s", err, out)
	}
	if renameBack("not json") != "" || strings.Contains(assembleRollbackScript("0", "", ""), "name ens") {
		t.Error("bad input gives no rename lines")
	}
}
