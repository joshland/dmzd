// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"strings"
	"testing"
)

// TestConvert_RMIG24_OffAndEmptyAreNoWork: a plugin is reported by what the export says of it: enabled (its switch, or an entry's) and configured
// without a switch are not migrated; disabled and empty plugins and an empty section are off, in their own section of the report and counted apart,
// and the VPN note appears only where a VPN is among the ones not migrated.
func TestConvert_RMIG24_OffAndEmptyAreNoWork(t *testing.T) {
	res := convertFile(t, "testdata/plugins.xml", Options{MACs: testMACs, Source: "plugins.xml"})
	byLevel := map[Level][]string{}
	for _, it := range res.Report.Items {
		byLevel[it.Level] = append(byLevel[it.Level], it.Area+": "+it.Text)
	}
	for _, tc := range []struct {
		level Level
		want  string
	}{
		{Unmapped, "plugins and services: enabled in the export and not migrated: QemuGuestAgent, Syslog"},
		{Unmapped, "plugins and services: configured in the export and not migrated (whether each one ran is not recorded in a form the migrator reads): TrafficShaper"},
		{Unmapped, "section schedules: 1 element(s): no dmzd equivalent"},
		{Off, "plugins and services: disabled in the export: IDS, IPsec, monit, wireguard"},
		{Off, "plugins and services: nothing configured in the export: DHCRelay, OpenVPN, cron"},
		{Off, "section openvpn: empty in the export: nothing configured"},
	} {
		if !contains(byLevel[tc.level], tc.want) {
			t.Errorf("%s items lack %q:\n%s", tc.level, tc.want, strings.Join(byLevel[tc.level], "\n"))
		}
	}
	md := res.Report.Markdown()
	if strings.Contains(md, "no automatic mapping yet") {
		t.Errorf("the VPN note is shown although no VPN is in use\n%s", md)
	}
	if !strings.Contains(md, " 3 off or empty in the export.\n") || !strings.Contains(md, "## Off or empty in the export (nothing to carry over)\n") {
		t.Errorf("the off items are not counted or have no section of their own\n%s", md)
	}
	// the VPN note returns once a VPN is enabled (the plugin's first switch decides)
	res = convertFile(t, "testdata/plugins.xml", Options{MACs: testMACs, Source: "plugins.xml"}, `<!--off-->.*?<!--/off-->`)
	if md := res.Report.Markdown(); !strings.Contains(md, "enabled in the export and not migrated: QemuGuestAgent, Syslog, wireguard (WireGuard, OpenVPN and IPsec have dmzd features") {
		t.Errorf("an enabled WireGuard is not listed with the VPN note\n%s", md)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
