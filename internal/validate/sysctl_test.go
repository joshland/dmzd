// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func TestSysctl_QCFG4(t *testing.T) {
	base := "schema_version: 2\nlan: {name: lan0}\nsysctl:\n"
	for _, tc := range []struct{ name, yml, want string }{
		{"valid section", base + "  tuning: {net.core.netdev_max_backlog: 8000}\n  interfaces: {lan0: {ipv6: {disable: false, accept_ra: 0, forwarding: 0, addr_gen_mode: 0}}}\n  dangerous: {net.ipv4.conf.all.rp_filter: 2}\n  silence: [net.ipv4.tcp_syncookies]\n", ""},
		{"unknown key hints at dangerous", base + "  tuning: {net.ipv4.tcp_fastopen: 3}\n", "put it under sysctl.dangerous"},
		{"critical key names the requirement", base + "  tuning: {net.ipv4.ip_forward: 0}\n", "R-NET-7"},
		{"unknown interface", base + "  interfaces: {nope9: {ipv6: {accept_ra: 0}}}\n", `unknown interface "nope9"`},
		{"value out of range", base + "  tuning: {net.core.netdev_max_backlog: 1}\n", "net.core.netdev_max_backlog"},
		{"unknown section key", base + "  colour: red\n", "sysctl.colour: unknown key"},
		{"v1 refuses the section", "lan: {name: lan0}\nsysctl: {tuning: {}}\n", "sysctl: needs schema_version: 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkSysctl(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// TestSysctl_QCFG4_FindingsCarried checks that warnings and alerts reach the caller without becoming errors.
func TestSysctl_QCFG4_FindingsCarried(t *testing.T) {
	doc, err := config.Parse([]byte("schema_version: 2\nlan: {name: lan0}\nsysctl:\n  tuning: {net.ipv4.tcp_syncookies: 0}\n  dangerous: {net.ipv4.ip_forward: 0}\n"))
	if err != nil {
		t.Fatal(err)
	}
	sec, res, errs := Sysctl(doc.(dict))
	if sec == nil || len(errs) != 0 || len(res.Warnings) != 1 || len(res.Alerts) != 1 {
		t.Fatalf("sec=%v errs=%v warnings=%d alerts=%d", sec, errs, len(res.Warnings), len(res.Alerts))
	}
}

func TestValidate_QCFG4_SysctlInFullList(t *testing.T) {
	doc, err := config.Parse([]byte("lan: {name: lan0}\nsysctl: {tuning: {}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(Validate(doc), "; "); !strings.Contains(got, "sysctl: needs schema_version: 2") {
		t.Errorf("got %q", got)
	}
}
