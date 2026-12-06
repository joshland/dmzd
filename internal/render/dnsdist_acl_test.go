// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// TestDnsdist_RDNS3_LoopbackACLFromTheStart (Q-DNS-3): dnsdist.conf sets a loopback-only ACL, ::1 included, before the first dmzReload(), so a
// start without a usable data file never keeps dnsdist's built-in default; and dmzReload's ACL starts with the same two loopbacks.
func TestDnsdist_RDNS3_LoopbackACLFromTheStart(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		txt := dnsdistConfText(leasedModel(t, v2, nil))
		const set = `setACL({"127.0.0.0/8", "::1/128"})`
		i, first := strings.Index(txt, set), strings.Index(txt, "function dmzReload()")
		if i < 0 || first < 0 || i > first {
			t.Errorf("v2=%v: no loopback ACL before dmzReload:\n%s", v2, txt[:min(len(txt), 900)])
		}
		if !strings.Contains(txt, `local acl = {"127.0.0.0/8", "::1/128"}`) {
			t.Errorf("v2=%v: dmzReload's ACL lacks ::1", v2)
		}
	}
}
