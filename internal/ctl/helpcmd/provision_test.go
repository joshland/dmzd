// SPDX-License-Identifier: GPL-2.0-only

package helpcmd

import (
	"strings"
	"testing"
)

// R-CLI-74: the console message shows the provisioning URL beside the codes.
func TestMotd_RCLI74_ShowsTheProvisioningURL(t *testing.T) {
	got := Motd(true, &webbsMode{Webbs: "LOGIN", URL: "https://10.9.0.5:8444/"}, "")
	if !strings.Contains(got, "webbs URL:     https://10.9.0.5:8444/") || !strings.Contains(got, "webbs code:    LOGIN") {
		t.Errorf("motd:\n%s", got)
	}
	if strings.Contains(Motd(true, &webbsMode{Webbs: "LOGIN"}, ""), "webbs URL") {
		t.Error("URL shown without provisioning")
	}
}
