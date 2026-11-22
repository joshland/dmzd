// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// R-CLI-75 (Q-PKG-8): dmzd-all is a meta-package with no files that depends on the box-side packages and on none of the workstation ones.
func TestPKGBUILD_RCLI75_DmzdAllDependsOnTheBoxPackages(t *testing.T) {
	b, err := os.ReadFile("arch/PKGBUILD")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	names := regexp.MustCompile(`(?m)^pkgname=\((.*?)\)`).FindStringSubmatch(src)
	if names == nil || !strings.Contains(" "+names[1]+" ", " dmzd-all ") {
		t.Fatalf("dmzd-all is not in pkgname: %v", names)
	}
	m := regexp.MustCompile(`(?ms)^package_dmzd-all\(\) \{\n(.*?)^\}`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("package_dmzd-all() is not in the PKGBUILD")
	}
	body := m[1]
	dep := regexp.MustCompile(`(?m)^\s*depends=\((.*)\)`).FindStringSubmatch(body)
	if dep == nil {
		t.Fatal("dmzd-all has no depends")
	}
	for _, want := range []string{"dmzd-tools", "dmzd=", "dmzd-features", "dmzd-webbs", "dmzd-keyring"} {
		if !strings.Contains(dep[1], want) {
			t.Errorf("dmzd-all does not depend on %s: %s", want, dep[1])
		}
	}
	for _, bad := range []string{"dmzd-admin", "terraform-provider-dmz"} {
		if strings.Contains(dep[1], bad) {
			t.Errorf("dmzd-all depends on the workstation package %s", bad)
		}
	}
	for _, l := range strings.Split(body, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "install ") || strings.HasPrefix(l, "cp ") {
			t.Errorf("dmzd-all installs files: %s", l)
		}
	}
}
