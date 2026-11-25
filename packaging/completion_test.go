// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// R-CLI-69: the completion scripts the packages install load only through the bash-completion package, which a stock Arch box does not
// have (the first field unit: Tab did nothing). The box package (dmzd, the firewall) depends on it; the workstation package (dmzd-tools)
// offers it; every distribution's metadata lists it with the core dependencies (deps.tsv).
func TestPKGBUILD_RCLI69_TheFirewallLoadsCompletion(t *testing.T) {
	b, err := os.ReadFile("arch/PKGBUILD")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	top := regexp.MustCompile(`(?m)^depends=\((.*)\)`).FindStringSubmatch(src)
	if top == nil || !strings.Contains(" "+top[1]+" ", " bash-completion ") {
		t.Errorf("the shared depends (used by package_dmzd) lacks bash-completion: %v", top)
	}
	dmzd := regexp.MustCompile(`(?ms)^package_dmzd\(\) \{\n(.*?)^\}`).FindStringSubmatch(src)
	if dmzd == nil || !strings.Contains(dmzd[1], `"${depends[@]}"`) {
		t.Fatal("package_dmzd() no longer takes the shared depends")
	}
	if !strings.Contains(dmzd[1], "bash-completion/completions") {
		t.Error("package_dmzd() installs no completion scripts")
	}
	tools := regexp.MustCompile(`(?ms)^package_dmzd-tools\(\) \{\n(.*?)^\}`).FindStringSubmatch(src)
	if tools == nil || !regexp.MustCompile(`(?m)^\s*optdepends=\(.*bash-completion`).MatchString(tools[1]) {
		t.Error("dmzd-tools does not offer bash-completion (optdepends)")
	}
	d, err := os.ReadFile("deps.tsv")
	if err != nil {
		t.Fatal(err)
	}
	row := ""
	for _, l := range strings.Split(string(d), "\n") {
		if strings.HasPrefix(l, "core\tbash-completion") {
			row = l
		}
	}
	if c := strings.Split(row, "\t"); len(c) < 7 || c[2] != "bash-completion" || c[3] != "bash-completion" || c[5] != "bash-completion" {
		t.Errorf("deps.tsv has no core bash-completion row for arch, debian and fedora: %q", row)
	}
}
