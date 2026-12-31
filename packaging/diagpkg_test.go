// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// diagTier is the packages of the diag tier of deps.tsv for a column (2 Arch, 3 Debian, 5 Fedora), less the core tier's.
func diagTier(t *testing.T, col int) []string {
	t.Helper()
	raw, err := os.ReadFile("deps.tsv")
	if err != nil {
		t.Fatal(err)
	}
	core, out := map[string]bool{}, []string{}
	seen := map[string]bool{}
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "#") || strings.TrimSpace(l) == "" {
			continue
		}
		c := strings.Split(l, "\t")
		for _, n := range strings.Fields(c[col]) {
			n = strings.TrimSuffix(n, "?")
			if n == "-" {
				continue
			}
			if c[0] == "core" {
				core[n] = true
			}
			if c[0] == "diag" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	var keep []string
	for _, n := range out {
		if !core[n] {
			keep = append(keep, n)
		}
	}
	return keep
}

// TestPKGBUILD_RCLI100_DmzdDiagHasTheDiagTier (owner, 2026-12-31): dmzd-diag is a meta package with no files whose dependencies are exactly
// dmzd-tools and the diag tier of deps.tsv, on Arch (the PKGBUILD), Debian (control.in, filled by gen-metadata.py) and RPM (the spec's
// diag subpackage with requires-diag.inc); every tool `dmzctl diag` runs that is not in core is in the tier.
func TestPKGBUILD_RCLI100_DmzdDiagHasTheDiagTier(t *testing.T) {
	b, err := os.ReadFile("arch/PKGBUILD")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if names := regexp.MustCompile(`(?m)^pkgname=\((.*?)\)`).FindStringSubmatch(src); names == nil || !strings.Contains(" "+names[1]+" ", " dmzd-diag ") {
		t.Fatalf("dmzd-diag is not in pkgname: %v", names)
	}
	m := regexp.MustCompile(`(?ms)^package_dmzd-diag\(\) \{\n(.*?)^\}`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("package_dmzd-diag() is not in the PKGBUILD")
	}
	dep := regexp.MustCompile(`(?m)^\s*depends=\((.*)\)`).FindStringSubmatch(m[1])
	if dep == nil {
		t.Fatal("dmzd-diag has no depends")
	}
	want := append([]string{"dmzd-tools"}, diagTier(t, 2)...)
	if got := strings.Join(strings.Fields(dep[1]), " "); got != strings.Join(want, " ") {
		t.Errorf("dmzd-diag depends\n got  %s\n want %s", got, strings.Join(want, " "))
	}
	for _, l := range strings.Split(m[1], "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "install ") || strings.HasPrefix(l, "cp ") {
			t.Errorf("dmzd-diag installs files: %s", l)
		}
	}
	// the tools diag runs (internal/ctl/diag) that core does not give
	for _, tool := range []string{"lm_sensors", "pciutils", "numactl"} {
		if !strings.Contains(" "+dep[1]+" ", " "+tool+" ") {
			t.Errorf("dmzd-diag lacks %s, which dmzctl diag runs", tool)
		}
	}
	ctl, _ := os.ReadFile("debian/control.in")
	if !strings.Contains(string(ctl), "Package: dmzd-diag\nArchitecture: all\nDepends: ${misc:Depends}, dmzd-tools (= ${source:Version}), @DIAG@") {
		t.Error("debian/control.in has no dmzd-diag with @DIAG@")
	}
	spec, _ := os.ReadFile("rpm/dmzd.spec")
	for _, w := range []string{"%package diag", "%include %{dmz_inc}/requires-diag.inc", "%files diag"} {
		if !strings.Contains(string(spec), w) {
			t.Errorf("rpm/dmzd.spec lacks %q", w)
		}
	}
	if _, err := exec.LookPath("python3"); err != nil {
		return
	}
	out, err := exec.Command("python3", "-I", "gen-metadata.py", "debian").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.Contains(string(out), "Diag-Depends: "+strings.Join(diagTier(t, 3), ", ")) {
		t.Errorf("gen-metadata's Diag-Depends for Debian:\n%s", out)
	}
}
