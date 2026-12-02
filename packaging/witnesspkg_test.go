// SPDX-License-Identifier: GPL-2.0-only

package packaging

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// R-SW-29 (WITNESS-PLAN p1): the witness is its own package for a small box: static, nothing enabled, conflicts with dmzd, on the architectures a Pi runs, built from the same unit.
func TestWitnessPackage_RSW29_SeparateStaticAndNotEnabled(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	script := read("ci/build-witness-pkgs.sh")
	for _, want := range []string{"CGO_ENABLED=0", "armhf", "arm64", "amd64", "armv6", "armv7", "Conflicts: dmzd", "packaging/arch/dmzd-witness.service", "ar rc"} {
		if !strings.Contains(script, want) {
			t.Errorf("build-witness-pkgs.sh lacks %q", want)
		}
	}
	for _, bad := range []string{"systemctl enable", "systemctl start", "enable --now"} {
		if strings.Contains(script, bad) {
			t.Errorf("the package must not enable or start the witness: %q", bad)
		}
	}
	pb := read("arch/witness/PKGBUILD")
	for _, want := range []string{"pkgname=dmzd-witness", "armv7h", "aarch64", "x86_64", "conflicts=(dmzd)", "CGO_ENABLED=0", "dmzd-witness.service"} {
		if !strings.Contains(pb, want) {
			t.Errorf("arch/witness/PKGBUILD lacks %q", want)
		}
	}
	ver := regexp.MustCompile(`(?m)^pkgver=(\S+)`)
	if a, b := ver.FindStringSubmatch(read("arch/PKGBUILD")), ver.FindStringSubmatch(pb); a == nil || b == nil || a[1] != b[1] {
		t.Errorf("pkgver of the witness package (%v) must equal the dmzd PKGBUILD's (%v)", b, a)
	}
	if !strings.Contains(read("../.forgejo/workflows/testing.yml"), "build-witness-pkgs.sh") {
		t.Error("CI does not cross-compile the witness package")
	}
	if !strings.Contains(read("witness/witness.env.example"), "DMZD_WITNESS_PAIR=") {
		t.Error("the env example names the pair")
	}
}
