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

// R-API-15 (Q-API-4): dmzd offers dmzd-prometheus, which depends on the exporter, ships the drop-in (127.0.0.1 only, the default collectors
// off), enables the exporter on install and stops it on removal (without the drop-in it would listen everywhere).
func TestPKGBUILD_RAPI15_DmzdPrometheusSetsUpTheExporter(t *testing.T) {
	b, err := os.ReadFile("arch/PKGBUILD")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if !strings.Contains(src, "'dmzd-prometheus: ") {
		t.Error("dmzd does not offer dmzd-prometheus")
	}
	names := regexp.MustCompile(`(?m)^pkgname=\((.*?)\)`).FindStringSubmatch(src)
	if names == nil || !strings.Contains(" "+names[1]+" ", " dmzd-prometheus ") {
		t.Fatalf("dmzd-prometheus is not in pkgname: %v", names)
	}
	m := regexp.MustCompile(`(?ms)^package_dmzd-prometheus\(\) \{\n(.*?)^\}`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("package_dmzd-prometheus() is missing")
	}
	for _, want := range []string{"prometheus-node-exporter)", `"dmzd=$pkgver-$pkgrel"`, "install=dmzd-prometheus.install", `prometheus-node-exporter.service.d/dmzd.conf"`} {
		if !strings.Contains(m[1], want) {
			t.Errorf("package_dmzd-prometheus lacks %q", want)
		}
	}
	dm := regexp.MustCompile(`(?ms)^package_dmzd\(\) \{\n(.*?)^\}`).FindStringSubmatch(src)
	if dm != nil && strings.Contains(dm[1], "prometheus-node-exporter.service.d") {
		t.Error("dmzd itself installs the exporter's drop-in; only dmzd-prometheus does")
	}
	d, err := os.ReadFile("arch/node-exporter-dmzd.conf")
	if err != nil {
		t.Fatal(err)
	}
	dropin := string(d)
	for _, want := range []string{"ExecStart=\n", "--web.listen-address=127.0.0.1:9100", "--collector.disable-defaults", "device-exclude=^(lo|veth.*)$$ "} {
		if !strings.Contains(dropin, want) {
			t.Errorf("the drop-in lacks %q", want)
		}
	}
	if strings.Contains(dropin, "0.0.0.0") || strings.Contains(dropin, "--web.listen-address=:") {
		t.Error("the drop-in must not listen beyond localhost")
	}
	in, err := os.ReadFile("arch/dmzd-prometheus.install")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"enable --now prometheus-node-exporter.service", "pre_remove", "disable --now prometheus-node-exporter.service", "daemon-reload"} {
		if !strings.Contains(string(in), want) {
			t.Errorf("dmzd-prometheus.install lacks %q", want)
		}
	}
}
