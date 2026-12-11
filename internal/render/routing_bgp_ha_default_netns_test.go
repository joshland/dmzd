// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// R-RTG-7, R-RTG-8. TestRouting_RRTG7_HAPairOriginatesTheDefaultInNetns: an HA pair whose neighbor has default_originate announces 0.0.0.0/0
// from both nodes, the VIP as its next hop, the standby's with the prepends, so the core's default follows the MASTER (field question,
// 2026-12-11: "we have stopped reciving the default routes from the dmzd cluster"). Three real BIRD instances in unprivileged namespaces.
func TestRouting_RRTG7_HAPairOriginatesTheDefaultInNetns(t *testing.T) {
	if testing.Short() {
		t.Skip("functional test: skipped with -short")
	}
	for _, bin := range []string{"bird", "birdc", "ip", "unshare", "mount"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not installed", bin)
		}
	}
	if err := exec.Command("unshare", "-Urmn", "true").Run(); err != nil {
		t.Skip("unprivileged user and network namespaces are not available")
	}
	b, _ := os.ReadFile("../../reference/examples/gateway-ha-vpn.yml")
	sec := strings.Replace(haBGPSection, "redistribute: [connected]}", "redistribute: [connected], default_originate: true}", 1)
	doc, err := config.Parse([]byte(string(b) + sec))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, _ := model.Resolve(doc)
	p := Render(m)
	routing := strings.ReplaceAll(p.File(birdRouting).Content, `include "`+birdRole+`";`, "")
	dir := t.TempDir()
	w := func(n, c string) { os.WriteFile(filepath.Join(dir, n), []byte(c), 0o644) }
	w("a.role", "define DMZ_STANDBY = false;\n")
	w("b.role", "define DMZ_STANDBY = true;\n")
	w("a.conf", haNode(routing, "a.role", "10.10.0.1"))
	w("b.conf", haNode(strings.ReplaceAll(routing, "local 10.10.0.1 as", "local 10.10.0.2 as"), "b.role", "10.10.0.2"))
	w("c.conf", `router id 10.10.0.3;
log stderr all;
protocol device {}
protocol bgp pa { local 10.10.0.3 as 64513; neighbor 10.10.0.1 as 64512; ipv4 { import all; export none; }; }
protocol bgp pb { local 10.10.0.3 as 64513; neighbor 10.10.0.2 as 64512; ipv4 { import all; export none; }; }
`)
	w("run.sh", strings.Replace(haNsScript, "birdc -s c.ctl show route 10.10.0.0/24 all > before.route", "birdc -s c.ctl show route 0.0.0.0/0 all > before.route", 1))
	cmd := exec.Command("timeout", "90", "unshare", "-Urmn", "bash", "run.sh")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	r, _ := os.ReadFile(filepath.Join(dir, "before.route"))
	al, _ := os.ReadFile(filepath.Join(dir, "a.log"))
	if err != nil {
		t.Fatalf("namespace run: %v\n%s", err, out)
	}
	route := string(r)
	dump := "--- core: show route 0.0.0.0/0 all\n" + route + "--- a log\n" + string(al)
	if !strings.Contains(route, "[pa ") || !strings.Contains(route, "[pb ") {
		t.Errorf("the core does not have the default from both nodes\n%s", dump)
	}
	if !strings.Contains(route, "10.10.0.254") {
		t.Errorf("the default's next hop is not the VIP\n%s", dump)
	}
	if !regexp.MustCompile(`0\.0\.0\.0/0\s+unicast \[pa [^\]]*\] \*`).MatchString(route) {
		t.Errorf("the best default is not the primary's\n%s", dump)
	}
}
