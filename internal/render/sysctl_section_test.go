// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

const sysctlConf = "/etc/sysctl.d/90-dmz.conf"

// sysctlBase is a complete standalone document at the given schema version, without a sysctl section.
func sysctlBase(t *testing.T, v int) string {
	t.Helper()
	b, err := testutil.ReadExample(filepath.Join("..", "..", "examples", "standalone", "node.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Replace(string(b), "schema_version: 1", "schema_version: "+strconv.Itoa(v), 1) + "\n"
}

func renderSysctlYAML(t *testing.T, yml string) string {
	t.Helper()
	doc, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := fileText(Render(m), sysctlConf)
	return s
}

// Q-CFG-4. TestSysctlSection_QCFG4_Groups: tunable keys the renderer writes change in place, the others follow as a block, per-interface keys
// and dangerous keys come last, and the dangerous block is the final one.
func TestSysctlSection_QCFG4_Groups(t *testing.T) {
	base := sysctlBase(t, 2) + "sysctl:\n"
	tests := []struct {
		name, yml string
		want      []string // lines that must appear, in this order
		not       []string
	}{
		{"written key replaced in place", base + "  tuning: {net.core.netdev_max_backlog: 8000}\n",
			[]string{"net.core.netdev_max_backlog = 8000", "net.core.netdev_budget = 600"}, []string{"= 5000"}},
		{"unwritten tunable gets its default", base + "  tuning: {net.core.rmem_max: 4194304}\n",
			[]string{"# sysctl section (Q-CFG-4)", "-net.core.rmem_max = 4194304", "-net.core.wmem_max = 212992"}, nil},
		{"per-interface keys all written", base + "  interfaces: {lan0: {ipv6: {accept_ra: 2}}}\n",
			[]string{"-net.ipv6.conf.lan0.disable_ipv6 = 0", "-net.ipv6.conf.lan0.accept_ra = 2", "-net.ipv6.conf.lan0.forwarding = 0", "-net.ipv6.conf.lan0.addr_gen_mode = 0"}, nil},
		{"dangerous last and sorted", base + "  dangerous: {net.ipv4.tcp_fastopen: 3, net.ipv4.conf.all.rp_filter: 2}\n  tuning: {net.core.rmem_max: 4194304}\n",
			[]string{"net.ipv4.conf.all.rp_filter = 1", "-net.core.rmem_max = 4194304", "# dangerous overrides (Q-CFG-4): the admin takes the risk",
				"-net.ipv4.conf.all.rp_filter = 2", "-net.ipv4.tcp_fastopen = 3"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := renderSysctlYAML(t, tc.yml)
			pos := 0
			for _, w := range tc.want {
				i := strings.Index(got[pos:], w)
				if i < 0 {
					t.Fatalf("missing or out of order %q in\n%s", w, got)
				}
				pos += i + len(w)
			}
			for _, n := range tc.not {
				if strings.Contains(got, n) {
					t.Errorf("unexpected %q in\n%s", n, got)
				}
			}
		})
	}
}

// Q-CFG-4. TestSysctlSection_QCFG4_V1Identical: v1, and v2 without a section or with an empty one, render the same bytes.
func TestSysctlSection_QCFG4_V1Identical(t *testing.T) {
	v1 := renderSysctlYAML(t, sysctlBase(t, 1))
	for name, yml := range map[string]string{
		"v2 without section": sysctlBase(t, 2),
		"v2 empty section":   sysctlBase(t, 2) + "sysctl: {tuning: {}}\n",
	} {
		if got := renderSysctlYAML(t, yml); got != v1 {
			t.Errorf("%s: %s", name, firstDiffText(v1, got))
		}
	}
}

func firstDiffText(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			return "first difference at line " + strconv.Itoa(i+1) + ": want " + a + ", got " + b
		}
	}
	return "equal"
}

// Q-CFG-4. TestSysctlSection_QCFG4_Golden: a v2 example with all three groups renders the golden bytes (internal/render/testdata/sysctl-v2).
func TestSysctlSection_QCFG4_Golden(t *testing.T) {
	dir := filepath.Join("testdata", "sysctl-v2")
	doc, err := config.Load(filepath.Join(dir, "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := fileText(Render(m), sysctlConf)
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(filepath.Join(dir, "90-dmz.conf"), []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(filepath.Join(dir, "90-dmz.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("90-dmz.conf: %s", firstDiffText(string(want), got))
	}
}

// Q-HA-9. TestSysctlSection_QHA9_LinkLocalGolden: link-local mode adds the HA interface's IPv6 keys with a comment; the admin's addr_gen_mode wins.
func TestSysctlSection_QHA9_LinkLocalGolden(t *testing.T) {
	dir := filepath.Join("testdata", "sysctl-linklocal")
	doc, err := config.Load(filepath.Join(dir, "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := fileText(Render(m), sysctlConf)
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(filepath.Join(dir, "90-dmz.conf"), []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(filepath.Join(dir, "90-dmz.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("90-dmz.conf: %s", firstDiffText(string(want), got))
	}
	for _, line := range []string{"-net.ipv6.conf.ha0.addr_gen_mode = 2", "-net.ipv6.conf.ha0.accept_ra = 0", "-net.ipv6.conf.ha0.disable_ipv6 = 0"} {
		if !strings.Contains(got, line) {
			t.Errorf("missing %q", line)
		}
	}
	if strings.Contains(got, "addr_gen_mode = 0") {
		t.Error("the admin's addr_gen_mode must win over the automatic value")
	}
}

// Q-HA-9. TestSysctlSection_QHA9_HeartbeatInterfaceOnlyEnablesIPv6: a heartbeat interface other than the HA link gets disable_ipv6 = 0 and nothing else
// (it is usually the LAN: forwarding and accept_ra stay as configured); an admin value for it wins.
func TestSysctlSection_QHA9_HeartbeatInterfaceOnlyEnablesIPv6(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "sysctl-linklocal", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	base := strings.Replace(string(b), "link: {kind: dedicated}", "link: {kind: dedicated, heartbeat_interfaces: [lan0, wan0]}", 1)
	base = strings.Replace(base, "sysctl:\n  interfaces:\n", "sysctl:\n  interfaces:\n    wan0:\n      ipv6: {disable: true}\n", 1)
	got := renderSysctlYAML(t, base)
	if !strings.Contains(got, "net.ipv6.conf.lan0.disable_ipv6 = 0") {
		t.Errorf("lan0 (heartbeat interface) must get disable_ipv6 = 0:\n%s", got)
	}
	if strings.Contains(got, "net.ipv6.conf.wan0.disable_ipv6 = 0") || !strings.Contains(got, "net.ipv6.conf.wan0.disable_ipv6 = 1") {
		t.Errorf("the admin's disable_ipv6 on wan0 must win:\n%s", got)
	}
	for _, k := range []string{"lan0.forwarding", "lan0.accept_ra", "lan0.addr_gen_mode"} {
		if strings.Contains(got, "net.ipv6.conf."+k) {
			t.Errorf("%s must not be set automatically:\n%s", k, got)
		}
	}
}
