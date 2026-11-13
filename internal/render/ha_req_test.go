// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func renderExample(t *testing.T, name string) *plan.Plan {
	t.Helper()
	doc, err := config.Load(filepath.Join("..", "..", "reference", "examples", name+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return Render(m)
}

func fileText(p *plan.Plan, path string) (string, bool) {
	s, ok := p.Snapshot()[plan.FileName(path)]
	return string(s), ok
}

// R-HA-3. TestHA_RHA3_StandaloneEmitsNothing: without ha.enabled no HA file is rendered; with it keepalived.conf is.
func TestHA_RHA3_StandaloneEmitsNothing(t *testing.T) {
	for _, ex := range []string{"gateway-standalone", "gateway-multi-lan", "gateway-vlan"} {
		q := renderExample(t, ex)
		for path := range haFiles {
			if _, ok := fileText(q, path); ok {
				t.Errorf("%s: standalone config renders %s", ex, path)
			}
		}
	}
	if _, ok := fileText(renderExample(t, "gateway-ha-vpn"), "/etc/keepalived/keepalived.conf"); !ok {
		t.Error("HA example does not render keepalived.conf")
	}
}

// R-HA-7. TestHA_RHA7_Dropin: the keepalived drop-in orders after conntrackd; a shared WAN adds the guard and the STOP hook.
func TestHA_RHA7_Dropin(t *testing.T) {
	const path = "/etc/systemd/system/keepalived.service.d/dmz-ha.conf"
	tests := []struct {
		example string
		want    []string
		absent  []string
	}{
		{"gateway-ha-vpn",
			[]string{"Wants=conntrackd.service dmz-ha-guard.service\n", "After=conntrackd.service dmz-ha-guard.service network-online.target\n", "ExecStartPre=/usr/bin/mkdir -p /run/dmz"},
			[]string{"wan.sh STOP"}}, // Q-HA-27: a VIP pair names the key, so its guard runs (R-HA-33)
		{"gateway-ha-shared-wan",
			[]string{"Wants=conntrackd.service dmz-ha-guard.service", "ExecStopPost=-/usr/lib/dmz/ha/wan.sh STOP"},
			nil},
	}
	for _, tc := range tests {
		t.Run(tc.example, func(t *testing.T) {
			got, ok := fileText(renderExample(t, tc.example), path)
			if !ok {
				t.Fatal("drop-in not rendered")
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in\n%s", w, got)
				}
			}
			for _, a := range tc.absent {
				if strings.Contains(got, a) {
					t.Errorf("unexpected %q in\n%s", a, got)
				}
			}
		})
	}
}

// R-HA-8. TestHA_RHA8_SecretPlaceholder: only keepalived.conf carries the @@HA_SECRET@@ placeholder, never the secret.
func TestHA_RHA8_SecretPlaceholder(t *testing.T) {
	p := renderExample(t, "gateway-ha-vpn")
	n := 0
	for name, b := range p.Snapshot() {
		if name != "plan.json" && strings.Contains(string(b), "@@HA_SECRET@@") {
			n++
			if !strings.HasSuffix(name, "keepalived.conf") {
				t.Errorf("%s carries the secret placeholder", name)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d files carry @@HA_SECRET@@, want 1", n)
	}
}

// R-HA-1, R-HA-2. TestHA_RHA1_RHA2_Refused: the refused HA combinations give the formula's texts.
func TestHA_RHA1_RHA2_Refused(t *testing.T) {
	tests := []string{"ha-bird", "misc-flowtable-ha", "multi-ha", "ha-missing", "ha-same", "ha-iface"}
	for _, name := range tests {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join("..", "..", "reference", "golden_errors")
			doc, err := config.Load(filepath.Join(dir, name+".yml"))
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join(dir, name+".errors"))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(validate.Validate(doc), "\n") + "\n"
			if got != string(want) {
				t.Errorf("errors differ:\n got: %q\nwant: %q", got, want)
			}
		})
	}
}

// haSiteModel is gateway-ha-vpn (HA, a site peer with an endpoint) (a schema 2 document, Q-HA-23).
func haSiteModel(t *testing.T) *model.Model {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-ha-vpn.yml"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// R-HA-9, Q-HA-6. TestHA_RHA9_QHA6_SiteGate: a v2 HA document with an endpoint site peer marks it ha_gated, names the state file and has the
// notify script reload the namespace. (A v1 document with HA is refused since Q-HA-23, R-HA-32, so there is no v1 side to compare.)
func TestHA_RHA9_QHA6_SiteGate(t *testing.T) {
	{
		const v2 = true
		m := haSiteModel(t)
		if len(m.Namespaces) == 0 {
			t.Fatal("no namespaces")
		}
		var site bool
		for _, ns := range m.Namespaces {
			for _, tn := range ns.Tunnels {
				for _, p := range tn.Peers {
					site = site || (p.Site() && p.Endpoint != nil && *p.Endpoint != "")
				}
			}
		}
		if !site {
			t.Skip("example has no site peer with an endpoint")
		}
		p := Render(m)
		notify, _ := fileText(p, "/usr/lib/dmz/ha/notify.sh")
		state := ""
		for _, ns := range m.Namespaces {
			s, _ := fileText(p, "/etc/dmz/vpn/"+ns.Name+".json")
			state += s
		}
		gated := strings.Contains(state, `"ha_gated": true`) && strings.Contains(state, `"ha_state_file": "/run/dmz/ha.state"`)
		reload := strings.Contains(notify, "systemctl --no-block reload dmz-vpn@")
		if gated != v2 || reload != v2 {
			t.Errorf("v2=%v: ha_gated=%v reload=%v", v2, gated, reload)
		}
		if got := len(m.HASiteNamespaces()) > 0; got != v2 {
			t.Errorf("v2=%v: HASiteNamespaces=%v", v2, m.HASiteNamespaces())
		}
	}
}
