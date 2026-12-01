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
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// haBGPSection: one neighbor that takes the connected networks, under the HA example (gateway-ha-vpn: LAN 10.10.0.0/24, VIP 10.10.0.254).
const haBGPSection = `
schema_version: 2
routing:
  bgp:
    enabled: true
    asn: 64512
    standby_prepend: 3
    neighbors:
      - {name: core0, address: 10.10.0.3, asn: 64513, source: lan0, redistribute: [connected]}
`

// haBGPPlan renders the HA example with BGP for the given role.
func haBGPPlan(t *testing.T, role string) *plan.Plan {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(b), "role: primary", "role: "+role, 1) + haBGPSection
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return Render(m)
}

// R-RTG-8: under HA both nodes speak BGP; the export prepends the local AS while the node is the standby and announces the VIP as the next hop; the
// role file follows the configured role; the gate script rewrites it on a state change and reloads BIRD; nothing is disabled (no `disabled yes`, and the
// protocol names stay outside the `dmz_*` glob of the gate).
func TestRouting_RRTG8_RendersTheStandbyPreference(t *testing.T) {
	for _, tc := range []struct{ role, standby string }{{"primary", "false"}, {"secondary", "true"}} {
		t.Run(tc.role, func(t *testing.T) {
			p := haBGPPlan(t, tc.role)
			rf := p.File(birdRouting)
			if rf == nil {
				t.Fatal("no routing file")
			}
			for _, want := range []string{
				`include "/etc/bird/dmz-role.conf";`,
				"protocol bgp dmzbgp_core0 {",
				"if DMZ_STANDBY then {",
				"bgp_next_hop = 10.10.0.254;",
				"if source ~ [ RTS_DEVICE ] then accept;",
			} {
				if !strings.Contains(rf.Content, want) {
					t.Errorf("the routing file lacks %q", want)
				}
			}
			if n := strings.Count(rf.Content, "bgp_path.prepend(64512);"); n != 3 {
				t.Errorf("%d prepends, want standby_prepend = 3", n)
			}
			if strings.Contains(rf.Content, "disabled yes") || strings.Contains(rf.Content, "next hop self") {
				t.Error("BGP is gated off or uses next hop self under HA")
			}
			if regexp.MustCompile(`protocol \w+ dmz_`).MatchString(rf.Content) {
				t.Error("a BGP protocol matches the gate's dmz_* glob")
			}
			role := p.File(birdRole)
			if role == nil || role.Content != "define DMZ_STANDBY = "+tc.standby+";\n" {
				t.Errorf("role file = %v, want standby %s", role, tc.standby)
			}
			if !role.CreateOnly { // Q-RTG-5: the gate owns the content
				t.Error("the role file is not create-only")
			}
			// the role file is written before the routing file that includes it
			ri, gi := -1, -1
			for i, f := range p.Files {
				switch f.Path {
				case birdRole:
					ri = i
				case birdRouting:
					gi = i
				}
			}
			if ri < 0 || ri > gi {
				t.Errorf("role file at %d, routing file at %d: the role file must come first", ri, gi)
			}
			gate := p.File(BirdGateScript)
			if gate == nil || !strings.Contains(gate.Content, "DMZ_STANDBY") || !strings.Contains(gate.Content, "birdc configure") || !strings.Contains(gate.Content, "mv /etc/bird/dmz-role.conf.new /etc/bird/dmz-role.conf") {
				t.Errorf("the gate script does not rewrite the role file and reload:\n%v", gate)
			}
			// rig run 503: keepalived runs the notify script with a restrictive umask, the role file came out unreadable by BIRD's own user ("Unable to open included
			// file /etc/bird/dmz-role.conf: Permission denied") and the reload kept the old prepend; the gate sets the umask before it writes the file
			if u, w := strings.Index(gate.Content, "umask 022"), strings.Index(gate.Content, "printf 'define DMZ_STANDBY"); u < 0 || w < 0 || u > w {
				t.Errorf("the gate script does not set umask 022 before it writes the role file:\n%v", gate)
			}
			// rig run 500: the role file followed the VRRP state but the core's path did not change, and the gate said nothing about its reload; the result goes to the journal
			if !strings.Contains(gate.Content, "birdc configure 2>&1 | logger -t dmz-bird-gate") || !strings.Contains(gate.Content, `logger -t dmz-bird-gate "role file: DMZ_STANDBY=$STANDBY (VRRP state $STATE)"`) {
				t.Errorf("the gate script does not log the role it wrote and what BIRD answered to the reload:\n%v", gate)
			}
		})
	}
}

// R-RTG-8: a pair without BGP gets the gate it always had, and no role file.
func TestRouting_RRTG8_NoBGPNoRoleFile(t *testing.T) {
	m := adminModel(t, "primary", "")
	p := Render(m)
	if p.File(birdRole) != nil {
		t.Error("a pair without BGP gets a role file")
	}
	if g := p.File(BirdGateScript); g != nil && strings.Contains(g.Content, "DMZ_STANDBY") {
		t.Error("the gate of a pair without BGP writes a role file")
	}
}

// R-RTG-8, R-RTG-2: the HA rendering parses under a real bird (with the role file in place).
func TestRouting_RRTG8_BirdParses(t *testing.T) {
	bin, err := exec.LookPath("bird")
	if err != nil {
		t.Skip("bird is not installed")
	}
	p := haBGPPlan(t, "secondary")
	dir := t.TempDir()
	roleFile := filepath.Join(dir, "role.conf")
	if err := os.WriteFile(roleFile, []byte(p.File(birdRole).Content), 0o644); err != nil {
		t.Fatal(err)
	}
	inc := filepath.Join(dir, "dmz-routing.conf")
	if err := os.WriteFile(inc, []byte(strings.ReplaceAll(p.File(birdRouting).Content, birdRole, roleFile)), 0o644); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "bird.conf")
	if err := os.WriteFile(conf, []byte("router id 10.10.0.2;\nprotocol device {}\ninclude \""+inc+"\";\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "-p", "-c", conf).CombinedOutput(); err != nil {
		t.Fatalf("bird -p: %v\n%s\n%s", err, out, p.File(birdRouting).Content)
	}
}

// R-RTG-8: BGP under HA with no bird: block still runs the gate on every VRRP state change, because the gate rewrites the role file (rig run 475: a promoted standby kept its
// AS-path prepend because notify.sh never called the gate). Without BGP and without bird the notify script does not mention it.
func TestRouting_RRTG8_NotifyCallsTheGate(t *testing.T) {
	p := haBGPPlan(t, "secondary")
	n := p.File("/usr/lib/dmz/ha/notify.sh")
	if n == nil || !strings.Contains(n.Content, "[ -x /usr/lib/dmz/ha/bird-gate.sh ] && /usr/lib/dmz/ha/bird-gate.sh") {
		t.Fatalf("the notify script must call the gate:\n%v", n)
	}
	m := routingModel(t, "")
	if f := Render(m).File("/usr/lib/dmz/ha/notify.sh"); f != nil && strings.Contains(f.Content, "bird-gate") {
		t.Error("no BGP and no bird: no gate call")
	}
}

// R-RTG-8, report-71: bird's own start and reload run the gate, which rewrites /etc/bird/dmz-role.conf; bird.service is sandboxed with a read-only /etc on the
// rig (run 917: "bird-gate.sh: line 9: /etc/bird/dmz-role.conf.new: Read-only file system"), so the drop-in runs the gate with full privileges ("+"), outside
// the unit's sandbox and user, and still ignores its exit status ("-").
func TestRouting_RRTG8_GateRunsOutsideBirdsSandbox(t *testing.T) {
	cases := []struct {
		name string
		plan func(t *testing.T) *plan.Plan
	}{
		{"bgp under HA", func(t *testing.T) *plan.Plan { return haBGPPlan(t, "secondary") }},
		{"bgp under HA, primary", func(t *testing.T) *plan.Plan { return haBGPPlan(t, "primary") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.plan(t).File(birdDropin)
			if f == nil {
				t.Fatal("no bird drop-in")
			}
			for _, want := range []string{"\nExecStartPost=-+" + BirdGateScript + "\n", "\nExecReload=-+" + BirdGateScript + "\n"} {
				if !strings.Contains(f.Content, want) {
					t.Errorf("drop-in lacks %q:\n%s", strings.TrimSpace(want), f.Content)
				}
			}
		})
	}
}
