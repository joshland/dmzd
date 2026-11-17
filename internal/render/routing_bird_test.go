// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// birdParse runs `bird -p` on a main config that includes the rendered file; it skips when BIRD is not installed.
func birdParse(t *testing.T, name, content string) {
	t.Helper()
	bin, err := exec.LookPath("bird")
	if err != nil {
		t.Skip("bird is not installed")
	}
	dir := t.TempDir()
	// the OSPF key file the renderer includes: a BIRD password block (design B3)
	key := filepath.Join(dir, "lan0.key")
	if err := os.WriteFile(key, []byte("password \"secret\" { id 1; algorithm hmac sha256; };\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	content = strings.ReplaceAll(content, "/etc/dmz/ospf/lan0.key", key)
	inc := filepath.Join(dir, name)
	if err := os.WriteFile(inc, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	main := "router id 10.10.0.1;\nprotocol device {}\nprotocol kernel { ipv4 { export all; }; }\ninclude \"" + inc + "\";\n"
	conf := filepath.Join(dir, "bird.conf")
	if err := os.WriteFile(conf, []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "-p", "-c", conf).CombinedOutput(); err != nil {
		t.Fatalf("bird -p: %v\n%s\n--- %s ---\n%s", err, out, name, content)
	}
}

// R-RTG-2, design B1: the rendered internal routing file is a parseable BIRD config (a real bird, when installed).
func TestRouting_RRTG2_BirdParses(t *testing.T) {
	p := Render(routingModel(t, routingSample))
	f := p.File(birdRouting)
	if f == nil {
		t.Fatal("no routing file")
	}
	birdParse(t, "dmz-routing.conf", f.Content)
}

// R-BGP-3: the include `dmz-vpn.conf` is validated with `bird -p -c` only when it holds a protocol. BIRD refuses a file without one ("No protocol is specified in
// the config file"), so a config with `routing:` or `wan.mode: bird` and no VPN peer that uses bird made every apply fail at the install of that file (the first rig run of the
// BGP phase, run 453). Checked against the real parser: a protocol-less file fails `bird -p`, which is why the plan carries no validation for it.
func TestBirdInclude_RBGP3_ValidatedOnlyWithAProtocol(t *testing.T) {
	routingOnly := Render(routingModel(t, bgpSample)).File(birdInclude)
	if routingOnly == nil {
		t.Fatal("no dmz-vpn.conf")
	}
	if strings.Contains(routingOnly.Content, "\nprotocol ") || routingOnly.Validate != "" {
		t.Errorf("a routing-only config has an include without protocols and no validation, got validate %q", routingOnly.Validate)
	}
	if _, err := exec.LookPath("bird"); err == nil {
		f := filepath.Join(t.TempDir(), "empty.conf")
		if err := os.WriteFile(f, []byte(routingOnly.Content), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("bird", "-p", "-c", f).CombinedOutput(); err == nil || !strings.Contains(string(out), "No protocol is specified") {
			t.Errorf("the premise changed: bird accepts a protocol-less file (%v, %s)", err, out)
		}
	}
	raw, err := os.ReadFile("../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	mv, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	ha := Render(mv).File(birdInclude)
	if ha == nil || !strings.Contains(ha.Content, "\nprotocol ") || ha.Validate != "bird -p -c %s" {
		t.Errorf("an include with a bird VPN peer is validated: %+v", ha)
	}
}

// R-RTG-1: with `routing:` alone BIRD's main configuration is the operator's, so the unit is enabled and its run state left alone (a service that cannot start yet must not
// fail the apply, rig run 472); with a bird VPN peer, or wan.mode or lan.mode bird, it is started as before.
func TestBirdService_RRTG1_RoutingAloneIsNotStarted(t *testing.T) {
	svc := func(m *model.Model) *plan.Service {
		for _, s := range Render(m).Services {
			if s.Name == "bird.service" {
				return &s
			}
		}
		return nil
	}
	only := svc(routingModel(t, bgpSample))
	if only == nil || !only.Enabled || only.State != nil {
		t.Errorf("routing alone: enabled, run state left alone: %+v", only)
	}
	raw, err := os.ReadFile("../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	mv, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	if v := svc(mv); v == nil || v.State == nil || *v.State != "started" {
		t.Errorf("a bird VPN peer: started: %+v", v)
	}
}
