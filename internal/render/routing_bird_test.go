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

// R-RTG-11 (owner, 2026-11-16: "bird should be native but not required for operation"): with `routing:` and no `bird:` block dmzd owns BIRD's main configuration: it renders
// /etc/bird/dmz-bird.conf (validated, with the router id, the kernel protocol that installs BGP and OSPF routes and both included files), starts the unit, and renders no
// example to copy; with a `bird:` block the operator's file is left alone and the example is still there. A real `bird -p` parses the native file together with its includes.
func TestBirdNative_RRTG11_MainConfig(t *testing.T) {
	m := routingModel(t, bgpSample)
	pl := Render(m)
	f := pl.File(birdNative)
	if f == nil {
		t.Fatal("no native main configuration")
	}
	for _, want := range []string{"router id 10.10.0.1;", "protocol kernel dmz_kernel {", "export where source ~ [ RTS_BGP, RTS_OSPF", `include "/etc/bird/dmz-routing.conf";`, `include "/etc/bird/dmz-vpn.conf";`, `interface "lan0";`} {
		if !strings.Contains(f.Content, want) {
			t.Errorf("the native main configuration lacks %q\n%s", want, f.Content)
		}
	}
	if f.Validate != "bird -p -c %s" {
		t.Errorf("validated: %q", f.Validate)
	}
	// the files are installed in plan order and the main file is validated when it is installed: the files it includes must come first (rig run 476)
	idx := map[string]int{}
	for i, x := range pl.Files {
		idx[x.Path] = i
	}
	for _, inc := range []string{birdRouting, birdInclude} {
		if idx[inc] > idx[birdNative] {
			t.Errorf("%s is installed after the main file that includes and validates it", inc)
		}
	}
	if pl.File(birdExample) != nil {
		t.Error("native: no example to copy")
	}
	var svc *plan.Service
	for i := range pl.Services {
		if pl.Services[i].Name == "bird.service" {
			svc = &pl.Services[i]
		}
	}
	if svc == nil || svc.State == nil || *svc.State != "started" {
		t.Errorf("native: bird.service is started: %+v", svc)
	}
	if bin, err := exec.LookPath("bird"); err == nil {
		dir := t.TempDir()
		// the includes by absolute path: parse a copy that names the temp files
		write := func(name, body string) string {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			return p
		}
		rt := write("routing.conf", pl.File(birdRouting).Content)
		vp := write("vpn.conf", pl.File(birdInclude).Content)
		main := strings.NewReplacer(birdRouting, rt, birdInclude, vp).Replace(f.Content)
		if out, err := exec.Command(bin, "-p", "-c", write("main.conf", main)).CombinedOutput(); err != nil {
			t.Errorf("bird -p refuses the native main configuration: %v\n%s\n%s", err, out, main)
		}
	}
	// a bird: block means the operator's file: no native file, the example stays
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
	pv := Render(mv)
	if pv.File(birdNative) != nil || pv.File(birdExample) == nil {
		t.Error("with a bird: block dmzd renders no main configuration and keeps the example")
	}
}
