// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
