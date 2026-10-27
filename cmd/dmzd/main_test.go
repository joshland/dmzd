// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRender_WritesGoldenLayout(t *testing.T) {
	out := t.TempDir()
	devnull, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	cfg := filepath.Join("..", "..", "reference", "examples", "gateway-standalone.yml")
	if rc := run([]string{"render", "--config", cfg, "--out", out}, devnull, devnull); rc != 0 {
		t.Fatalf("render exited %d", rc)
	}
	if _, err := os.Stat(filepath.Join(out, "plan.json")); err != nil {
		t.Error(err)
	}
}

func TestRender_RefusesInvalid(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.yml")
	if err := os.WriteFile(bad, []byte("hostname: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	devnull, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if rc := run([]string{"render", "--config", bad, "--out", t.TempDir()}, devnull, devnull); rc != 1 {
		t.Errorf("exit %d, want 1", rc)
	}
}
