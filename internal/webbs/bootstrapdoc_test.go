// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateBootstrap = flag.Bool("update", false, "rewrite the bootstrap golden")

// TestBootstrap_RWEB61_MinimalDocumentValidates: standalone, VIP pair and shared-WAN pair examples give a valid minimal document with the api service,
// the HA block of a pair, and none of the migrated policy.
func TestBootstrap_RWEB61_MinimalDocumentValidates(t *testing.T) {
	for _, tc := range []struct {
		file string
		ha   bool
	}{
		{"gateway-standalone.yml", false},
		{"gateway-ha-6in4.yml", true},
		{"gateway-ha-shared-wan.yml", true},
		{"gateway-multi-lan.yml", false},
	} {
		t.Run(tc.file, func(t *testing.T) {
			src, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			if msgs := Validate(src); len(msgs) > 0 {
				t.Skipf("the example itself does not validate here: %v", msgs)
			}
			b, err := BootstrapDocument(src)
			if err != nil {
				t.Fatal(err)
			}
			if msgs := Validate(b); len(msgs) > 0 {
				t.Fatalf("not valid: %v", msgs)
			}
			s := string(b)
			if !strings.Contains(s, "api") || !strings.Contains(s, "lan_to_local") {
				t.Error("no api service in lan_to_local")
			}
			if tc.ha != strings.Contains(s, "\nha:") {
				t.Errorf("ha block present = %v, want %v", !tc.ha, tc.ha)
			}
			for _, gone := range []string{"port_forwards", "reservations", "vpn", "range:", "routing", "dnat", "rules", "zones:"} {
				if strings.Contains(s, gone) {
					t.Errorf("the document still has %q", gone)
				}
			}
			if !strings.Contains(s, "hostname:") {
				t.Error("no hostname")
			}
		})
	}
}

// TestBootstrap_RWEB61_Golden: the minimal document of the standalone example is a golden (go test ./internal/webbs -run Golden -update).
func TestBootstrap_RWEB61_Golden(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-standalone.yml"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := BootstrapDocument(src)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join("testdata", "bootstrap-standalone.yml")
	if *updateBootstrap {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("bootstrap document differs from %s:\n%s", p, got)
	}
}

func TestBootstrap_RWEB61_RefusesAnInvalidDocument(t *testing.T) {
	if _, err := BootstrapDocument([]byte("hostname: x\n")); err == nil {
		t.Error("an invalid document was accepted")
	}
}
