// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/overview"
)

// R-API-27: GET /v1/overview serves the zones of the document on disk with their rates, needs only scope read, is in the OpenAPI document, and answers
// 503 on a daemon that does not sample.
func TestOverview_RAPI27_ZonesOfTheDocumentScopeRead(t *testing.T) {
	s, _ := newService(t)
	h := Handler(s)
	if code, _ := call(t, h, "GET", OverviewPath, ""); code != 503 {
		t.Errorf("without a history: %d, want 503", code)
	}

	root := t.TempDir()
	set := func(ifc string, rx, tx string) {
		d := filepath.Join(root, "sys/class/net", ifc, "statistics")
		_ = os.MkdirAll(d, 0o755)
		_ = os.WriteFile(filepath.Join(d, "rx_bytes"), []byte(rx), 0o644)
		_ = os.WriteFile(filepath.Join(d, "tx_bytes"), []byte(tx), 0o644)
	}
	r := &overview.Reader{Root: root, Statfs: func(string) (overview.Disk, error) { return overview.Disk{Size: 10, Used: 4, Avail: 6}, nil }}
	s.Overview = &overview.History{}
	t0 := time.Unix(5000, 0)
	set("wan0", "0", "0")
	set("lan0", "0", "0")
	s.SampleOverview(r, t0)
	set("wan0", "8000", "800")
	set("lan0", "100", "9000")
	s.SampleOverview(r, t0.Add(10*time.Second))

	code, out := call(t, h, "GET", OverviewPath, "")
	if code != 200 {
		t.Fatalf("GET %s: %d %v", OverviewPath, code, out)
	}
	zones, _ := out["zones"].([]any)
	if len(zones) != 2 {
		t.Fatalf("zones: %v", out["zones"])
	}
	tests := []struct {
		name string
		zone int
		key  string
		want any
	}{
		{"the WAN first", 0, "zone", "wan"},
		{"on its interface", 0, "iface", "wan0"},
		{"the WAN receives 800 B/s", 0, "rx_bytes_per_second", 800.0},
		{"the LAN zone on its interface", 1, "iface", "lan0"},
		{"the LAN sends 900 B/s to its devices", 1, "tx_bytes_per_second", 900.0},
	}
	for _, tc := range tests {
		got := zones[tc.zone].(map[string]any)[tc.key]
		if l, ok := got.([]any); ok && len(l) == 1 {
			got = l[0]
		}
		if got != tc.want {
			t.Errorf("%s: %s = %v, want %v", tc.name, tc.key, got, tc.want)
		}
	}
	if n, _ := zones[1].(map[string]any)["zone"].(string); n == "" {
		t.Errorf("the LAN zone has no name: %v", zones[1])
	}
	if d, _ := out["disks"].([]any); len(d) != 1 {
		t.Errorf("disks: %v", out["disks"])
	}

	if got := needScope("GET", OverviewPath); got != "read" {
		t.Errorf("scope %q, want read", got)
	}
	_, spec := call(t, h, "GET", "/v1/openapi.json", "")
	op, _ := spec["paths"].(map[string]any)[OverviewPath].(map[string]any)
	if get, _ := op["get"].(map[string]any); get == nil || get["x-scope"] != "read" {
		t.Errorf("the OpenAPI document lacks GET %s with x-scope read: %v", OverviewPath, op)
	}
}
