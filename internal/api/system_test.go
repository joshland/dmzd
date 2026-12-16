// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"os"
	"path/filepath"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-API-28: chrony's tracking line read as the System tab shows it: synchronised to a source, not synchronised, or serving its own clock.
func TestClock_RAPI28_TrackingLine(t *testing.T) {
	tests := []struct {
		name, line string
		sync       bool
		source     string
		err        bool
	}{
		{"synchronised", "A29FC87B,162.159.200.123,3,1765800000.1,-0.000012,0.000003,0.00001,-1.2,0.001,0.02,0.01,0.002,64.4,Normal", true, "162.159.200.123", false},
		{"not synchronised", "00000000,,0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,1.0,1.0,0.0,Not synchronised", false, "", false},
		{"its own clock", "7F7F0101,,10,1765800000.1,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,Normal", false, "", false},
		{"no answer", "", false, "", true},
	}
	for _, tc := range tests {
		c := clockOf(tc.line)
		if c.Synchronised != tc.sync || c.Source != tc.source || (c.Error != "") != tc.err {
			t.Errorf("%s: %+v", tc.name, c)
		}
	}
}

// R-API-28: GET /v1/system (scope read) gives the hostname, the TZ in effect and the clock; a schema 1 box says why it has no clock reading.
func TestSystem_RAPI28_HostnameTZAndClock(t *testing.T) {
	s, cfg := newService(t)
	s.Root = t.TempDir() // not this machine's /etc/localtime
	h := Handler(s)
	if code, out := call(t, h, "GET", SystemPath, ""); code != 200 || out["hostname"] != "fw-a" || out["tz"] != "UTC0" || out["local_zone"] != nil || out["clock"].(map[string]any)["error"] == nil {
		t.Errorf("schema 1: %d %v", code, out)
	}
	// Q-TIME-2: a box whose /etc/localtime names a zone uses it without time.tz, and says so
	if err := os.MkdirAll(filepath.Join(s.Root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/zoneinfo/Europe/Berlin", filepath.Join(s.Root, "etc/localtime")); err != nil {
		t.Fatal(err)
	}
	if code, out := call(t, h, "GET", SystemPath, ""); code != 200 || out["tz"] != "Europe/Berlin" || out["local_zone"] != "Europe/Berlin" {
		t.Errorf("the box's zone: %d %v", code, out)
	}
	node, _ := os.ReadFile("../../examples/home/node.yml")
	shared, _ := os.ReadFile("../../examples/home/dmzd.yml")
	doc, err := config.Merge(node, shared)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, doc, 0o640); err != nil {
		t.Fatal(err)
	}
	run := &apply.FakeRunner{}
	run.On(`^chronyc -c tracking`, apply.Result{Stdout: "A29FC87B,time.example,2,1765800000.1,0.0001,0,0,0,0,0,0,0,64,Normal\n"})
	s.StatusRunner = run
	code, out := call(t, h, "GET", SystemPath, "")
	clock, _ := out["clock"].(map[string]any)
	if code != 200 || out["hostname"] != "homefw" || clock["synchronised"] != true || clock["source"] != "time.example" {
		t.Errorf("schema 2: %d %v", code, out)
	}
	if needScope("GET", SystemPath) != "read" {
		t.Error("GET /v1/system needs more than read")
	}
}
