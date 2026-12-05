// SPDX-License-Identifier: GPL-2.0-only

package applied

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheck_RCLI61_Drift(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name           string
		record         string // "" none, "bad" garbage, else the content applied
		edit           string // content written after the record
		touchOnly      bool
		noConfig       bool
		never, drifted bool
	}{
		{name: "no config", noConfig: true},
		{name: "never applied", never: true},
		{name: "garbage record", record: "bad", never: true},
		{name: "applied and untouched", record: "a: 1\n"},
		{name: "touched, same content", record: "a: 1\n", touchOnly: true},
		{name: "edited after apply", record: "a: 1\n", edit: "a: 2\n", drifted: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			cfg, rec := filepath.Join(d, "gateway.yml"), filepath.Join(d, "var/applied.json")
			if !tc.noConfig {
				body := tc.record
				if body == "" || body == "bad" {
					body = "a: 1\n"
				}
				_ = os.WriteFile(cfg, []byte(body), 0o644)
			}
			switch tc.record {
			case "":
			case "bad":
				_ = os.MkdirAll(filepath.Dir(rec), 0o755)
				_ = os.WriteFile(rec, []byte("{nope"), 0o644)
			default:
				if err := Write(cfg, rec, now.Add(-time.Hour)); err != nil {
					t.Fatal(err)
				}
				_ = os.Chtimes(cfg, now.Add(-2*time.Hour), now.Add(-2*time.Hour))
			}
			if tc.edit != "" {
				_ = os.WriteFile(cfg, []byte(tc.edit), 0o644)
			}
			if tc.touchOnly {
				_ = os.Chtimes(cfg, now, now)
			}
			s := Check(cfg, rec)
			if s.NoConfig != tc.noConfig || s.Never != tc.never || s.Drifted != tc.drifted {
				t.Fatalf("got %+v", s)
			}
			w := Wording(s, false)
			if (w == "") != (!tc.never && !tc.drifted) {
				t.Fatalf("wording %q", w)
			}
			if tc.drifted && !strings.Contains(w, "dmzctl apply --check") {
				t.Fatalf("wording lacks the commands: %q", w)
			}
		})
	}
}

// R-CFG-57. TestWrite_RCFG57_DerivedJSONBesideTheRecord: a confirmed apply writes the derived JSON document next to the record, and a document that has none
// (it does not load) still gets its record.
func TestWrite_RCFG57_DerivedJSONBesideTheRecord(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "gateway.yml")
	rec := filepath.Join(dir, "var", "applied.json")
	if err := os.WriteFile(cfg, []byte("wan: {name: wan0, mode: dhcp}\nflag: yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Write(cfg, rec, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	j, err := os.ReadFile(filepath.Join(dir, "var", "config.json"))
	if err != nil || !strings.Contains(string(j), `"flag": true`) {
		t.Fatalf("derived JSON: %v\n%s", err, j)
	}
	if err := os.WriteFile(cfg, []byte("a: [1, 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Write(cfg, rec, time.Unix(0, 0)); err != nil {
		t.Fatalf("a document that does not load must still get its record: %v", err)
	}
}

// R-CFG-59. TestCheck_RCFG59_SplitLayoutHashesTheMergedDocument: the record of a split box is the hash of node.yml and dmzd.yml merged; a change in either is drift.
func TestCheck_RCFG59_SplitLayoutHashesTheMergedDocument(t *testing.T) {
	dir := t.TempDir()
	put := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("node.yml", "hostname: fw-a\n")
	put("dmzd.yml", "firewall: {lan_to_wan: allow}\n")
	cfg, rec := filepath.Join(dir, "dmzd.yml"), filepath.Join(dir, "applied.json")
	if err := Write(cfg, rec, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	if s := Check(cfg, rec); s.Drifted || s.Never {
		t.Fatalf("a fresh record drifts: %+v", s)
	}
	for _, name := range []string{"node.yml", "dmzd.yml"} {
		t.Run(name, func(t *testing.T) {
			old, _ := os.ReadFile(filepath.Join(dir, name))
			defer put(name, string(old))
			put(name, string(old)+"# a comment is not drift\n"+map[string]string{"node.yml": "wan: {name: wan0, mode: dhcp}\n", "dmzd.yml": "monitor: {detail: true}\n"}[name])
			if s := Check(cfg, rec); !s.Drifted {
				t.Errorf("a change in %s is not seen: %+v", name, s)
			}
		})
	}
}
