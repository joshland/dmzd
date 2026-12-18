// SPDX-License-Identifier: GPL-2.0-only

package plan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

type goldenPlan struct {
	Files map[string]struct {
		Component  string   `json:"component"`
		CreateOnly bool     `json:"create_only"`
		KeepLines  bool     `json:"keep_lines"`
		Group      string   `json:"group"`
		Mode       string   `json:"mode"`
		Notify     []string `json:"notify"`
		Owner      string   `json:"owner"`
		Validate   *string  `json:"validate"`
	} `json:"files"`
	OwnedGlobs []string `json:"owned_globs"`
	Packages   []string `json:"packages"`
	Services   []struct {
		Component string  `json:"component"`
		Enabled   bool    `json:"enabled"`
		Name      string  `json:"name"`
		State     *string `json:"state"`
	} `json:"services"`
	VPNNamespaces []string `json:"vpn_namespaces"`
}

// TestJSON_RAPPLY9 rebuilds a Plan from every golden plan.json and requires that JSON() writes the same bytes back.
func TestJSON_RAPPLY9(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "reference", "golden", "*", "plan.json"))
	if len(files) < 10 {
		t.Fatalf("only %d golden plan.json files", len(files))
	}
	for _, f := range files {
		t.Run(filepath.Base(filepath.Dir(f)), func(t *testing.T) {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var g goldenPlan
			if err := json.Unmarshal(b, &g); err != nil {
				t.Fatal(err)
			}
			p := &Plan{Packages: g.Packages, OwnedGlobs: g.OwnedGlobs, VPNNamespaces: g.VPNNamespaces}
			for path, f := range g.Files {
				mode, err := strconv.ParseUint(strings.TrimPrefix(f.Mode, "0o"), 8, 32)
				if err != nil {
					t.Fatal(err)
				}
				opts := []FileOption{Mode(uint32(mode)), Owner(f.Owner, f.Group), Component(f.Component), Notify(f.Notify...)}
				if f.CreateOnly {
					opts = append(opts, CreateOnly())
				}
				if f.KeepLines {
					opts = append(opts, KeepLines())
				}
				if f.Validate != nil {
					opts = append(opts, Validate(*f.Validate))
				}
				p.AddFile(path, "x", opts...)
			}
			for _, s := range g.Services {
				st := ""
				if s.State != nil {
					st = *s.State
				}
				p.AddService(s.Name, s.Component, s.Enabled, st)
			}
			if got := p.JSON(); got != string(b) {
				t.Errorf("plan.json differs; want %d bytes, got %d\n%s", len(b), len(got), diffLine(string(b), got))
			}
		})
	}
}

func diffLine(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) && i < len(g); i++ {
		if w[i] != g[i] {
			return "line " + strconv.Itoa(i+1) + ":\n  want: " + w[i] + "\n  got:  " + g[i]
		}
	}
	return "length differs"
}

func TestAddFileAppendsNewline(t *testing.T) {
	p := &Plan{}
	f := p.AddFile("/etc/x", "a")
	if f.Content != "a\n" || f.Mode != 0o644 || f.Owner != "root" || f.Group != "root" {
		t.Errorf("%+v", f)
	}
	if g := p.AddFile("/etc/y", "b\n"); g.Content != "b\n" {
		t.Errorf("%q", g.Content)
	}
}

func TestStale_RAPPLY41(t *testing.T) {
	p := &Plan{}
	p.AddFile("/etc/dmz/vpn/a.json", "x")
	p.Own("/etc/dmz/vpn/*.json", "/etc/systemd/network/*-dmz-*")
	got := p.Stale([]string{"/etc/dmz/vpn/a.json", "/etc/dmz/vpn/b.json", "/etc/systemd/network/10-dmz-lan.network", "/etc/other"})
	want := []string{"/etc/dmz/vpn/b.json", "/etc/systemd/network/10-dmz-lan.network"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Stale = %v, want %v", got, want)
	}
}

func TestFileName(t *testing.T) {
	if got := FileName("/etc/systemd/network/10-dmz-wan.link"); got != "etc__systemd__network__10-dmz-wan.link" {
		t.Error(got)
	}
}
