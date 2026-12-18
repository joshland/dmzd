// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// TestExamplesApply_RAPPLY47 renders every example, applies it twice to an empty in-memory host and requires: every planned file installed
// with its content (the HA secret substituted), no placeholder on disk, and a second apply that changes nothing.
func TestExamplesApply_RAPPLY47(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	rig, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "rig", "*.yml"))
	for _, f := range append(files, rig...) {
		t.Run(filepath.Base(f), func(t *testing.T) {
			doc, err := config.Load(f)
			if err != nil {
				t.Fatal(err)
			}
			m, err := model.Resolve(doc)
			if err != nil {
				t.Fatal(err)
			}
			p := render.Render(m)
			x := ExtrasFromModel(m)
			fsys := NewMemFS()
			if x.HASecretFile != "" {
				fsys.Put(x.HASecretFile, "pw1234\n", 0o600)
			}
			if x.HASyncKeyFile != "" {
				fsys.Put(x.HASyncKeyFile, strings.Repeat("k", 48), 0o600)
			}
			for _, pf := range p.Files { // R-IPSEC-11: a file that takes a secret from another file gets that file's text at install
				for _, path := range secretPaths(pf) {
					fsys.Put(path, "secret-of-"+filepath.Base(path)+"\n", 0o600)
				}
			}
			run := &FakeRunner{}
			run.On(`^wg genkey$`, Result{Stdout: "cHJpdmF0ZS1rZXktZm9yLXRlc3Rz\n"})
			run.On(`^wg pubkey$`, Result{Stdout: "cHVibGljLWtleS1mb3ItdGVzdHM=\n"})
			run.On(`^systemctl is-enabled `, Result{Stdout: "disabled\n", Code: 1})
			run.On(`^systemctl is-active `, Result{Stdout: "inactive\n", Code: 3})
			run.On(`^nft list table inet dmz`, Result{Code: 1})
			run.On(`^ip -d -j link show`, Result{Stdout: "[]"})
			opt := DefaultOptions()
			opt.ManagePackages, opt.ManageResolvConf = false, false
			// every NIC the config names exists
			var live []string
			for _, l := range x.Links {
				live = append(live, `{"ifname":"`+l.Name+`"}`)
			}
			run.On(`^ip -j link show`, Result{Stdout: "[" + strings.Join(live, ",") + "]"})
			e := New(opt, fsys, run, Input{Plan: p, Extras: x}, nil)
			if _, err := e.Apply(context.Background()); err != nil {
				t.Fatalf("first apply: %v", err)
			}
			for _, pf := range p.Files {
				got, ok := fsys.Content(pf.Path)
				if !ok {
					t.Errorf("%s not installed", pf.Path)
					continue
				}
				want := pf.Content
				if strings.Contains(want, "@@HA_SECRET@@") {
					want = strings.ReplaceAll(want, "@@HA_SECRET@@", "pw1234")
				}
				want = secretToken.ReplaceAllStringFunc(want, func(tok string) string {
					v := "secret-of-" + filepath.Base(secretToken.FindStringSubmatch(tok)[1])
					if strings.HasPrefix(tok, "@@PSK:") { // R-SEC-59
						v = secretfiles.PSKValue(v)
					}
					return v
				})
				if got != want {
					t.Errorf("%s differs from the plan", pf.Path)
				}
				if strings.Contains(got, "@@HA_SECRET@@") {
					t.Errorf("%s still holds the placeholder", pf.Path)
				}
				if fi, _ := fsys.Lstat(pf.Path); fi.Mode != pf.Mode || fi.Owner != pf.Owner || fi.Group != pf.Group {
					t.Errorf("%s: mode/owner %o %s:%s, want %o %s:%s", pf.Path, fi.Mode, fi.Owner, fi.Group, pf.Mode, pf.Owner, pf.Group)
				}
			}
			// second apply: everything is as the first left it
			// the host as the first apply left it: keys exist, units are as the plan wants them
			if x.DNSEnabled {
				fsys.Put("/etc/dmz/dns-console.key", "k", 0o600)
			}
			for _, tn := range x.Tunnels {
				fsys.Put("/etc/dmz/wg/"+tn+"/private.key", "k", 0o600)
				fsys.Put("/etc/dmz/wg/"+tn+"/public.key", "k", 0o644)
			}
			run2 := &FakeRunner{}
			run2.On(`^wg genkey$`, Result{Stdout: "cHJpdmF0ZS1rZXktZm9yLXRlc3Rz\n"})
			run2.On(`^wg pubkey$`, Result{Stdout: "cHVibGljLWtleS1mb3ItdGVzdHM=\n"})
			run2.On(`^systemctl is-enabled `, Result{Stdout: "enabled\n"})
			run2.On(`^systemctl is-active `, Result{Stdout: "active\n"})
			run2.On(`^systemctl is-active NetworkManager`, Result{Stdout: "inactive\n", Code: 3})
			guard := false
			for _, sv := range p.Services {
				guard = guard || sv.Name == "dmz-ha-guard.service"
			}
			if !guard { // the guard was never installed on this host
				run2.On(`^systemctl is-enabled dmz-ha-guard`, Result{Stderr: "No such file or directory", Code: 1})
			}
			for _, sv := range p.Services {
				if !sv.Enabled {
					run2.On(`^systemctl is-enabled `+regexp.QuoteMeta(sv.Name)+`$`, Result{Stdout: "disabled\n", Code: 1})
				}
				if sv.State != nil && *sv.State == "stopped" {
					run2.On(`^systemctl is-active `+regexp.QuoteMeta(sv.Name)+`$`, Result{Stdout: "inactive\n", Code: 3})
				}
			}
			run2.On(`^systemctl list-units`, Result{})
			run2.On(`^ip -d -j link show`, Result{Stdout: "[]"})
			run2.On(`^ip -j link show`, Result{Stdout: "[" + strings.Join(live, ",") + "]"})
			e2 := New(opt, fsys, run2, Input{Plan: p, Extras: x}, nil)
			r2, err := e2.Apply(context.Background())
			if err != nil {
				t.Fatalf("second apply: %v", err)
			}
			if len(r2.Changes) != 0 {
				t.Errorf("second apply changed: %v", r2.Changes)
			}
		})
	}
}
