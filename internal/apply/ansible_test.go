// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
)

type treeEntry struct {
	Mode    uint32
	Content string
	Link    string
}

func readTree(t *testing.T, root string) map[string]treeEntry {
	t.Helper()
	out := map[string]treeEntry{}
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if fi.Mode()&os.ModeSymlink != 0 {
			l, _ := os.Readlink(p)
			out[rel] = treeEntry{Link: l}
			return nil
		}
		b, _ := os.ReadFile(p)
		out[rel] = treeEntry{Mode: uint32(fi.Mode().Perm()), Content: string(b)}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestDifferential_AnsibleRole applies rendered plans with the formula's Ansible role (services, packages, owners and validation off,
// under a scratch root) and with dmzd's engine in the same configuration, on hosts that already hold stale and outdated files, and requires
// the same file tree (R-APPLY-11, 24, 25, 26, 41, 42, 47). A second dmzd run must change nothing. With DMZ_DIFF_ANSIBLE=1 three examples, with DMZ_DIFF_FULL=1 all.
func TestDifferential_AnsibleRole(t *testing.T) {
	if os.Getenv("DMZ_DIFF_ANSIBLE") == "" && os.Getenv("DMZ_DIFF_FULL") == "" {
		t.Skip("slow (about 30 s per example); set DMZ_DIFF_ANSIBLE=1 (three examples) or DMZ_DIFF_FULL=1 (all)")
	}
	if _, err := exec.LookPath("ansible-playbook"); err != nil {
		t.Skip("ansible-playbook not installed")
	}
	formula := os.Getenv("FORMULA")
	if formula == "" {
		formula = filepath.Join("..", "..", "..", "dmz-formula")
	}
	if _, err := os.Stat(filepath.Join(formula, "roles", "dmz")); err != nil {
		t.Skip("formula checkout not found (set FORMULA)")
	}
	formula, _ = filepath.Abs(formula)
	examples, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "*.yml"))
	rig, _ := filepath.Glob(filepath.Join("..", "..", "reference", "examples", "rig", "*.yml"))
	examples = append(examples, rig...)
	pick := map[string]bool{"gateway-standalone.yml": true, "gateway-ha-vpn.yml": true, "gateway-vlan.yml": true}
	for _, f := range examples {
		if os.Getenv("DMZ_DIFF_FULL") == "" && !pick[filepath.Base(f)] {
			continue
		}
		t.Run(filepath.Base(f), func(t *testing.T) {
			doc, _ := config.Load(f)
			m, err := model.Resolve(doc)
			if err != nil {
				t.Fatal(err)
			}
			p := render.Render(m)
			x := ExtrasFromModel(m)
			x.DNSEnabled, x.Tunnels = false, nil // no key generation: it needs wg and openssl
			// the plan as the role reads it
			type pf struct {
				Path      string   `json:"path"`
				Content   string   `json:"content"`
				Mode      uint32   `json:"mode"`
				Owner     string   `json:"owner"`
				Group     string   `json:"group"`
				Component string   `json:"component"`
				Notify    []string `json:"notify"`
				Validate  string   `json:"validate"`
			}
			var files []pf
			for _, f := range p.Files {
				files = append(files, pf{f.Path, f.Content, f.Mode, f.Owner, f.Group, f.Component, f.Notify, f.Validate})
			}
			planJSON, _ := json.Marshal(map[string]any{
				"files": files, "services": []any{}, "packages": p.Packages, "owned_globs": p.OwnedGlobs,
				"vpn_namespaces": p.VPNNamespaces, "tunnels": []string{}, "dns_enabled": false, "wan_dns": x.WanDNS,
				"ha_secret_file": x.HASecretFile, "ha_sync_key_file": "", "bird_config_file": x.BirdConfigFile,
			})

			seed := func(root string) {
				put := func(rel, content string, mode os.FileMode) {
					full := filepath.Join(root, rel)
					_ = os.MkdirAll(filepath.Dir(full), 0o755)
					if err := os.WriteFile(full, []byte(content), mode); err != nil {
						t.Fatal(err)
					}
					_ = os.Chmod(full, mode)
				}
				if x.HASecretFile != "" {
					put(x.HASecretFile, "pw1234\n", 0o600)
				}
				// outdated: the first file with another content and mode; stale: one file per owned glob
				if len(p.Files) > 0 {
					put(p.Files[0].Path, "outdated\n", 0o600)
				}
				for i, g := range p.OwnedGlobs {
					if strings.Contains(g, "*") && i < 8 {
						put(strings.Replace(g, "*", "zzstale", 1), "stale\n", 0o644)
					}
				}
				put("/etc/foreign.conf", "keep\n", 0o644)
			}

			// the role
			rroot := t.TempDir()
			seed(rroot)
			tmp := t.TempDir()
			ev, _ := json.Marshal(map[string]any{"dmz_root": rroot, "dmz_manage_services": false, "dmz_manage_packages": false,
				"dmz_install_tools": false, "dmz_set_owner": false, "dmz_validate": false, "dmz_manage_resolv_conf": false})
			pj := filepath.Join(tmp, "plan.json")
			_ = os.WriteFile(pj, planJSON, 0o644)
			cmd := exec.Command("ansible-playbook", "-i", "localhost,", "-c", "local", filepath.Join(formula, "tests", "ansible", "harness.yml"), "-e", string(ev))
			cmd.Dir = tmp
			cmd.Env = append(os.Environ(), "ANSIBLE_ROLES_PATH="+filepath.Join(formula, "roles"), "ANSIBLE_HOME="+filepath.Join(tmp, "ah"),
				"ANSIBLE_LOCAL_TEMP="+filepath.Join(tmp, "lt"), "ANSIBLE_CONFIG="+filepath.Join(formula, "ansible.cfg"), "ANSIBLE_NOCOLOR=1", "DMZ_PLAN_JSON="+pj)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("ansible: %v\n%s", err, tail(string(out), 2500))
			}

			// dmzd
			droot := t.TempDir()
			seed(droot)
			opt := DefaultOptions()
			opt.Root, opt.ManageServices, opt.ManagePackages, opt.ManageResolvConf, opt.Validate, opt.SetOwner = droot, false, false, false, false, false
			e := New(opt, OSFS{Root: droot, NoChown: true}, OSRunner{}, Input{Plan: p, Extras: x}, nil)
			if _, err := e.Apply(context.Background()); err != nil {
				t.Fatalf("dmzd: %v", err)
			}

			want, got := readTree(t, rroot), readTree(t, droot)
			var keys []string
			for k := range want {
				keys = append(keys, k)
			}
			for k := range got {
				if _, ok := want[k]; !ok {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				w, wok := want[k]
				g, gok := got[k]
				switch {
				case wok && !gok:
					t.Errorf("%s: the role has it, dmzd does not", k)
				case !wok && gok:
					t.Errorf("%s: dmzd has it, the role does not", k)
				case w != g:
					t.Errorf("%s differs: role mode %o, dmzd mode %o (content equal: %v)", k, w.Mode, g.Mode, w.Content == g.Content)
				}
			}
			// a second dmzd run changes nothing
			e2 := New(opt, OSFS{Root: droot, NoChown: true}, OSRunner{}, Input{Plan: p, Extras: x}, nil)
			r2, err := e2.Apply(context.Background())
			if err != nil || len(r2.Changes) != 0 {
				t.Errorf("second dmzd apply: %v %v", err, r2.Changes)
			}
		})
	}
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
