// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"errors"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

const ownHosts = "# /etc/hosts\n127.0.0.1 localhost\n127.0.1.1 gw1.example.net gw1\n::1 localhost ip6-localhost ip6-loopback\n"

// R-CFG-64, report-143: an apply keeps the entries an admin wrote into /etc/hosts; a second apply changes nothing.
func TestHosts_RCFG64_KeepsTheAdminsEntries(t *testing.T) {
	tests := []struct{ name, cur, want string }{
		{"no file", "", ownHosts},
		{"an entry", "127.0.0.1 localhost\n192.0.2.10 git.example.net\n", ownHosts + "192.0.2.10 git.example.net\n"},
		{"entries and comments in order", "# mine\n192.0.2.10 git.example.net git # pinned\n\n2001:db8::5 log\n", ownHosts + "# mine\n192.0.2.10 git.example.net git # pinned\n\n2001:db8::5 log\n"},
		{"the old name goes", "127.0.1.1 oldname\n192.0.2.10 git.example.net\n", ownHosts + "192.0.2.10 git.example.net\n"},
		{"another name on loopback stays", "127.0.0.1 localhost blocked.example.net\n::1 localhost\n", ownHosts + "127.0.0.1 localhost blocked.example.net\n"},
		{"no newline at the end", "192.0.2.10 git.example.net", ownHosts + "192.0.2.10 git.example.net\n"},
		{"tabs", "127.0.0.1\tlocalhost\n192.0.2.10\tgit.example.net\n", ownHosts + "192.0.2.10\tgit.example.net\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := &plan.Plan{}
			p.AddFile("/etc/hosts", ownHosts, plan.Component("other"), plan.KeepLines())
			fsys := NewMemFS()
			if tc.cur != "" {
				fsys.Put("/etc/hosts", tc.cur, 0o644)
			}
			for i := 1; i <= 2; i++ {
				e, _, _ := newEnvOn(t, fsys, p, Extras{}, nil)
				r := apply(t, e)
				if got, _ := fsys.Content("/etc/hosts"); got != tc.want {
					t.Fatalf("apply %d:\n%s\nwant\n%s", i, got, tc.want)
				}
				if i == 2 && len(r.Files) != 0 {
					t.Errorf("the second apply changes %v", r.Files)
				}
			}
		})
	}
}

type unreadableHosts struct{ *MemFS }

func (u unreadableHosts) ReadFile(p string) ([]byte, error) {
	if p == "/etc/hosts" {
		return nil, errors.New("input/output error")
	}
	return u.MemFS.ReadFile(p)
}

// R-CFG-64: entries that cannot be read are never overwritten.
func TestHosts_RCFG64_AnUnreadableFileIsNotReplaced(t *testing.T) {
	p := &plan.Plan{}
	p.AddFile("/etc/hosts", ownHosts, plan.Component("other"), plan.KeepLines())
	e, fsys, _ := newEnv(t, p, Extras{}, nil)
	fsys.Put("/etc/hosts", "192.0.2.10 git.example.net\n", 0o644)
	e.FS = unreadableHosts{fsys}
	if _, err := e.Apply(t.Context()); err == nil || !strings.Contains(err.Error(), "cannot read the entries to keep") {
		t.Errorf("err = %v", err)
	}
	if got, _ := fsys.Content("/etc/hosts"); got != "192.0.2.10 git.example.net\n" {
		t.Errorf("/etc/hosts = %q", got)
	}
}
