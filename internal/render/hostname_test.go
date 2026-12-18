// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// R-CFG-64, R-CFG-65 (Q-CFG-16): /etc/hostname is the name as written and notifies `set hostname`; /etc/hosts maps it and its first label to
// 127.0.1.1; the box keeps its first label on each LAN; the prompt file is there for `prompt: full` only.
func TestHostname_RCFG64_FilesAndHandler(t *testing.T) {
	tests := []struct {
		name, hostname, prompt string
		hosts, lanName         string
		promptFile             bool
	}{
		{"one label", "fw-a", "", "127.0.1.1 fw-a\n", "fw-a.", false},
		{"a full name", "gw1.example.net", "", "127.0.1.1 gw1.example.net gw1\n", "gw1.", false},
		{"short prompt", "gw1.example.net", "short", "127.0.1.1 gw1.example.net gw1\n", "gw1.", false},
		{"full prompt", "gw1.example.net", "full", "127.0.1.1 gw1.example.net gw1\n", "gw1.", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := renderExampleModel(t, "gateway-dns")
			m.Hostname, m.Prompt = tc.hostname, tc.prompt
			p := Render(m)
			if got, _ := fileText(p, hostnameFile); got != tc.hostname+"\n" {
				t.Errorf("/etc/hostname = %q", got)
			}
			if f := p.File(hostnameFile); f == nil || !containsStr(f.Notify, "set hostname") {
				t.Errorf("/etc/hostname does not notify set hostname")
			}
			for _, path := range []string{hostnameFile, hostsFile} { // report-144: after the firewall, whose rules keep the WAN silent (R-SW-17)
				if f := p.File(path); f == nil || f.Component != "other" {
					t.Errorf("%s is not component other", path)
				}
			}
			if f := p.File(hostsFile); f == nil || !f.KeepLines { // report-143
				t.Errorf("/etc/hosts does not keep the admin's lines")
			}
			hosts, _ := fileText(p, hostsFile)
			if !strings.Contains(hosts, tc.hosts) || !strings.Contains(hosts, "127.0.0.1 localhost\n") {
				t.Errorf("/etc/hosts = %q", hosts)
			}
			if _, ok := fileText(p, promptFile); ok != tc.promptFile {
				t.Errorf("prompt file rendered: %v", ok)
			}
			if !containsStr(p.AllOwned(), promptFile) {
				t.Errorf("the prompt file is not owned, so switching back would leave it")
			}
			found := false
			for _, b := range p.Snapshot() {
				found = found || strings.Contains(string(b), tc.lanName+"office.example.net.")
			}
			if !found {
				t.Errorf("the box's name on the LAN is not %soffice.example.net.", tc.lanName)
			}
		})
	}
	if got, _ := fileText(renderExampleFull(t), promptFile); !strings.Contains(got, `PS1=${PS1//\\h/\\H}`) || !strings.Contains(got, `[ -n "${BASH_VERSION-}" ] || return 0`) {
		t.Errorf("the prompt script:\n%s", got)
	}
}

func renderExampleFull(t *testing.T) *plan.Plan {
	m := renderExampleModel(t, "gateway-standalone")
	m.Prompt = "full"
	return Render(m)
}
