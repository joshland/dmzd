// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func init() { Register("hostname", renderHostname) }

// The system hostname (R-CFG-64; Q-CFG-16, owner 2026-12-15: "We should cause dmzd to manage the hostname - on debian, fedora, and arch"). The static
// hostname is the configured name as written, one label or a full name: a shell prompt's \h shows its first label, \H all of it. /etc/hosts maps
// the name to 127.0.1.1 so that `hostname -f` and sudo resolve it on a distribution without nss-myhostname (Debian). The handler gives it to
// systemd-hostnamed, which the daemon must ask: dmzd.service runs with ProtectHostname. dmzd's part of /etc/hosts is the three lines below; the
// apply keeps an admin's other entries (report-143). Both files are component `other`, which the apply converges after `firewall`: a new name makes
// systemd-resolved announce it on every link, and the WAN must be silent (R-SW-17, report-144).
const (
	hostnameFile = "/etc/hostname"
	hostsFile    = "/etc/hosts"
	promptFile   = "/etc/profile.d/20-prompt.sh"
)

// promptSh puts the full name in the prompt the distribution sets (R-CFG-65): Debian's ~/.bashrc, Fedora's /etc/bashrc and Arch's /etc/bash.bashrc
// set PS1 after profile.d, so the change is made before each prompt, once. bash only; another shell keeps its prompt.
const promptSh = `# ` + promptFile + `
# the login prompt shows the full hostname (R-CFG-65): \h becomes \H in the prompt the distribution sets
[ -n "${BASH_VERSION-}" ] || return 0
__dmz_full_prompt() { PS1=${PS1//\\h/\\H}; }
case ";${PROMPT_COMMAND-};" in
*";__dmz_full_prompt;"*) ;;
*) PROMPT_COMMAND="__dmz_full_prompt${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
esac
`

func hostsText(m *model.Model) string {
	names := m.Hostname
	if s := m.ShortHostname(); s != m.Hostname {
		names += " " + s
	}
	return "# " + hostsFile + "\n127.0.0.1 localhost\n127.0.1.1 " + names + "\n::1 localhost ip6-localhost ip6-loopback\n"
}

func renderHostname(m *model.Model, p *plan.Plan) {
	p.Own(hostnameFile, hostsFile, promptFile)
	p.AddFile(hostnameFile, m.Hostname+"\n", plan.Component("other"), plan.Notify("set hostname"))
	p.AddFile(hostsFile, hostsText(m), plan.Component("other"), plan.KeepLines())
	if m.Prompt == "full" {
		p.AddFile(promptFile, promptSh, plan.Component("network"))
	}
}
