// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// The values where a distribution family differs (R-APPLY-3, internal/distro). A model with no family is Arch, so the goldens are Arch's.

func fam(m *model.Model) *distro.Family { return distro.Of(m.Distro) }

// sbin is the absolute path of nft, ethtool, conntrack, conntrackd, dhcpcd or nologin on the model's family (Debian keeps /usr/sbin apart).
func sbin(m *model.Model, tool string) string { return fam(m).Sbin(tool) }

// unit is the family's name of a unit the plan names the Arch way (Debian: kea-dhcp4-server.service, chrony.service).
func unit(m *model.Model, u string) string { return fam(m).Unit(u) }

// dropin is a drop-in path under /etc/systemd/system/<unit>.d/ with the family's unit name: a drop-in for an alias is not read for the unit
// it names on every systemd, so the drop-in goes under the real name.
func dropin(m *model.Model, path string) string {
	const dir = "/etc/systemd/system/"
	rest, ok := strings.CutPrefix(path, dir)
	if !ok {
		return path
	}
	u, file, ok := strings.Cut(rest, ".d/")
	if !ok {
		return path
	}
	return dir + unit(m, u) + ".d/" + file
}

// The AppArmor local files (R-SEC-50): Debian confines Kea and chronyd with enforcing profiles, and each profile includes
// /etc/apparmor.d/local/<profile>. dmzd writes there the lines its own files need. They are not owned (never removed): the profile includes the
// file without "if exists", so a missing one would stop the profile from loading.
const (
	apparmorKea    = "/etc/apparmor.d/local/usr.sbin.kea-dhcp4"
	apparmorChrony = "/etc/apparmor.d/local/usr.sbin.chronyd"
)

func apparmorKeaText() string {
	return "# dmzd from /etc/dmz/gateway.yml - do not edit.\n" +
		"# Kea's run_script hook starts the lease-name hook (R-DNSN-13); it runs outside Kea's profile.\n" +
		paths.KeaHookBinary + " Ux,\n"
}

func apparmorChronyText() string {
	return "# dmzd from /etc/dmz/gateway.yml - do not edit.\n" +
		"# The time sources of a shared-WAN node's role (R-TIME-11).\n" +
		timeSourcesDir + "/{,*} r,\n"
}
