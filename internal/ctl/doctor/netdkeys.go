// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"bufio"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	hooverlay "git.ashbyte.com/Firewallers/dmzd/internal/ha/overlay"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// R-DOC-10 (report-80): systemd-networkd runs as the user systemd-network and reads the WireGuard private keys of the overlays. A key it cannot read
// (a directory on the way it cannot traverse, a file it cannot read) shows nothing while the interface made earlier keeps running; at the next boot or
// `networkctl reload` the interface is not made. The doctor checks the access as networkd has it, before the reboot.

// networkdUser is the user systemd-networkd runs as.
const networkdUser = "systemd-network"

// ident is a user as the kernel's permission check sees it: uid, primary gid and supplementary groups.
type ident struct {
	uid  uint32
	gids map[uint32]bool
}

// lookupIdent finds name in <root>/etc/passwd and <root>/etc/group; on the real root (root "") it falls back to the system's user database (NSS).
func lookupIdent(root, name string) (ident, bool) {
	id := ident{gids: map[uint32]bool{}}
	found := false
	var primary string
	forEachLine(paths.RP(root, "/etc/passwd"), func(f []string) {
		if len(f) >= 4 && f[0] == name {
			if u, err := strconv.ParseUint(f[2], 10, 32); err == nil {
				id.uid, primary, found = uint32(u), f[3], true
			}
		}
	})
	if !found && root == "" {
		if u, err := user.Lookup(name); err == nil {
			if n, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
				id.uid, primary, found = uint32(n), u.Gid, true
			}
			if gs, err := u.GroupIds(); err == nil {
				for _, g := range gs {
					if n, err := strconv.ParseUint(g, 10, 32); err == nil {
						id.gids[uint32(n)] = true
					}
				}
			}
		}
	}
	if !found {
		return id, false
	}
	if g, err := strconv.ParseUint(primary, 10, 32); err == nil {
		id.gids[uint32(g)] = true
	}
	forEachLine(paths.RP(root, "/etc/group"), func(f []string) {
		if len(f) < 4 {
			return
		}
		for _, m := range strings.Split(f[3], ",") {
			if m == name {
				if g, err := strconv.ParseUint(f[2], 10, 32); err == nil {
					id.gids[uint32(g)] = true
				}
			}
		}
	})
	return id, true
}

func forEachLine(path string, fn func([]string)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if l := sc.Text(); l != "" && !strings.HasPrefix(l, "#") {
			fn(strings.Split(l, ":"))
		}
	}
}

// allowed is the kernel's mode-bit check (no ACLs): the owner class when the uid owns the file, else the group class when one of its groups is the
// file's group, else other. want is 4 (read) or 1 (search). uid 0 is not special here: networkd never runs as root.
func allowed(st *syscall.Stat_t, id ident, want uint32) bool {
	m := st.Mode
	switch {
	case st.Uid == id.uid:
		return (m>>6)&want == want
	case id.gids[st.Gid]:
		return (m>>3)&want == want
	default:
		return m&want == want
	}
}

// keyAccess says why id cannot read the key at the logical path p under root: every directory from /etc down must be searchable, the file readable.
// "" when it can.
func keyAccess(root, p string, id ident) string {
	var dirs []string
	for d := filepath.Dir(p); d != "/" && d != "."; d = filepath.Dir(d) {
		dirs = append([]string{d}, dirs...)
	}
	for _, d := range dirs {
		var st syscall.Stat_t
		if err := syscall.Stat(paths.RP(root, d), &st); err != nil {
			return fmt.Sprintf("%s: %v", d, err)
		}
		if !allowed(&st, id, 1) {
			return fmt.Sprintf("the directory %s (%s) cannot be traversed by %s", d, modeOwner(&st), networkdUser)
		}
	}
	var st syscall.Stat_t
	if err := syscall.Stat(paths.RP(root, p), &st); err != nil {
		if os.IsNotExist(err) {
			return p + " is missing"
		}
		return fmt.Sprintf("%s: %v", p, err)
	}
	if !allowed(&st, id, 4) {
		return fmt.Sprintf("the key %s (%s) cannot be read by %s", p, modeOwner(&st), networkdUser)
	}
	return ""
}

func modeOwner(st *syscall.Stat_t) string {
	return fmt.Sprintf("%04o %s:%s", st.Mode&0o7777, nameOf(st.Uid), groupOf(st.Gid))
}

func nameOf(uid uint32) string {
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
		return u.Username
	}
	return strconv.FormatUint(uint64(uid), 10)
}

func groupOf(gid uint32) string {
	if g, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10)); err == nil {
		return g.Name
	}
	return strconv.FormatUint(uint64(gid), 10)
}

// activeOverlay is the HA overlay as the apply sees it (pinned: overlay.Attach), on a copy: the doctor's model stays as it was read.
func activeOverlay(root string, m *model.Model) *model.LinkOverlay {
	if m.Ha == nil || m.Ha.Overlay == nil {
		return nil
	}
	ov, ha, mm := *m.Ha.Overlay, *m.Ha, *m
	ha.Overlay, mm.Ha = &ov, &ha
	hooverlay.Attach(&mm, func(p string) string { return paths.RP(root, p) })
	if !ov.Active() {
		return nil
	}
	return &ov
}

// checkNetworkdKeys is R-DOC-10: the HA overlay key (when the overlay is active) and each admin overlay key must be readable by systemd-network, the HA
// overlay's interface must exist, and the package's tmpfiles line must not reset /etc/dmz/ha to a mode networkd cannot traverse.
func checkNetworkdKeys(root string, m *model.Model) []Finding {
	type key struct{ check, path, iface, restart string }
	var keys []key
	ov := activeOverlay(root, m)
	if ov != nil {
		keys = append(keys, key{"ha.overlay-key", model.LinkOverlayKeyFile, ov.Iface, "systemctl restart dmz-ha-overlay-endpoint.service"})
	}
	if m.Admin != nil && len(m.Admin.Paths) > 0 { // R-OVL-2: one node key for every path, so one line naming every interface that reads it
		var ifs []string
		for _, p := range m.Admin.Paths {
			ifs = append(ifs, p.Iface)
		}
		keys = append(keys, key{"admin.key", model.AdminKeyFile, strings.Join(ifs, " and "), ""})
	}
	if len(keys) == 0 {
		return nil
	}
	id, ok := lookupIdent(root, networkdUser)
	var out []Finding
	for _, k := range keys {
		if !ok {
			out = append(out, Finding{Check: k.check, Level: Warn, Text: "the user " + networkdUser + " is not known on this host: cannot check that systemd-networkd can read " + k.path})
			continue
		}
		why := keyAccess(root, k.path, id)
		if why == "" {
			out = append(out, Finding{Check: k.check, Level: OK, Text: k.path + " is readable by " + networkdUser})
			continue
		}
		dir := filepath.Dir(k.path)
		then := "`networkctl reload`"
		if k.restart != "" {
			then += ", `" + k.restart + "`"
		}
		out = append(out, Finding{Check: k.check, Level: Defect, Text: fmt.Sprintf(
			"systemd-networkd (user %s) cannot read the WireGuard key of %s: %s. At the next boot or networkd reload %s is not created. Fix: `dmzctl apply` "+
				"(it sets %s 0750 and the key 0640, both root:%s), or by hand `chown root:%s %s %s && chmod 0750 %s && chmod 0640 %s`; then %s",
			networkdUser, k.iface, why, k.iface, dir, networkdUser, networkdUser, dir, k.path, dir, k.path, then)})
	}
	if ov != nil {
		out = append(out, checkOverlayIface(root, ov)...)
		out = append(out, checkHATmpfiles(root)...)
	}
	return out
}

// checkOverlayIface: the overlay is paired (active) but its interface is missing: Kea and conntrackd wait for its inner address and keepalived does
// not start (report-80).
func checkOverlayIface(root string, ov *model.LinkOverlay) []Finding {
	if _, err := os.Stat(paths.RP(root, "/sys/class/net/"+ov.Iface)); err == nil {
		return []Finding{{Check: "ha.overlay", Level: OK, Text: ov.Iface + " is present"}}
	}
	return []Finding{{Check: "ha.overlay", Level: Defect, Text: fmt.Sprintf(
		"the HA overlay is paired but %s does not exist: Kea and conntrackd wait for its inner address %s and keepalived does not start. "+
			"`journalctl -b -u systemd-networkd | grep %s` says why (a key it cannot read: see ha.overlay-key); fix that, then `networkctl reload` and "+
			"`systemctl restart dmz-ha-overlay-endpoint.service` (or `dmzctl apply`)", ov.Iface, ov.Self, ov.Iface)}}
}

// checkHATmpfiles: a tmpfiles.d line for /etc/dmz/ha resets the directory's mode and owner at every boot. The one in effect (an /etc/tmpfiles.d/dmzd.conf
// overrides the package's /usr/lib/tmpfiles.d/dmzd.conf) must say 0750 root systemd-network (R-SEC-41).
func checkHATmpfiles(root string) []Finding {
	for _, f := range []string{"/etc/tmpfiles.d/dmzd.conf", "/usr/lib/tmpfiles.d/dmzd.conf"} {
		b, err := os.ReadFile(paths.RP(root, f))
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			fl := strings.Fields(l)
			if len(fl) < 5 || fl[1] != "/etc/dmz/ha" || strings.HasPrefix(fl[0], "#") {
				continue
			}
			if fl[2] == "0750" && fl[3] == "root" && fl[4] == "systemd-network" {
				return nil
			}
			return []Finding{{Check: "ha.overlay-key", Level: Defect, Text: fmt.Sprintf(
				"%s has `%s`: systemd-tmpfiles applies it at every boot before networkd starts, so networkd cannot read %s after the next reboot. "+
					"Change the line to `d /etc/dmz/ha 0750 root systemd-network -` (an older dmzd package: upgrade it, and remove an override in /etc/tmpfiles.d made as a workaround)",
				f, strings.Join(fl, " "), model.LinkOverlayKeyFile)}}
		}
		return nil // the file in effect names no /etc/dmz/ha line
	}
	return nil
}
