// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

// R-CLI-115 (Q-CLI-26; owner, 2026-12-11: "bootstraping for single node setup is correct. for new hosts that will be added to an Ha pair, le't sbe
// sure that bootstrapping will provide an ideal configuration for cluster creation."): `dmzctl bootstrap --for-pair` leaves a new box exactly as
// `dmzctl ha add` on the primary wants its second box (R-CLI-76 to R-CLI-80, docs/install/HA-ADD.md): what ha add checks passes, sshd and the
// admin's sudo login work, the clock is synchronised, and there is no dmzd configuration and no pair state. It never takes the box over and writes
// no configuration: ha add brings the box's config, secrets and takeover itself.

// forPairMinFreeKB and forPairNICs are ha add's own limits (internal/ctl/haadd preChecks).
const (
	forPairMinFreeKB = 1 << 20
	forPairNICs      = 3
)

// The files ha add refuses on a fresh second box without --force, and the pair state it never replaces (internal/ctl/haadd stateChecks).
var (
	forPairConfigs = []string{"/etc/dmz/node.yml", "/etc/dmz/dmzd.yml", paths.Config}
	forPairState   = []string{"/var/lib/dmz/ha/peer.json", "/var/lib/dmz/ha/pair.key", "/var/lib/dmz/ha/seal.json"}
)

func (b *boot) forPairSteps() []step {
	return []step{{"fresh", b.fpFresh}, {"host", b.fpHost}, {"time", b.fpTime}, {"ssh", b.fpSSH}, {"login", b.fpLogin}}
}

// fpFresh: no dmzd configuration and no pair state. A configuration left by an earlier run (a single-box bootstrap's draft, an earlier try) is moved
// to /var/lib/dmz/backup with --force, under the names bootstrap and ha add use (R-CLI-112); pair state is never touched.
func (b *boot) fpFresh(do bool) result {
	c := b.c
	var state []string
	for _, f := range forPairState {
		if _, err := os.Stat(c.RP(f)); err == nil {
			state = append(state, f)
		}
	}
	if ents, err := os.ReadDir(c.RP("/etc/dmz/ha")); err == nil && len(ents) > 0 {
		state = append(state, "the HA secrets in /etc/dmz/ha")
	}
	if len(state) > 0 {
		return result{state: stRefused, detail: "this box holds pair state (" + strings.Join(state, ", ") + "): it was a node of a pair. ha add never replaces it; `dmzctl ha peer recover` diagnoses it"}
	}
	var files []string
	for _, f := range forPairConfigs {
		if _, err := os.Stat(c.RP(f)); err == nil {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		return result{state: stOK, detail: "no dmzd configuration and no pair state: ha add brings both"}
	}
	if !b.a.Bool("force") {
		return result{state: stRefused, detail: strings.Join(files, ", ") + " exist(s): ha add needs a fresh box. --force moves them to " + backupDir + " (nothing is deleted)"}
	}
	if !do {
		return result{state: stWould, detail: "move " + strings.Join(files, ", ") + " to " + backupDir}
	}
	var moved []string
	for _, f := range files {
		dst, err := backup(c, c.RP(f))
		if err != nil {
			return result{state: stRefused, detail: "cannot back up " + f + ": " + err.Error()}
		}
		if err := os.Remove(c.RP(f)); err != nil {
			return result{state: stRefused, detail: "cannot remove " + f + " (its copy is " + dst + "): " + err.Error()}
		}
		moved = append(moved, f+" -> "+dst)
	}
	return result{state: stChanged, detail: "moved " + strings.Join(moved, ", ")}
}

// fpNIC is what `ip -j link show` says of one device.
type fpNIC struct {
	Name   string   `json:"ifname"`
	Type   string   `json:"link_type"`
	State  string   `json:"operstate"`
	Flags  []string `json:"flags"`
	Parent string   `json:"link"`
	Addrs  []struct {
		Family string `json:"family"`
		Local  string `json:"local"`
		Scope  string `json:"scope"`
	} `json:"addr_info"`
}

// fpNICs are the Ethernet NICs ha add can match, by its own rule: ether, not stacked on another device, not lo (internal/ctl/haadd Ethers).
func (b *boot) fpNICs() ([]fpNIC, error) {
	out, err := b.c.Exec(10*time.Second, "ip", "-j", "addr", "show")
	if err != nil {
		return nil, err
	}
	var all []fpNIC
	if err := json.Unmarshal([]byte(out), &all); err != nil {
		return nil, fmt.Errorf("cannot read `ip -j addr show`: %v", err)
	}
	var nics []fpNIC
	for _, n := range all {
		if n.Type == "ether" && n.Parent == "" && n.Name != "lo" {
			nics = append(nics, n)
		}
	}
	return nics, nil
}

// fpHost: ha add's limits on the second box: Arch (pacman), three Ethernet NICs, 1 GB free on /.
func (b *boot) fpHost(do bool) result {
	c := b.c
	var bad, ok []string
	if _, err := os.Stat(c.RP("/usr/bin/pacman")); err != nil {
		bad = append(bad, "no pacman: ha add pairs Arch Linux boxes")
	} else {
		ok = append(ok, "Arch")
	}
	nics, err := b.fpNICs()
	switch {
	case err != nil:
		bad = append(bad, err.Error())
	case len(nics) < forPairNICs:
		bad = append(bad, fmt.Sprintf("%d Ethernet NIC(s): a pair node needs %d (WAN, LAN, HA link)", len(nics), forPairNICs))
	default:
		ok = append(ok, fmt.Sprintf("%d Ethernet NICs", len(nics)))
	}
	var st syscall.Statfs_t
	if syscall.Statfs(c.RP("/"), &st) == nil {
		free := int64(st.Bavail) * int64(st.Bsize) >> 10
		if free < forPairMinFreeKB {
			bad = append(bad, fmt.Sprintf("only %d MB free on / (1 GB needed for the packages ha add installs)", free>>10))
		} else {
			ok = append(ok, fmt.Sprintf("%d GB free", free>>20))
		}
	}
	if len(bad) > 0 {
		return result{state: stRefused, detail: strings.Join(bad, "; ")}
	}
	return result{state: stOK, detail: strings.Join(ok, ", ")}
}

// fpTime: NTP on, so the clocks agree when ha add compares them (it refuses past 30 s, warns past 5 s).
func (b *boot) fpTime(do bool) result {
	c := b.c
	ntp, _ := c.Exec(10*time.Second, "timedatectl", "show", "-p", "NTP", "--value")
	if strings.TrimSpace(ntp) == "yes" {
		synced, _ := c.Exec(10*time.Second, "timedatectl", "show", "-p", "NTPSynchronized", "--value")
		if strings.TrimSpace(synced) == "yes" {
			return result{state: stOK, detail: "NTP on and synchronised"}
		}
		return result{state: stOK, detail: "NTP on, not synchronised yet (ha add warns until it is)"}
	}
	if !do {
		return result{state: stWould, detail: "timedatectl set-ntp true"}
	}
	if r := c.ExecRaw(20*time.Second, apply.Cmd{Argv: []string{"timedatectl", "set-ntp", "true"}}); r.Err != nil {
		return result{state: stRefused, detail: "timedatectl set-ntp true: " + r.Err.Error()}
	}
	return result{state: stChanged, detail: "NTP switched on (timedatectl set-ntp true)"}
}

// fpSSH: sshd enabled and running with an ed25519 host key, which the admin compares when ha add shows it.
func (b *boot) fpSSH(do bool) result {
	c := b.c
	var todo []string
	_, keyErr := os.Stat(c.RP(hostKeyPub))
	if keyErr != nil {
		todo = append(todo, "ssh-keygen -A")
	}
	en, _ := c.Exec(10*time.Second, "systemctl", "is-enabled", "sshd.service")
	ac, _ := c.Exec(10*time.Second, "systemctl", "is-active", "sshd.service")
	if strings.TrimSpace(en) != "enabled" || strings.TrimSpace(ac) != "active" {
		todo = append(todo, "systemctl enable --now sshd.service")
	}
	if len(todo) == 0 {
		return result{state: stOK, detail: "sshd enabled and running"}
	}
	if !do {
		return result{state: stWould, detail: strings.Join(todo, "; ")}
	}
	for _, t := range todo {
		if r := c.ExecRaw(30*time.Second, apply.Cmd{Argv: strings.Fields(t)}); r.Err != nil {
			return result{state: stRefused, detail: t + ": " + r.Err.Error()}
		}
	}
	return result{state: stChanged, detail: strings.Join(todo, "; ")}
}

// fpLogin: the account ha add logs in as (--ssh-user, else the one that ran sudo) exists, is not root (root cannot log in over ssh by default,
// report-116) and may use sudo.
func (b *boot) fpLogin(do bool) result {
	c := b.c
	u := joinLogin(c, b.a.Str("ssh-user"))
	if u == "root" {
		return result{state: stRefused, detail: "ha add logs in as an admin with sudo, and root cannot log in over ssh: create one (useradd -m -G wheel NAME; passwd NAME; allow %wheel in sudoers), then run this with sudo as that user or with --ssh-user NAME"}
	}
	if _, err := c.Exec(10*time.Second, "id", "-u", u); err != nil {
		return result{state: stRefused, detail: "no account " + u + " on this box"}
	}
	if out, err := c.Exec(10*time.Second, "sudo", "-l", "-U", u); err != nil || strings.Contains(out, "not allowed") {
		return result{state: stRefused, detail: u + " may not use sudo here: ha add runs its steps on this box with sudo (allow it in sudoers, e.g. the wheel group)"}
	}
	return result{state: stOK, detail: "ha add logs in as " + u + " (key or password) and uses sudo"}
}

// forPairSummary is what the admin takes to the primary: the command, the host key to compare, and the version both must run.
func (b *boot) forPairSummary() {
	c := b.c
	for _, st := range b.forPairSteps() { // ready only when every step holds as it is now
		if r := st.fn(false); r.state != stOK {
			c.Println("\nNot ready for ha add yet: run `sudo dmzctl bootstrap --for-pair` again once what is refused above is fixed.")
			return
		}
	}
	u := joinLogin(c, b.a.Str("ssh-user"))
	c.Println("\nThis box is ready to become the second node of a pair. Nothing of dmzd is configured on it; ha add brings that.")
	if fp, err := b.hostKeyFP(); err == nil {
		c.Printf("\nIts ssh host key, which ha add shows you on the primary: %s\n", fp)
	}
	var addrs []string
	if nics, err := b.fpNICs(); err == nil {
		for _, n := range nics {
			for _, a := range n.Addrs {
				if a.Scope == "global" && a.Family == "inet" {
					addrs = append(addrs, a.Local)
				}
			}
		}
	}
	c.Println("\nOn the primary (the same dmzd version: " + version.Version + "), run one of:\n")
	if len(addrs) == 0 {
		c.Printf("  sudo dmzctl ha add %s@<an address of this box>\n", u)
	}
	for _, a := range addrs {
		c.Printf("  sudo dmzctl ha add %s@%s\n", u, a)
	}
	c.Println("\nCable it first: WAN and LAN to the same segments as the primary, and a direct cable to a free NIC of the primary (the HA link).")
}
