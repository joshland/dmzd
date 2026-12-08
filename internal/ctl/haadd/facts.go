// SPDX-License-Identifier: GPL-2.0-only

package haadd

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// readScript is what step 2 of R-CLI-76 runs on the second box: read-only, no sudo, one section per fact (docs/contracts/ha-add.md section 3).
const readScript = `echo '##hostname'; cat /etc/hostname 2>/dev/null || uname -n
echo '##arch'; uname -m
echo '##kernel'; uname -r
echo '##pacman'; command -v pacman
echo '##link'; ip -j link show
echo '##addr'; ip -j addr show
echo '##time'; date +%s
echo '##ntp'; timedatectl show -p NTPSynchronized --value 2>/dev/null
echo '##df'; df -Pk / | tail -n 1
echo '##gateway'; test -e /etc/dmz/gateway.yml && echo present
` + stateScript + `
echo '##dmzd'; pacman -Q dmzd 2>/dev/null
echo '##uid'; id -u
echo '##sudo'; sudo -n true 2>/dev/null && echo nopasswd
echo '##end'`

// stateScript reads what is already on the second box in the two-file layout and of a pair (R-CLI-76, R-CLI-112). It is part of readScript (without
// sudo, so a directory only root can enter reads as empty) and is run again with sudo once the login is settled. The node.yml text travels base64
// coded: it may contain lines that start with ##.
const stateScript = `echo '##nodefile'; test -e /etc/dmz/node.yml && echo present
echo '##nodetext'; base64 -w0 /etc/dmz/node.yml 2>/dev/null; echo
echo '##dmzdfile'; test -e /etc/dmz/dmzd.yml && echo present
echo '##hasecrets'; ls -A /etc/dmz/ha 2>/dev/null
echo '##hapin'; test -e /var/lib/dmz/ha/peer.json && echo present
echo '##hakey'; test -e /var/lib/dmz/ha/pair.key && echo present
echo '##seal'; test -e /var/lib/dmz/ha/seal.json && echo present`

// stateRead is stateScript alone, for the second read with sudo.
const stateRead = stateScript + "\necho '##end'"

// NIC is one network interface as `ip -j link` and `ip -j addr` describe it.
type NIC struct {
	Name  string   `json:"ifname"`
	MAC   string   `json:"address"`
	Type  string   `json:"link_type"`
	State string   `json:"operstate"`
	MTU   int      `json:"mtu"`
	Flags []string `json:"flags"`
	Addrs []string `json:"-"`
	// Parent is set for a VLAN or other stacked device (ip's "link"): such a device is not a NIC to match. Master: a bond or bridge member.
	Parent string `json:"link"`
	Master string `json:"master"`
}

// Carrier reports whether the NIC has a link.
func (n NIC) Carrier() bool {
	for _, f := range n.Flags {
		if f == "NO-CARRIER" {
			return false
		}
	}
	return n.State == "UP" || n.State == "UNKNOWN"
}

// Facts are what step 2 read from the second box.
type Facts struct {
	Hostname, Arch, Kernel string
	Pacman                 bool
	NICs                   []NIC
	Time                   int64
	NTPSync                bool
	FreeKB                 int64
	HasConfig              bool // the legacy /etc/dmz/gateway.yml
	// The two-file layout and the pair state found on the second box (R-CLI-76, R-CLI-112).
	HasNode, HasDmzd         bool     // /etc/dmz/node.yml, /etc/dmz/dmzd.yml
	OldHostname, OldRole     string   // read from the old node.yml, best effort ("" when it does not parse)
	HASecrets                []string // names in /etc/dmz/ha
	HAPin, HAPairKey, Sealed bool     // /var/lib/dmz/ha/peer.json, pair.key, seal.json
	Dmzd                     string   // installed version, "" when not installed
	Root, SudoNoPasswd       bool
}

// parseFacts reads the sectioned output of readScript.
func parseFacts(out string) (Facts, error) {
	sec, err := sections(out)
	if err != nil {
		return Facts{}, err
	}
	t := func(k string) string { return strings.TrimSpace(sec[k]) }
	f := Facts{Hostname: t("hostname"), Arch: t("arch"), Kernel: t("kernel"), Pacman: t("pacman") != "", NTPSync: t("ntp") == "yes",
		HasConfig: t("gateway") == "present", Root: t("uid") == "0", SudoNoPasswd: t("sudo") == "nopasswd"}
	if v := strings.Fields(t("dmzd")); len(v) == 2 {
		f.Dmzd = v[1]
	}
	f.readState(sec)
	f.Time, _ = strconv.ParseInt(t("time"), 10, 64)
	if df := strings.Fields(t("df")); len(df) >= 4 {
		f.FreeKB, _ = strconv.ParseInt(df[3], 10, 64)
	}
	if err := json.Unmarshal([]byte(t("link")), &f.NICs); err != nil {
		return Facts{}, fmt.Errorf("cannot read the second box's interfaces: %v", err)
	}
	var addrs []struct {
		Name  string `json:"ifname"`
		Infos []struct {
			Local  string `json:"local"`
			Prefix int    `json:"prefixlen"`
			Family string `json:"family"`
		} `json:"addr_info"`
	}
	_ = json.Unmarshal([]byte(t("addr")), &addrs)
	by := map[string][]string{}
	for _, a := range addrs {
		for _, i := range a.Infos {
			if i.Family == "inet" {
				by[a.Name] = append(by[a.Name], fmt.Sprintf("%s/%d", i.Local, i.Prefix))
			}
		}
	}
	for i := range f.NICs {
		f.NICs[i].Addrs = by[f.NICs[i].Name]
	}
	return f, nil
}

// sections splits the sectioned answer of a script; a cut answer (no end marker) is an error.
func sections(out string) (map[string]string, error) {
	sec := map[string]string{}
	cur := ""
	for _, ln := range strings.Split(out, "\n") {
		if strings.HasPrefix(ln, "##") {
			cur = strings.TrimPrefix(ln, "##")
			sec[cur] = ""
			continue
		}
		if cur != "" {
			sec[cur] += ln + "\n"
		}
	}
	if _, ok := sec["end"]; !ok {
		return nil, fmt.Errorf("the second box's answer is cut short (no end marker)")
	}
	return sec, nil
}

// readState fills the two-file and pair-state fields from the sections of stateScript (best effort: an unreadable node.yml only leaves the name and
// role empty). A fact already true stays true, so a second read with sudo adds what the first could not see.
func (f *Facts) readState(sec map[string]string) {
	t := func(k string) string { return strings.TrimSpace(sec[k]) }
	f.HasNode = f.HasNode || t("nodefile") == "present"
	f.HasDmzd = f.HasDmzd || t("dmzdfile") == "present"
	f.HAPin = f.HAPin || t("hapin") == "present"
	f.HAPairKey = f.HAPairKey || t("hakey") == "present"
	f.Sealed = f.Sealed || t("seal") == "present"
	if n := strings.Fields(sec["hasecrets"]); len(n) > len(f.HASecrets) {
		f.HASecrets = n
	}
	if raw, err := base64.StdEncoding.DecodeString(t("nodetext")); err == nil && len(raw) > 0 {
		var d struct {
			Hostname string `yaml:"hostname"`
			Ha       struct {
				Role string `yaml:"role"`
			} `yaml:"ha"`
		}
		if yaml.Unmarshal(raw, &d) == nil {
			f.OldHostname, f.OldRole = d.Hostname, d.Ha.Role
		}
	}
}

// existing lists the configuration files found on the second box (R-CLI-76).
func (f Facts) existing() []string {
	var out []string
	if f.HasNode {
		out = append(out, "/etc/dmz/node.yml")
	}
	if f.HasDmzd {
		out = append(out, "/etc/dmz/dmzd.yml")
	}
	if f.HasConfig {
		out = append(out, "/etc/dmz/gateway.yml")
	}
	return out
}

// pairState lists the pair state found on the second box that --force never replaces (R-CLI-76).
func (f Facts) pairState() []string {
	var out []string
	if len(f.HASecrets) > 0 {
		out = append(out, "the HA secrets in /etc/dmz/ha ("+strings.Join(f.HASecrets, ", ")+")")
	}
	if f.HAPin {
		out = append(out, "the peer pin /var/lib/dmz/ha/peer.json")
	}
	if f.HAPairKey {
		out = append(out, "the pair key /var/lib/dmz/ha/pair.key")
	}
	return out
}

// stateChecks are the lines about old configuration and pair state on the second box (R-CLI-76, R-CLI-112).
func stateChecks(f Facts, force bool) []Line {
	var out []Line
	add := func(l, t string) { out = append(out, Line{l, t}) }
	files := f.existing()
	switch {
	case len(files) > 0 && !force:
		add(Fail, strings.Join(files, ", ")+" exist(s) on the second box: it is not a fresh box (--force replaces it)")
	case len(files) > 0:
		what := strings.Join(files, ", ")
		if f.OldHostname != "" || f.OldRole != "" {
			what += fmt.Sprintf(" (its node.yml says hostname %q, role %q)", f.OldHostname, f.OldRole)
		}
		add(Warn, what+" will be replaced (--force); copies go to /var/lib/dmz/backup on the second box first")
	default:
		add(Pass, "no dmzd configuration on the second box yet")
	}
	if ps := f.pairState(); len(ps) > 0 {
		add(Fail, "the second box already holds "+strings.Join(ps, " and ")+": --force does not replace pair secrets or pins; that needs a separate explicit step (`dmzctl ha peer recover` on the second box diagnoses it)")
	}
	if f.Sealed {
		add(Fail, "the second box is sealed (/var/lib/dmz/ha/seal.json): run dmzctl ha seal off there first")
	}
	return out
}

// backupCommand is what the second box runs, as root, before --force replaces its configuration: each old file is copied to
// /var/lib/dmz/backup/<dir>-<name>.<UTC time> (directory 0700, copy 0600), the name bootstrap uses (R-CLI-112). It returns the command and the paths.
func backupCommand(files []string, ts string) (string, []string) {
	cmd := "mkdir -p /var/lib/dmz/backup && chmod 0700 /var/lib/dmz/backup"
	var paths []string
	for _, f := range files {
		dst := "/var/lib/dmz/backup/dmz-" + f[strings.LastIndex(f, "/")+1:] + "." + ts
		cmd += " && install -m 0600 " + f + " " + dst
		paths = append(paths, dst)
	}
	return cmd, paths
}

// Ethers are the NICs that can be matched: Ethernet, not loopback, not stacked on another device.
func (f Facts) Ethers() []NIC {
	var out []NIC
	for _, n := range f.NICs {
		if n.Type == "ether" && n.Parent == "" && n.Name != "lo" {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// NIC finds an interface by name.
func (f Facts) NIC(name string) (NIC, bool) {
	for _, n := range f.NICs {
		if n.Name == name {
			return n, true
		}
	}
	return NIC{}, false
}

// Level of a check line.
const (
	Pass = "pass"
	Warn = "warn"
	Fail = "FAIL"
)

// Line is one check result.
type Line struct{ Level, Text string }

// preChecks are the checks of the second box alone, before anything is installed (R-CLI-76).
func preChecks(f Facts, localArch string, now int64, force bool) []Line {
	var out []Line
	add := func(l, t string) { out = append(out, Line{l, t}) }
	if f.Pacman {
		add(Pass, "Arch Linux (pacman) on "+f.Hostname)
	} else {
		add(Fail, f.Hostname+" has no pacman: the second node must run Arch Linux like this one")
	}
	if f.Arch == localArch {
		add(Pass, "CPU architecture "+f.Arch)
	} else {
		add(Fail, fmt.Sprintf("CPU architecture %s differs from this node's %s", f.Arch, localArch))
	}
	out = append(out, stateChecks(f, force)...)
	switch {
	case f.Root:
		add(Pass, "logged in as root")
	case f.SudoNoPasswd:
		add(Pass, "sudo without a password")
	default:
		add(Pass, "sudo with a password (asked once)")
	}
	skew := f.Time - now
	if skew < 0 {
		skew = -skew
	}
	switch {
	case f.Time == 0:
		add(Warn, "could not read the second box's clock")
	case skew > 30:
		add(Fail, fmt.Sprintf("the clocks differ by %d s: set the time on the second box (timedatectl set-ntp true) and run again", skew))
	case skew > 5:
		add(Warn, fmt.Sprintf("the clocks differ by %d s (the pair alarms from 2 s; NTP will close it)", skew))
	default:
		add(Pass, fmt.Sprintf("clocks agree (%d s)", skew))
	}
	if !f.NTPSync {
		add(Warn, "the second box's clock is not NTP-synchronised yet")
	}
	if f.FreeKB > 0 && f.FreeKB < 1<<20 {
		add(Fail, fmt.Sprintf("only %d MB free on / of the second box (1 GB needed for the packages)", f.FreeKB>>10))
	}
	if len(f.Ethers()) < 3 {
		add(Fail, fmt.Sprintf("the second box has %d Ethernet NIC(s): a shared-WAN pair needs three (WAN, LAN, HA link)", len(f.Ethers())))
	}
	return out
}

// wireChecks are the checks after the wire match: the matched NICs against the primary's.
func wireChecks(m Match, f Facts, local map[string]NIC) []Line {
	var out []Line
	for _, r := range []string{RoleWAN, RoleLAN, RoleHA} {
		nic, ok := m[r]
		if !ok {
			continue
		}
		sn, _ := f.NIC(nic)
		ln := local[r]
		out = append(out, Line{Pass, fmt.Sprintf("%-8s this node %-8s <-> second box %-8s (%s)", roleName(r), ln.Name, nic, sn.MAC)})
		if ln.MTU != 0 && sn.MTU != 0 && ln.MTU != sn.MTU {
			out = append(out, Line{Warn, fmt.Sprintf("%s MTU differs: %d here, %d on %s (the pair file sets it if the config names one)", roleName(r), ln.MTU, sn.MTU, nic)})
		}
	}
	return out
}

// failed reports whether any line is a failure.
func failed(ls []Line) bool {
	for _, l := range ls {
		if l.Level == Fail {
			return true
		}
	}
	return false
}
