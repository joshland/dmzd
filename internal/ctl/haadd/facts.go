// SPDX-License-Identifier: GPL-2.0-only

package haadd

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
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
echo '##dmzd'; pacman -Q dmzd 2>/dev/null
echo '##uid'; id -u
echo '##sudo'; sudo -n true 2>/dev/null && echo nopasswd
echo '##end'`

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
	HasConfig              bool
	Dmzd                   string // installed version, "" when not installed
	Root, SudoNoPasswd     bool
}

// parseFacts reads the sectioned output of readScript.
func parseFacts(out string) (Facts, error) {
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
		return Facts{}, fmt.Errorf("the second box's answer is cut short (no end marker)")
	}
	t := func(k string) string { return strings.TrimSpace(sec[k]) }
	f := Facts{Hostname: t("hostname"), Arch: t("arch"), Kernel: t("kernel"), Pacman: t("pacman") != "", NTPSync: t("ntp") == "yes",
		HasConfig: t("gateway") == "present", Root: t("uid") == "0", SudoNoPasswd: t("sudo") == "nopasswd"}
	if v := strings.Fields(t("dmzd")); len(v) == 2 {
		f.Dmzd = v[1]
	}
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
	switch {
	case f.HasConfig && !force:
		add(Fail, "/etc/dmz/gateway.yml exists on the second box: it is not a fresh box (--force replaces it)")
	case f.HasConfig:
		add(Warn, "/etc/dmz/gateway.yml exists on the second box and will be replaced (--force)")
	default:
		add(Pass, "no dmzd configuration on the second box yet")
	}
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
