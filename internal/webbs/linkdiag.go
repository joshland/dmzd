// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Where the kernel keeps what diagnoseLink reads; tests point them at a temporary tree.
var (
	sysNetDir   = "/sys/class/net"
	procIPv6Dir = "/proc/sys/net/ipv6/conf"
)

// LinkDiag is why an interface cannot carry the pairing channel and what the admin runs to fix it (R-WEB-25). dmzd-webbs needs no privilege and
// changes nothing: the commands are for the admin.
type LinkDiag struct {
	Iface string
	Tag   string // the configuration defect, CD-<n> (docs/admin/config-defects/); empty when the cause is only "wait"
	Cause string
	Fix   []string // commands, in order; empty when there is nothing to run (a cable, or waiting)
}

func (d *LinkDiag) Error() string {
	tag := ""
	if d.Tag != "" {
		tag = "[" + d.Tag + "] "
	}
	s := d.Iface + ": " + tag + "no IPv6 link-local address: " + d.Cause
	if len(d.Fix) > 0 {
		s += ". Run: " + strings.Join(d.Fix, "; ")
	}
	return s
}

func readSys(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// diagnoseLink names the cause of a missing link-local address on `name`, in the order an admin would look: the interface exists, is up, has a link,
// IPv6 is not disabled on it, the kernel generates addresses on it (addr_gen_mode 1 is "none", what networkd's LinkLocalAddressing=no sets), and only then
// "the kernel has not finished yet".
func diagnoseLink(sysnet, procv6, name string) *LinkDiag {
	d := &LinkDiag{Iface: name}
	flags, ok := readSys(sysnet + "/" + name + "/flags")
	if !ok {
		d.Cause = "no such interface"
		return d
	}
	if f, err := strconv.ParseUint(strings.TrimPrefix(flags, "0x"), 16, 32); err == nil && f&1 == 0 { // IFF_UP
		d.Tag, d.Cause = "CD-3", "the interface is down"
		d.Fix = []string{"sudo ip link set " + name + " up"}
		return d
	}
	if c, ok := readSys(sysnet + "/" + name + "/carrier"); ok && c == "0" {
		d.Tag, d.Cause = "CD-4", "no link (a cable, a switch port or a virtual NIC is not connected)"
		return d
	}
	for _, scope := range []string{name, "all"} {
		if v, ok := readSys(procv6 + "/" + scope + "/disable_ipv6"); ok && v == "1" {
			d.Tag, d.Cause = "CD-2", "IPv6 is disabled on it"
			d.Fix = []string{fmt.Sprintf("sudo sysctl -w net.ipv6.conf.%s.disable_ipv6=0", scope)}
			return d
		}
	}
	if v, ok := readSys(procv6 + "/" + name + "/addr_gen_mode"); ok && v == "1" {
		d.Tag, d.Cause = "CD-1", "address generation is off (the network configuration says LinkLocalAddressing=no, or addr_gen_mode is 1)"
		d.Fix = []string{
			fmt.Sprintf("sudo sysctl -w net.ipv6.conf.%s.addr_gen_mode=0", name),
			fmt.Sprintf("sudo sysctl -w net.ipv6.conf.%s.disable_ipv6=1", name),
			fmt.Sprintf("sudo sysctl -w net.ipv6.conf.%s.disable_ipv6=0", name),
		}
		return d
	}
	d.Cause = "the kernel is still checking for duplicates; this clears in a second"
	return d
}

// fixRE is every command `dmzd-webbs --fix` may run, and nothing else: raising an interface, and the two IPv6 sysctls the diagnosis names, on an interface name
// that is a name (R-WEB-28). The commands come from diagnoseLink; the list is checked again here so that a change elsewhere can never run anything it was not
// meant to.
var fixRE = regexp.MustCompile(`^sudo (?:ip link set ([A-Za-z0-9_.-]{1,15}) up|sysctl -w net\.ipv6\.conf\.([A-Za-z0-9_.-]{1,15})\.(?:disable_ipv6|addr_gen_mode)=[0-3])$`)

// fixArgv is the argument vector of an allowed fix command (starting with "sudo"), or false.
func fixArgv(cmd string) ([]string, bool) {
	if !fixRE.MatchString(cmd) {
		return nil, false
	}
	m := fixRE.FindStringSubmatch(cmd)
	if m[1] == ".." || m[2] == ".." || m[1] == "." || m[2] == "." {
		return nil, false
	}
	return strings.Fields(cmd), true
}

// RunFix shows the commands, asks "Run these with sudo now? [y/N]" and runs them in order through run, stopping at the first failure (R-WEB-28). It reports
// whether it ran any. A command that is not on the allow-list is refused before anything is run.
func RunFix(cmds []string, ask func(string) (string, bool), run func(argv []string) error, out io.Writer) (bool, error) {
	var argvs [][]string
	for _, c := range cmds {
		a, ok := fixArgv(c)
		if !ok {
			return false, fmt.Errorf("refusing to run %q: it is not one of the fixes dmzd-webbs may run", c)
		}
		argvs = append(argvs, a)
	}
	if len(argvs) == 0 {
		return false, nil
	}
	fmt.Fprintln(out, "These commands fix it:")
	for _, c := range cmds {
		fmt.Fprintln(out, "    "+c)
	}
	ans, ok := ask("Run these with sudo now? [y/N] ")
	if a := strings.ToLower(strings.TrimSpace(ans)); !ok || (a != "y" && a != "yes") {
		return false, nil
	}
	for i, a := range argvs {
		if err := run(a); err != nil {
			return true, fmt.Errorf("%s: %w", cmds[i], err)
		}
	}
	return true, nil
}
