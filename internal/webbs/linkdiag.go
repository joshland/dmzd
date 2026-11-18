// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"fmt"
	"os"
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
	Cause string
	Fix   []string // commands, in order; empty when there is nothing to run (a cable, or waiting)
}

func (d *LinkDiag) Error() string {
	s := d.Iface + ": no IPv6 link-local address: " + d.Cause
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
		d.Cause = "the interface is down"
		d.Fix = []string{"sudo ip link set " + name + " up"}
		return d
	}
	if c, ok := readSys(sysnet + "/" + name + "/carrier"); ok && c == "0" {
		d.Cause = "no link (a cable, a switch port or a virtual NIC is not connected)"
		return d
	}
	for _, scope := range []string{name, "all"} {
		if v, ok := readSys(procv6 + "/" + scope + "/disable_ipv6"); ok && v == "1" {
			d.Cause = "IPv6 is disabled on it"
			d.Fix = []string{fmt.Sprintf("sudo sysctl -w net.ipv6.conf.%s.disable_ipv6=0", scope)}
			return d
		}
	}
	if v, ok := readSys(procv6 + "/" + name + "/addr_gen_mode"); ok && v == "1" {
		d.Cause = "address generation is off (the network configuration says LinkLocalAddressing=no, or addr_gen_mode is 1)"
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
