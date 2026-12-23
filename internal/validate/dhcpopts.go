// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"regexp"
)

// R-DHCP-16, Q-DHCP-8: the `options` of a zone's DHCP, of a relay subnet and of a reservation override what the clients are handed.
var (
	zoneDhcpOptionKeys        = []string{"dns_servers", "tftp_server", "boot_file"}
	reservationDhcpOptionKeys = []string{"dns_servers", "ntp_servers", "domain", "tftp_server", "boot_file"}
	// a boot file name or URL: letters, digits and . _ - / : + ~ = ? & @, at most 127 characters (the BOOTP `file` field holds 128 bytes with the
	// terminating zero); no comma (Kea's option data splits on commas), no space, quote or shell character
	reBootFile = regexp.MustCompile(`\A[A-Za-z0-9._/:+~=?&@-]{1,127}\z`)
)

// checkDhcpOptions validates an `options` mapping at path with the allowed keys: address lists, a domain, a TFTP server (an IPv4 address or a
// host name) and a boot file name.
func checkDhcpOptions(err func(string, string), path string, o any, keys []string) {
	od, ok := o.(dict)
	if !ok {
		err(path, "must be a mapping")
		return
	}
	for _, k := range od.Keys() {
		if !inKeys(keys, k) {
			err(path+"."+pystr(k), "unknown key")
		}
	}
	for _, k := range []string{"dns_servers", "ntp_servers"} {
		if !has(od, k) || !inKeys(keys, k) {
			continue
		}
		l, ok := get(od, k).([]any)
		if !ok || len(l) == 0 {
			err(path+"."+k, "must be a non-empty list of IPv4 addresses")
			continue
		}
		for j, a := range l {
			chk2(err, fmt.Sprintf("%s.%s[%d]", path, k, j), parseIP4(a))
		}
	}
	if has(od, "domain") && inKeys(keys, "domain") {
		if s, ok := get(od, "domain").(string); !ok || s == "" || !matchStr(reDomain, s) {
			err(path+".domain", "must be a domain name (lower case letters, digits, hyphens and dots)")
		}
	}
	if has(od, "tftp_server") && inKeys(keys, "tftp_server") {
		v := get(od, "tftp_server")
		s, isStr := v.(string)
		if !isStr || s == "" {
			err(path+".tftp_server", "must be an IPv4 address or a host name")
		} else if parseIP4(s).err != "" && !matchStr(reDomain, s) {
			err(path+".tftp_server", fmt.Sprintf("%q is neither an IPv4 address nor a host name (lower case letters, digits, hyphens and dots)", s))
		}
	}
	if has(od, "boot_file") && inKeys(keys, "boot_file") {
		if s, ok := get(od, "boot_file").(string); !ok || !reBootFile.MatchString(s) {
			err(path+".boot_file", "must be a file name or URL of 1 to 127 characters: letters, digits and . _ - / : + ~ = ? & @")
		}
	}
}
