// SPDX-License-Identifier: GPL-2.0-only

package render

import ()

var haFiles = map[string]bool{
	"/etc/keepalived/keepalived.conf":                      true,
	"/etc/systemd/system/keepalived.service.d/dmz-ha.conf": true,
	"/usr/lib/dmz/ha/notify.sh":                            true,
	"/usr/lib/dmz/ha/ipv6.sh":                              true,
	"/etc/conntrackd/conntrackd.conf":                      true,
	"/etc/systemd/system/conntrackd.service.d/dmz-ha.conf": true,
	"/usr/lib/dmz/ha/conntrackd-role.sh":                   true,
}
