// SPDX-License-Identifier: GPL-2.0-only

package render

import "strings"

// unitEsc escapes a text for a systemd unit file value (R-SW-43, report-13): systemd expands `%` specifiers in every unit field (ExecStart, Description,
// After, Wants ...), so a literal `%` (the zone id of a link-local endpoint, `fe80::1%ens20`) is written `%%`. Every unit renderer that places interface
// names, keys or addresses in a unit passes them through here. Templates that mean a specifier (`%i` in dmz-vpn@.service) are not escaped.
func unitEsc(s string) string { return strings.ReplaceAll(s, "%", "%%") }
