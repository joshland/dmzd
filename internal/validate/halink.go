// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strconv"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

// The `ha.link` section (schema v2; Q-HA-9, docs/design/ha-linklocal.md step 4): mode linklocal (the only one, Q-HA-22); kind dedicated or vlan;
// the VLAN id; the extra heartbeat interfaces. ha.interface.address and ha.peer stay required in both modes: keepalived needs a v4 transport
// (docs/design/ha-linklocal-spike.md); a later step derives an IPv4 link-local 169.254 pair from the link mode.

// checkHALink validates ha.link. "Shared-ha" is taken as: ha present and enabled (the model has no separate flag the link depends on).
func checkHALink(cfg dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	h, _ := get(cfg, "ha").(dict)
	if h != nil && has(h, "peer_key") { // Q-HA-10: the pre-seeded pin; the same rules in one place
		errs = append(errs, checkPeerKey(cfg, h)...)
	}
	if h != nil && has(h, "damping") { // Q-HA-16: the guard's flap damping and role limit
		errs = append(errs, checkHADamping(cfg, h)...)
	}
	if h == nil || !has(h, "link") {
		return errs
	}
	lv := get(h, "link")
	if !isV2(cfg) {
		err("ha.link", "needs schema_version: 2 (Q-HA-9)")
	}
	l, ok := lv.(dict)
	if !ok {
		return append(errs, "ha.link: must be a mapping")
	}
	for _, k := range l.Keys() {
		if !inKeys(keySets["ha.link"], k) {
			err("ha.link."+pystr(k), "unknown key")
		}
	}
	// Q-HA-22 (2026-11-12): every pair uses the IPv6 link-local transport; the v4 mode is gone and the key, when given, can only say 'linklocal'.
	if has(l, "mode") {
		switch mode := get(l, "mode"); {
		case isStr(mode, "v4"):
			err("ha.link.mode", "'v4' is gone: every HA pair uses the IPv6 link-local transport (Q-HA-22, R-SW-44); remove the key or write 'linklocal'")
		case !isStr(mode, "linklocal"):
			err("ha.link.mode", "must be 'linklocal' (the only mode, Q-HA-22)")
		case !truthy(get(h, "enabled")):
			err("ha.link.mode", "'linklocal' needs ha.enabled: true (Q-HA-9)")
		}
	}
	kind := get(l, "kind")
	if has(l, "kind") && !isStr(kind, "dedicated", "vlan") {
		err("ha.link.kind", "must be 'dedicated' or 'vlan' (Q-HA-9)")
	}
	switch {
	case isStr(kind, "vlan"):
		if !has(l, "vlan") {
			err("ha.link.vlan", "required when kind is 'vlan' (Q-HA-9)")
		}
	case isStr(kind, "dedicated") && has(l, "vlan"):
		err("ha.link.vlan", "only with kind 'vlan' (Q-HA-9)")
	}
	if has(l, "vlan") && !intIn(get(l, "vlan"), 1, 4094) {
		err("ha.link.vlan", "must be an integer 1-4094 (Q-HA-9)")
	}
	if has(l, "overlay") {
		// Q-HA-14 (2026-11-12): the opt-out is removed, with no deprecation; the overlay is part of every pair (R-SW-39).
		err("ha.link.overlay", "this key is gone: the overlay is part of every HA pair and cannot be turned off (Q-HA-14, R-SW-39); remove it")
	}
	if has(l, "heartbeat_interfaces") {
		hb, ok := get(l, "heartbeat_interfaces").([]any)
		switch {
		case !ok:
			err("ha.link.heartbeat_interfaces", "must be a list of interface names")
		default:
			names := interfaceNames(cfg)
			for i, x := range hb {
				if s, ok := x.(string); !ok || !names[s] {
					err("ha.link.heartbeat_interfaces["+strconv.Itoa(i)+"]", "unknown interface "+pystr(x)+" (Q-HA-9)")
				}
			}
		}
	}
	return errs
}

// checkPeerKey validates ha.peer_key (Q-HA-10, option A as a pre-seed): the peer's pair public key, 32 bytes in base64, schema v2, link-local mode only. It pins the
// peer without the compare-and-confirm step of `dmzctl ha pair`, and it wins over a stored pin.
func checkPeerKey(cfg, h dict) []string {
	var errs []string
	err := func(text string) { errs = append(errs, "ha.peer_key: "+text) }
	if !isV2(cfg) {
		err("needs schema_version: 2 (Q-HA-10)")
	}
	if s, ok := get(h, "peer_key").(string); !ok || !pairing.ValidPublicKey(s) {
		err("must be the peer's pair public key: 44 characters of base64 (32 bytes); `dmzctl ha pair --show-key` prints it on the peer (Q-HA-10)")
	}
	return errs
}
