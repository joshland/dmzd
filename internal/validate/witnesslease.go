// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"net/netip"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// checkWitnessLease validates ha.witness_lease (R-SW-29, Q-LEASE-7): schema 2 only, a shared-WAN pair, an address, an optional port and an optional key_file (the witness's
// own key, confined to /etc/dmz/ha, contract ha-lease 9.7). The existing ha.witness (the IPv4 ping tie-breaker of 11.4) stays valid beside it.
func checkWitnessLease(cfg, h dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, "ha.witness_lease"+path+": "+text) }
	if !isV2(cfg) {
		err("", "needs schema_version: 2 (R-SW-29)")
	}
	w, ok := get(h, "witness_lease").(dict)
	if !ok {
		return append(errs, "ha.witness_lease: must be a mapping")
	}
	if !truthy(get(h, "enabled")) {
		err("", "needs ha.enabled: true")
	}
	if wan, _ := get(h, "wan").(dict); wan == nil || get(wan, "shared") != true {
		err("", "needs ha.wan.shared: true (the lease is the shared WAN's, R-SW-29)")
	}
	for _, k := range w.Keys() {
		if s, _ := k.(string); s != "address" && s != "port" && s != "key_file" && s != "on_unreachable" && s != "revert_after" {
			err("."+pystr(k), "unknown key (the keys are address, port, key_file, on_unreachable and revert_after)")
		}
	}
	if !has(w, "address") {
		err(".address", "required: the witness's IP address")
	} else if s, _ := get(w, "address").(string); s == "" {
		err(".address", "must be an IP address (a string)")
	} else if a, perr := netip.ParseAddr(s); perr != nil || a.Zone() != "" {
		err(".address", "must be an IPv4 or IPv6 address without a zone: "+pystr(get(w, "address")))
	} else if a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
		err(".address", "must be a unicast address of the witness host, not "+s)
	}
	if has(w, "port") && !intIn(get(w, "port"), 1024, 65535) {
		err(".port", "must be a whole number from 1024 to 65535 (default 7947)")
	}
	mode := "block"
	if has(w, "on_unreachable") {
		if m, _ := get(w, "on_unreachable").(string); m != "block" && m != "revert" {
			err(".on_unreachable", "must be 'block' (failover stays blocked while the witness is silent, the default) or 'revert' (after revert_after the pair goes back to today's failover)")
		} else {
			mode = m
		}
	}
	if has(w, "revert_after") {
		s, _ := get(w, "revert_after").(string)
		d, perr := time.ParseDuration(s)
		switch {
		case mode != "revert":
			err(".revert_after", "only with on_unreachable: revert")
		case perr != nil || d < time.Minute || d > 24*time.Hour:
			err(".revert_after", "must be a duration from 1m to 24h such as 10m (default 10m)")
		}
	}
	if has(w, "key_file") {
		if f, _ := get(w, "key_file").(string); f == "" {
			err(".key_file", "must be the path of the witness key file")
		} else if why := secretfiles.Confine(secretfiles.KeyHAWit, f); why != "" {
			err(".key_file", why+" (R-SEC-41)")
		}
	}
	return errs
}
