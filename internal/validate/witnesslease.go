// SPDX-License-Identifier: GPL-2.0-only

package validate

import "net/netip"

// checkWitnessLease validates ha.witness_lease (R-SW-29, Q-LEASE-7): schema 2 only, a shared-WAN pair with a sync key (the key signs the lease datagrams, contract
// ha-lease section 8), an address and an optional port. The existing ha.witness (the IPv4 ping tie-breaker of 11.4) stays valid beside it.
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
	if !truthy(get(h, "sync_key_file")) {
		err("", "needs ha.sync_key_file: the sync key signs the lease datagrams (R-SW-29)")
	}
	for _, k := range w.Keys() {
		if s, _ := k.(string); s != "address" && s != "port" {
			err("."+pystr(k), "unknown key (the keys are address and port)")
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
	return errs
}
