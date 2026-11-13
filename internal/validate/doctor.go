// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"net/netip"
	"strconv"
)

// The `doctor` section (schema v2; Q-NET-4, R-DOC-3): `mtu_target`, a list of addresses of either family that `dmzctl doctor` pings with the DF bit to
// measure the path MTU to the internet. Absent: the built-in defaults; an empty list: no internet probe.

var doctorKeys = []string{"mtu_target"}

func checkDoctor(cfg dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, path+": "+text) }
	dv, present := cfg.Get("doctor")
	if !present {
		return nil
	}
	if n, _ := get(cfg, "schema_version").(int64); n != 2 {
		err("doctor", "needs schema_version: 2 (Q-NET-4)")
	}
	d, ok := dv.(dict)
	if !ok {
		return append(errs, "doctor: must be a mapping")
	}
	for _, k := range d.Keys() {
		if !inKeys(doctorKeys, k) {
			err("doctor."+pystr(k), "unknown key")
		}
	}
	tv, present := d.Get("mtu_target")
	if !present {
		return errs
	}
	list, ok := tv.([]any)
	if !ok {
		return append(errs, "doctor.mtu_target: must be a list of addresses (an empty list switches the internet probes off)")
	}
	seen := map[netip.Addr]bool{}
	for i, x := range list {
		p := "doctor.mtu_target[" + strconv.Itoa(i) + "]"
		s, isS := x.(string)
		a, perr := netip.ParseAddr(s)
		if !isS || perr != nil || a.Zone() != "" {
			err(p, "must be an IPv4 or IPv6 address")
			continue
		}
		if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() {
			err(p, "must be a unicast address a router forwards (not unspecified, loopback, multicast or link-local)")
			continue
		}
		if seen[a.Unmap()] {
			err(p, "listed twice")
		}
		seen[a.Unmap()] = true
	}
	return errs
}
