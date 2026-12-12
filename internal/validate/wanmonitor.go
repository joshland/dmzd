// SPDX-License-Identifier: GPL-2.0-only

package validate

import "git.ashbyte.com/Firewallers/dmzd/internal/wanmon"

// WanMonitor decodes and validates `wan.monitor` (schema 2; R-ALERT-14, Q-NET-8); nil when the section is absent or off.
func WanMonitor(cfg dict) (*wanmon.Config, []string) {
	w, _ := get(cfg, "wan").(dict)
	if w == nil || !has(w, "monitor") {
		return nil, nil
	}
	if n, _ := get(cfg, "schema_version").(int64); n != 2 {
		return nil, []string{"wan.monitor: needs schema_version: 2 (Q-NET-8)"}
	}
	return wanmon.Decode(get(w, "monitor"))
}

func checkWanMonitor(cfg dict) []string {
	_, errs := WanMonitor(cfg)
	return append(errs, checkWanGarp(cfg)...)
}

// checkWanGarp is `wan.suppress_garp` (schema 2; R-NET-15, Q-NET-10): a boolean that stops dmzd announcing the static WAN addresses.
func checkWanGarp(cfg dict) []string {
	w, _ := get(cfg, "wan").(dict)
	if w == nil || !has(w, "suppress_garp") {
		return nil
	}
	if n, _ := get(cfg, "schema_version").(int64); n != 2 {
		return []string{"wan.suppress_garp: needs schema_version: 2 (Q-NET-10)"}
	}
	if !isBool(get(w, "suppress_garp")) {
		return []string{"wan.suppress_garp: must be true or false"}
	}
	return nil
}
