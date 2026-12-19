// SPDX-License-Identifier: GPL-2.0-only

// Package wanmon is the `wan.monitor` section (schema 2; R-ALERT-14, Q-NET-8): an optional ICMP pinger of the uplink. It decodes and checks the section; the probe
// is internal/addrwatch, the alert is AL-WAN-4.
package wanmon

import (
	"fmt"
	"net/netip"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// The target classes. Any other target is an IPv4 address.
const (
	Gateway = "gateway" // the default route's gateway on the WAN interface
	DHCPDNS = "dhcp_dns"
	Public  = "public"
)

// PublicAddrs is what the `public` class pings (Q-NET-8).
var PublicAddrs = []string{"1.1.1.1", "8.8.8.8"}

// Defaults and bounds.
const (
	DefaultInterval  = 5 * time.Second
	DefaultDownAfter = 60 * time.Second
	MaxTargets       = 8
)

// Keys are the keys of `wan.monitor`.
var Keys = []string{"enabled", "targets", "interval", "down_after"}

// Config is an enabled `wan.monitor`; nil means the pinger is off.
type Config struct {
	Targets   []string      // class names and IPv4 addresses, in order, without duplicates
	Interval  time.Duration // between probe rounds
	DownAfter time.Duration // all targets silent this long raises AL-WAN-4
}

// Decode reads and validates the section. errs are "wan.monitor...: text" lines; the Config is nil when the section is off or has errors.
func Decode(v any) (*Config, []string) {
	m, ok := v.(*config.Map)
	if !ok {
		return nil, []string{"wan.monitor: must be a mapping (enabled, targets, interval, down_after; Q-NET-8)"}
	}
	var errs []string
	for _, k := range m.Keys() {
		s, _ := k.(string)
		known := false
		for _, a := range Keys {
			known = known || a == s
		}
		if !known {
			errs = append(errs, fmt.Sprintf("wan.monitor.%v: unknown key (the keys are enabled, targets, interval, down_after)", k))
		}
	}
	enabled := false
	if x, present := m.Get("enabled"); present {
		b, ok := x.(bool)
		if !ok {
			errs = append(errs, "wan.monitor.enabled: must be true or false")
		}
		enabled = b
	}
	c := &Config{Targets: []string{Gateway}, Interval: DefaultInterval, DownAfter: DefaultDownAfter}
	if x, present := m.Get("targets"); present {
		c.Targets, errs = decodeTargets(x, errs)
	}
	c.Interval, errs = decodeDuration(m, "interval", DefaultInterval, 2*time.Second, 5*time.Minute, errs)
	c.DownAfter, errs = decodeDuration(m, "down_after", DefaultDownAfter, 10*time.Second, time.Hour, errs)
	if len(errs) == 0 && c.DownAfter < 2*c.Interval {
		errs = append(errs, "wan.monitor.down_after: must be at least twice the interval, so one lost probe never raises the alert")
	}
	if len(errs) > 0 || !enabled {
		return nil, errs
	}
	return c, nil
}

func decodeTargets(x any, errs []string) ([]string, []string) {
	return DecodeTargets("wan.monitor", x, errs)
}

// DecodeTargets reads a target list (the classes and IPv4 addresses of `wan.monitor`); path names the section in each error. The multi-WAN checks
// (R-MWAN-2) take the same list.
func DecodeTargets(path string, x any, errs []string) ([]string, []string) {
	l, ok := x.([]any)
	if !ok || len(l) == 0 || len(l) > MaxTargets {
		return nil, append(errs, fmt.Sprintf(path+".targets: must be a list of 1 to %d entries: gateway, dhcp_dns, public or an IPv4 address", MaxTargets))
	}
	var out []string
	seen := map[string]bool{}
	for _, e := range l {
		s, ok := e.(string)
		switch {
		case !ok:
			errs = append(errs, fmt.Sprintf(path+".targets: %v is not a string", e))
			continue
		case s == Gateway || s == DHCPDNS || s == Public:
		default:
			a, err := netip.ParseAddr(s)
			if err != nil || !a.Is4() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.String() != s {
				errs = append(errs, fmt.Sprintf(path+".targets: %q is not gateway, dhcp_dns, public or a unicast IPv4 address", s))
				continue
			}
		}
		if seen[s] {
			errs = append(errs, fmt.Sprintf(path+".targets: %q is listed twice", s))
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, errs
}

func decodeDuration(m *config.Map, key string, def, lo, hi time.Duration, errs []string) (time.Duration, []string) {
	x, present := m.Get(key)
	if !present {
		return def, errs
	}
	s, _ := x.(string)
	d, err := time.ParseDuration(s)
	if err != nil || d < lo || d > hi {
		return def, append(errs, fmt.Sprintf("wan.monitor.%s: must be a duration from %s to %s, such as \"%s\"", key, lo, hi, def))
	}
	return d, errs
}
