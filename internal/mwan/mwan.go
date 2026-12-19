// SPDX-License-Identifier: GPL-2.0-only

// Package mwan is multi-WAN (docs/spec/multiwan.md, Q-RT-3): the `check` section of the WAN and of each uplink (R-MWAN-2), and the numbering of the
// members, which the renderer and the selector share (multiwan.md section 2: member i has table TableBase+i and mark MarkBase+i).
package mwan

import (
	"fmt"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/wanmon"
)

// The member numbering (multiwan.md section 2). The WAN is member 0, the uplinks 1 to n in file order.
const (
	TableBase  = 200
	MarkBase   = 0x100
	MaxMembers = 15 // the WAN and at most 14 uplinks (R-MWAN-1)
	MaxTier    = 9
	WanTier    = 1 // the default tier of the WAN
	UplinkTier = 2 // the default tier of an uplink
)

// Table is the routing table of member i.
func Table(i int) int { return TableBase + i }

// Mark is the packet and conntrack mark of member i.
func Mark(i int) uint32 { return uint32(MarkBase + i) }

// The check's defaults and bounds (R-MWAN-2).
const (
	DefaultInterval  = time.Second
	DefaultDownAfter = 5 * time.Second
	DefaultUpAfter   = 30 * time.Second
	MinInterval      = 200 * time.Millisecond
	MaxInterval      = time.Minute
	MaxAfter         = time.Hour
)

// CheckKeys are the keys of a `check` section.
var CheckKeys = []string{"targets", "interval", "down_after", "up_after"}

// Check is a member's health check (R-MWAN-2).
type Check struct {
	Targets   []string      `json:"targets"`    // the classes and IPv4 addresses of wan.monitor, in order
	Interval  time.Duration `json:"interval"`   // between probes
	DownAfter time.Duration `json:"down_after"` // no answer this long: down
	UpAfter   time.Duration `json:"up_after"`   // answers this long: up again
}

// DefaultCheck is the check of a member without a `check` section.
func DefaultCheck() Check {
	return Check{Targets: []string{wanmon.Gateway}, Interval: DefaultInterval, DownAfter: DefaultDownAfter, UpAfter: DefaultUpAfter}
}

// DecodeCheck reads a `check` section at path (absent: v nil, the defaults). errs are "path...: text" lines.
func DecodeCheck(path string, v any) (Check, []string) {
	c := DefaultCheck()
	if v == nil {
		return c, nil
	}
	m, ok := v.(*config.Map)
	if !ok {
		return c, []string{path + ": must be a mapping (targets, interval, down_after, up_after; R-MWAN-2)"}
	}
	var errs []string
	for _, k := range m.Keys() {
		s, _ := k.(string)
		known := false
		for _, a := range CheckKeys {
			known = known || a == s
		}
		if !known {
			errs = append(errs, fmt.Sprintf("%s.%v: unknown key (the keys are targets, interval, down_after, up_after)", path, k))
		}
	}
	if x, present := m.Get("targets"); present {
		c.Targets, errs = wanmon.DecodeTargets(path, x, errs)
	}
	c.Interval, errs = duration(path, m, "interval", DefaultInterval, MinInterval, MaxInterval, errs)
	c.DownAfter, errs = duration(path, m, "down_after", DefaultDownAfter, MinInterval, MaxAfter, errs)
	c.UpAfter, errs = duration(path, m, "up_after", DefaultUpAfter, MinInterval, MaxAfter, errs)
	if len(errs) == 0 && c.DownAfter < 2*c.Interval {
		errs = append(errs, path+".down_after: must be at least twice the interval, so one lost probe never takes the member down")
	}
	if len(errs) == 0 && c.UpAfter < c.DownAfter {
		errs = append(errs, path+".up_after: must be at least down_after, so a member that flaps does not come back at once")
	}
	return c, errs
}

func duration(path string, m *config.Map, key string, def, lo, hi time.Duration, errs []string) (time.Duration, []string) {
	x, present := m.Get(key)
	if !present {
		return def, errs
	}
	s, _ := x.(string)
	d, err := time.ParseDuration(s)
	if err != nil || d < lo || d > hi {
		return def, append(errs, fmt.Sprintf("%s.%s: must be a duration from %s to %s, such as \"%s\"", path, key, lo, hi, def))
	}
	return d, errs
}

// Member is what the choice needs of a member (multiwan.md section 3).
type Member struct {
	Name string
	Tier int
	Mark uint32
}

// Choose is the active set (multiwan.md section 3): the members that are up in the lowest tier that has a member up; with none up anywhere, every member of the
// lowest tier (the box keeps trying). up[i] is member i's state. The order is member order.
func Choose(ms []Member, up []bool) []Member {
	best := 0
	for i, x := range ms {
		if up[i] && (best == 0 || x.Tier < best) {
			best = x.Tier
		}
	}
	all := best == 0
	if all {
		for _, x := range ms {
			if best == 0 || x.Tier < best {
				best = x.Tier
			}
		}
	}
	var out []Member
	for i, x := range ms {
		if x.Tier == best && (all || up[i]) {
			out = append(out, x)
		}
	}
	return out
}

// PickRule is the one rule of the mwan_pick chain for an active set (R-MWAN-5; the choice of multiwan.md section 3): one member's mark, or a hash of the client's address over
// several, so one client's connections stay on one member. why ends the comment (rendered, or the selector's reason).
func PickRule(active []Member, why string) string {
	names := make([]string, len(active))
	for i, x := range active {
		names[i] = x.Name
	}
	comment := fmt.Sprintf(` comment "uplink pick: %s (%s)"`, strings.Join(names, ", "), why)
	if len(active) == 1 {
		return fmt.Sprintf("ct mark set 0x%x", active[0].Mark) + comment
	}
	parts := make([]string, len(active))
	for i, x := range active {
		parts[i] = fmt.Sprintf("%d : 0x%x", i, x.Mark)
	}
	return fmt.Sprintf("ct mark set jhash ip saddr mod %d map { %s }", len(active), strings.Join(parts, ", ")) + comment
}

// OwnRule is a rule of the mwan_own chain (R-MWAN-5): a connection of the box from a member's static address leaves by that member. The chain holds it
// only while the member counts as up (R-MWAN-7): the first route lookup gives an unbound socket the WAN's address, and a pin then would keep the box's own
// connections on a member that is down.
func OwnRule(name, addr string, mark uint32) string {
	return fmt.Sprintf(`ct state new ip saddr %s ct mark set 0x%x comment "%s: its own address leaves by it"`, addr, mark, name)
}
