// SPDX-License-Identifier: GPL-2.0-only

package sysctl

// Section is the v2 `sysctl` section (Q-CFG-4).
type Section struct {
	Tuning     map[string]any              `yaml:"tuning,omitempty" json:"tuning,omitempty"`
	Interfaces map[string]InterfaceSection `yaml:"interfaces,omitempty" json:"interfaces,omitempty"`
	// Silence lists TunableWarn keys whose warning is switched off; a core, critical or dangerous key cannot be silenced.
	Silence   []string       `yaml:"silence,omitempty" json:"silence,omitempty"`
	Dangerous map[string]any `yaml:"dangerous,omitempty" json:"dangerous,omitempty"`
	// Partial names interfaces (set by the resolver, never read from the config) that get only their explicitly set keys, no catalogue defaults:
	// a heartbeat interface that is also the LAN keeps its forwarding and accept_ra (Q-HA-9).
	Partial map[string]bool `yaml:"-" json:"-"`
}

// InterfaceSection holds the per-interface settings; absent (nil) fields take the catalogue default.
type InterfaceSection struct {
	IPv6 *IPv6 `yaml:"ipv6,omitempty" json:"ipv6,omitempty"`
}

// IPv6 are the vetted per-interface IPv6 keys.
type IPv6 struct {
	Disable     *bool  `yaml:"disable,omitempty" json:"disable,omitempty"`
	AcceptRA    *int64 `yaml:"accept_ra,omitempty" json:"accept_ra,omitempty"`
	Forwarding  *int64 `yaml:"forwarding,omitempty" json:"forwarding,omitempty"`
	AddrGenMode *int64 `yaml:"addr_gen_mode,omitempty" json:"addr_gen_mode,omitempty"`
}

// field returns the value of an IfField as an int64.
func (i *IPv6) field(name string) (int64, bool) {
	if i == nil {
		return 0, false
	}
	switch name {
	case "disable":
		if i.Disable != nil {
			if *i.Disable {
				return 1, true
			}
			return 0, true
		}
	case "accept_ra":
		if i.AcceptRA != nil {
			return *i.AcceptRA, true
		}
	case "forwarding":
		if i.Forwarding != nil {
			return *i.Forwarding, true
		}
	case "addr_gen_mode":
		if i.AddrGenMode != nil {
			return *i.AddrGenMode, true
		}
	}
	return 0, false
}
