// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"io"
	"net/netip"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/natleak"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// Options are the role switches of R-APPLY-2 and the flags of R-APPLY-1.
type Options struct {
	Root           string // dmz_root: the prefix of every written path (tests only)
	ManageServices bool   // dmz_manage_services
	ManagePackages bool   // dmz_manage_packages
	// NoInstall: the packages are checked, never installed; a missing one fails the apply naming it (R-APPLY-64: the daemon, whose confined
	// domain dmzd_t does not run the package manager, Q-FED-8). `dmzctl apply` installs them first with InstallPackages.
	NoInstall        bool
	RenameLinks      bool // dmz_rename_links
	ManageResolvConf bool // dmz_manage_resolv_conf
	Validate         bool // dmz_validate
	SetOwner         bool // dmz_set_owner
	ForceNetwork     bool // dmz_force_network
	Check            bool // --check
	Tags             []string
	OSFamily         string // the OSFamily of an internal/distro family (R-APPLY-3)
	SSHConnection    string // $SSH_CONNECTION of the process that runs the apply
	ClientAddr       string // the address of the API client that runs the apply (Q-APPLY-6); used when SSHConnection is empty
	// ManagementDevices names the management interfaces explicitly (Q-APPLY-6); it wins over the client-address lookup.
	ManagementDevices []string
}

// DefaultOptions are the defaults of R-APPLY-2.
func DefaultOptions() Options {
	return Options{ManageServices: true, ManagePackages: true, ManageResolvConf: true, Validate: true, SetOwner: true, OSFamily: "Archlinux"}
}

// Link is a NIC the config expects (R-APPLY-8 `links`).
type Link struct{ Name, Mac, MatchName string }

// VLink is a virtual link of the plan (R-APPLY-8 `virtual_links`): a vlan, bond or bridge, or the 6in4 device (kind "sit").
type VLink struct {
	Name, Kind string
	Parent     string // vlan
	ID         int64  // vlan
	Local      string // sit: "" = any
	Remote     string
	TTL        int64
}

// Extras are the keys the render step adds to the plan for the apply (R-APPLY-8).
type Extras struct {
	// Secrets are every secret file the document references (secretfiles.Needed), set by the caller, which holds the document (R-APPLY-63)
	Secrets        []secretfiles.Ref
	Links          []Link
	VirtualLinks   []VLink
	HAIPv6         bool
	HASiteNS       []string // Q-HA-6: namespaces with a site peer only the HA MASTER holds
	DNSEnabled     bool
	WanDNS         []string
	Tunnels        []string
	LinkOverlay    *model.LinkOverlay // the active link-local overlay: the apply sets its endpoint with wg (networkd cannot)
	LinkOverlayKey string             // the pair key file the link-local overlay's WireGuard key is copied from (Q-HA-9); "" without an active overlay
	AdminKeys      []string           // the admin overlay's private key files (docs/dev/design/overlay-api-v2.md S1)
	HASecretFile   string
	HASyncKeyFile  string
	BirdConfigFile string
	// HAInterfaces are the interfaces keepalived (VRRP) and conntrackd bind: the WAN (the underlay with a shared WAN), each LAN zone and the links
	// they sit on, the HA link. R-APPLY-19: a dropped link restarts the two daemons only when it is one of these (report-26).
	HAInterfaces []string
	// SharedWan is the shared WAN device of a shared-WAN pair (wan.name), "" otherwise: the dhcpcd-wan handler acts only where it exists (R-SW-46).
	SharedWan string
	// Wan is the WAN device and WanAnnounce the static addresses dmzd announces on it with gratuitous ARP (R-NET-15, model.AnnounceAddrs); empty when none.
	Wan         string
	WanAnnounce []netip.Addr
	// NatHeal is what the ruleset load hands to the self-heal (R-NAT-9): the WAN and the networks the lan -> wan NAT rule translates; zero without one.
	NatHeal natleak.Scope
}

// Input is what the engine applies.
type Input struct {
	Plan   *plan.Plan
	Extras Extras
}

// Log receives the engine's messages (what Ansible would print).
type Log = io.Writer

// ExtrasFromModel computes the R-APPLY-8 keys from the model.
func ExtrasFromModel(m *model.Model) Extras {
	x := Extras{HAIPv6: m.Ha != nil && m.IPv6On(), HASiteNS: m.HASiteNamespaces(), BirdConfigFile: "", WanDNS: []string{}}
	// links: the WAN (the underlay name with a shared WAN), each LAN zone, each uplink, the HA link, each without `link:`, then the ethernet links.
	wanName := m.Wan.Name
	if m.Ha != nil && m.Ha.Shared != nil {
		wanName = m.Ha.Shared.Underlay
	}
	add := func(l model.Link, name string) {
		if l.Via != nil && *l.Via != "" {
			return
		}
		mn := ""
		if l.MatchName != nil {
			mn = *l.MatchName
		}
		x.Links = append(x.Links, Link{name, l.Mac, mn})
	}
	add(m.Wan.Link, wanName)
	for _, l := range m.Lans { // R-LINK-4, report-07: every matched LAN zone, in file order (a zone on a declared link is skipped by add)
		add(l.Link, l.Name)
	}
	for _, u := range m.Uplinks { // R-MWAN-3: an uplink's NIC is named, renamed and never "unused"
		add(u.Link, u.Name)
	}
	for _, it := range m.Interfaces { // R-NET-17: a plain interface's NIC too
		if !it.Dummy { // Q-NET-12: a dummy has no NIC to name
			add(it.Link, it.Name)
		}
	}
	if m.Ha != nil {
		add(m.Ha.Link, m.Ha.Link.Name)
	}
	for _, l := range m.Links {
		if l.Kind == "ethernet" {
			mn := ""
			if l.MatchName != nil {
				mn = *l.MatchName
			}
			x.Links = append(x.Links, Link{l.Name, l.Mac, mn})
		}
	}
	x.HAInterfaces = haInterfaces(m, wanName)
	if m.Ha != nil && m.Ha.Shared != nil {
		x.SharedWan = m.Wan.Name
	}
	if m.Ha != nil && m.Ha.Overlay.Active() {
		x.LinkOverlayKey = paths.HAPairKey
		x.LinkOverlay = m.Ha.Overlay
	}
	if m.Admin != nil && len(m.Admin.Paths) > 0 {
		x.AdminKeys = []string{model.AdminKeyFile} // R-OVL-2: one key for every path
	}
	for _, l := range m.Links {
		if l.Kind == "ethernet" {
			continue
		}
		// R-LINK-10: every declared non-ethernet link, then the 6in4 device
		v := VLink{Name: l.Name, Kind: l.Kind}
		if l.Parent != nil {
			v.Parent = *l.Parent
		}
		if l.Vid != nil {
			v.ID = *l.Vid
		}
		x.VirtualLinks = append(x.VirtualLinks, v)
	}
	if v6 := m.Wan.IPv6; v6 != nil && v6.Mode == "tunnel" {
		t := v6.Tunnel
		local := "any"
		switch {
		case t.Local != nil:
			local = t.Local.String()
		case m.Wan.Addr != nil:
			local = m.Wan.Addr.Addr.String()
		}
		x.VirtualLinks = append(x.VirtualLinks, VLink{Name: m.Wan.TunnelName(), Kind: "sit", Local: local, Remote: t.Server.String(), TTL: t.TTL})
	}
	for _, l := range m.Lans {
		if l.Dns.Enabled {
			x.DNSEnabled = true
		}
	}
	for _, a := range m.Wan.Dns {
		x.WanDNS = append(x.WanDNS, a.String())
	}
	for _, t := range m.Tunnels() {
		x.Tunnels = append(x.Tunnels, t.Name)
	}
	if m.Ha != nil {
		x.HASecretFile = m.Ha.SecretFile
		if m.Ha.Shared != nil {
			x.HASyncKeyFile = m.Ha.Shared.SyncKeyFile
		}
	}
	if m.Bird != nil {
		x.BirdConfigFile = m.Bird.ConfigFile
	} else if m.Routing != nil {
		x.BirdConfigFile = "/etc/bird/dmz-bird.conf" // R-RTG-11: dmzd owns BIRD's main configuration while routing: is used without a bird: block
	}
	x.NatHeal, _ = natleak.ScopeOf(m)
	if a := m.AnnounceAddrs(); len(a) > 0 { // R-NET-15
		x.Wan, x.WanAnnounce = m.Wan.Name, a
	}
	return x
}

// haInterfaces is Extras.HAInterfaces (R-APPLY-19): the interface names keepalived and conntrackd bind.
func haInterfaces(m *model.Model, wanName string) []string {
	if m.Ha == nil {
		return nil
	}
	out := []string{wanName}
	for _, l := range m.Lans {
		out = append(out, l.Name)
		if l.Link.Via != nil && *l.Link.Via != "" {
			out = append(out, *l.Link.Via)
		}
	}
	out = append(out, m.Ha.Link.Name)
	return out
}
