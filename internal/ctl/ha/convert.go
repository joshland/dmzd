// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
	"git.ashbyte.com/Firewallers/dmzd/internal/webbs"
)

// R-CLI-66: `dmzctl ha convert` turns the standalone gateway.yml of this node into the two files of a pair. It writes new files only, never the live one.

// Names of the two files `ha convert` writes, and the paths of the secrets the ha block names (never created here: `dmzctl bootstrap` makes them).
const (
	PrimaryFile   = "gateway.primary.yml"
	SecondaryFile = "gateway.secondary.yml"
	macPrefix     = "FILL-IN-MAC-OF-" // the migrator's spelling (opnsense.MACPlaceholder, R-MIG-3)
)

// ConvertOpts are the flags of `ha convert`.
type ConvertOpts struct {
	Shape         string // vip or shared
	HANIC         string // MAC of the HA NIC on this node
	HAVLAN        int    // or a VLAN id on the LAN NIC
	HANet         string // default 192.168.255.0/30
	SecHostname   string
	SecWANMAC     string
	SecLANMAC     string
	SecHAMAC      string
	VRID          int
	Preempt       bool
	PrimaryWAN    string
	SecondaryWAN  string
	PrimaryLAN    string
	SecondaryLAN  string
	WANDHCP       bool
	Witness       string
	TakebackDelay int
}

// Converted is the result: both documents, the placeholders left in the secondary and the notes for the admin.
type Converted struct {
	Primary, Secondary *config.Map
	Placeholders       []string // FILL-IN-MAC-OF-... values still in the secondary
	Notes              []string
}

func convertSpec() *cli.Spec {
	str := func(n, metavar, help string) *cli.Flag {
		return &cli.Flag{Names: []string{"--" + n}, Dest: n, Kind: cli.String, Metavar: metavar, Help: help}
	}
	return &cli.Spec{
		Name: "convert", Root: cli.RootConfig, Help: "turn this standalone gateway.yml into the files of an A/B pair (writes new files, never the live one)",
		Desc: "Reads the standalone gateway.yml of this node (-c FILE), which becomes the PRIMARY, and writes gateway.primary.yml (the file plus the ha block, with this node's own addresses changed) " +
			"and gateway.secondary.yml (the mirror for the backup box) to --out-dir. The live file is never touched. Comments of the source are not kept. " +
			"The secrets are not made here: `dmzctl bootstrap` creates them on the primary and `dmzctl bootstrap --join` fetches them on the secondary. " +
			"The procedure is in docs/install/HA-CONVERT.md.",
		Flags: []*cli.Flag{
			{Names: []string{"--shape"}, Dest: "shape", Kind: cli.String, Choices: []string{"vip", "shared"}, Required: true, Metavar: "vip|shared", Help: "vip: static WAN addresses and a WAN VIP; shared: one WAN address by DHCP held by the active node"},
			str("ha-nic", "MAC", "the NIC of the HA link on this node"),
			{Names: []string{"--ha-vlan"}, Dest: "ha-vlan", Kind: cli.Int, Metavar: "ID", Help: "or a VLAN on the LAN NIC carries the HA link"},
			str("ha-net", "CIDR", "the HA link network (default 192.168.255.0/30: primary .1, secondary .2)"),
			str("secondary-hostname", "NAME", "hostname of the backup box (default <hostname>-b)"),
			str("secondary-wan-mac", "MAC", "WAN NIC MAC of the backup box (else a FILL-IN placeholder)"),
			str("secondary-lan-mac", "MAC", "LAN NIC MAC of the backup box (else a FILL-IN placeholder)"),
			str("secondary-ha-mac", "MAC", "HA NIC MAC of the backup box (else a FILL-IN placeholder)"),
			{Names: []string{"--vrid"}, Dest: "vrid", Kind: cli.Int, Default: "10", Help: "VRRP id, 1 to 255"},
			{Names: []string{"--preempt"}, Dest: "preempt", Kind: cli.Bool, Help: "the primary takes the VIPs back after recovery (the default)"},
			{Names: []string{"--no-preempt"}, Dest: "no-preempt", Kind: cli.Bool, Help: "the primary does not take the VIPs back"},
			str("primary-wan", "ADDR/LEN", "vip shape: this node's own WAN address (the old WAN address becomes ha.vip.wan)"),
			str("secondary-wan", "ADDR/LEN", "vip shape: the backup's own WAN address"),
			str("primary-lan", "ADDR/LEN", "this node's own LAN address (default: the next free host address above the old one)"),
			str("secondary-lan", "ADDR/LEN", "the backup's own LAN address (default: the next free one after that)"),
			{Names: []string{"--wan-dhcp"}, Dest: "wan-dhcp", Kind: cli.Bool, Help: "shared shape on a static WAN: switch the WAN address to DHCP (it changes how the box gets its WAN address)"},
			str("witness", "ADDR", "shared shape: a LAN host that breaks ties (optional)"),
			{Names: []string{"--takeback-delay"}, Dest: "takeback-delay", Kind: cli.Int, Default: "300", Help: "shared shape: seconds before the primary takes back, at least 30"},
			str("out-dir", "DIR", "where the two files go (default: the directory of the config)"),
			{Names: []string{"--force"}, Dest: "force", Kind: cli.Bool, Help: "overwrite the output files when they exist"},
		},
		Run: runConvert,
	}
}

func runConvert(c *cli.Ctx, a *cli.Args) int {
	o := ConvertOpts{
		Shape: a.Str("shape"), HANIC: a.Str("ha-nic"), HAVLAN: a.Int("ha-vlan"), HANet: a.Str("ha-net"), SecHostname: a.Str("secondary-hostname"),
		SecWANMAC: a.Str("secondary-wan-mac"), SecLANMAC: a.Str("secondary-lan-mac"), SecHAMAC: a.Str("secondary-ha-mac"), VRID: a.Int("vrid"),
		Preempt: !a.Bool("no-preempt"), PrimaryWAN: a.Str("primary-wan"), SecondaryWAN: a.Str("secondary-wan"), PrimaryLAN: a.Str("primary-lan"),
		SecondaryLAN: a.Str("secondary-lan"), WANDHCP: a.Bool("wan-dhcp"), Witness: a.Str("witness"), TakebackDelay: a.Int("takeback-delay"),
	}
	if a.Bool("preempt") && a.Bool("no-preempt") {
		return c.Failf("--preempt and --no-preempt are opposites: give one")
	}
	if a.Has("ha-vlan") && o.HAVLAN == 0 {
		return c.Failf("--ha-vlan 0 is not a VLAN id (1 to 4094)")
	}
	if o.HANIC == "" && o.HAVLAN == 0 {
		msg := "name the HA link: --ha-nic MAC (a NIC of its own) or --ha-vlan ID (a VLAN on the LAN NIC)"
		if nics, err := webbs.ListNICs(c.RP("/sys/class/net")); err == nil && len(nics) > 0 {
			msg += "\nthe NICs of this machine:"
			for _, n := range nics {
				carrier := "no link"
				if n.Carrier {
					carrier = "link up"
				}
				msg += fmt.Sprintf("\n  %-10s %s  %s", n.Name, n.MAC, carrier)
			}
		}
		return c.Failf("%s", msg)
	}
	path := c.ConfigPath(a)
	cfg, err := cli.LoadConfig(path)
	if err != nil {
		return c.Fail(err)
	}
	res, err := Convert(cfg, o)
	if err != nil {
		return c.Fail(err)
	}
	dir := a.Str("out-dir")
	if dir == "" {
		dir = filepath.Dir(path)
	}
	pp, sp := filepath.Join(dir, PrimaryFile), filepath.Join(dir, SecondaryFile)
	if !a.Bool("force") {
		for _, p := range []string{pp, sp} {
			if _, err := os.Stat(p); err == nil {
				return c.Failf("%s exists: remove it or give --force (nothing was written)", p)
			}
		}
	}
	ptxt, err := dumpPair(res.Primary, "PRIMARY", path, nil)
	if err != nil {
		return c.Fail(err)
	}
	stxt, err := dumpPair(res.Secondary, "SECONDARY", path, res.Placeholders)
	if err != nil {
		return c.Fail(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return c.Failf("cannot create %s: %v", dir, err)
	}
	for _, f := range []struct{ p, t string }{{pp, ptxt}, {sp, stxt}} {
		if err := os.WriteFile(f.p, []byte(f.t), 0o644); err != nil {
			return c.Failf("cannot write %s: %v", f.p, err)
		}
	}
	c.Printf("wrote %s (this node, the primary)\nwrote %s (the backup box)\n", pp, sp)
	c.Println("the live " + path + " was not touched. Comments of the source file are not kept in the new files.")
	for _, n := range res.Notes {
		c.Println("note: " + n)
	}
	if len(res.Placeholders) > 0 {
		c.Printf("\nTHE SECONDARY FILE DOES NOT VALIDATE YET: fill in %d MAC address(es) in %s:\n", len(res.Placeholders), sp)
		for _, p := range res.Placeholders {
			c.Println("  " + p)
		}
		c.Println("everything else of it was checked with dummy MACs; the real validation waits for the MACs (dmzctl validate on the backup box).")
	}
	c.Printf(`
order of commands (the whole procedure, with the rollback of each step, is docs/install/HA-CONVERT.md):
  1. fill in the secondary's MACs (if any), then:  dmzctl validate %s   and   dmzctl validate %s --peer %s
  2. copy %s to the backup box as /etc/dmz/gateway.yml (dmzd installed, dmzctl host check clean)
  3. on this node: dmzctl backup create ; dmzctl validate %s ; cp %s /etc/dmz/gateway.yml ; dmzctl apply --check
  4. on this node: dmzctl bootstrap --no-takeover (creates the secrets the apply needs, prints the pairing token)
  5. from the console (the pair adds and renames NICs, each link drops briefly): dmzctl apply -e dmz_rename_links=true
     (applied at once, with no rollback timer: dmzctl restore --last-good undoes it)
  6. on the backup: dmzctl bootstrap --join TOKEN, then from its console: dmzctl host takeover --rename-links (it confirms with dmzctl host confirm)
  7. on both: dmzctl ha pair (link-local pair); then dmzctl ha status, dmzctl doctor, dmzctl converged
`, sp, pp, sp, sp, pp, pp)
	return 0
}

// DumpPair is the file text of one converted document (no placeholders), for `ha add`.
func DumpPair(m *config.Map, which, src string) (string, error) { return dumpPair(m, which, src, nil) }

// dumpPair is the file text: a header and the dump in insertion order.
func dumpPair(m *config.Map, which, src string, fill []string) (s string, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("cannot write the config as YAML: %v", p)
		}
	}()
	h := fmt.Sprintf("# Generated by dmzctl ha convert (R-CLI-66) from %s: the %s file of a pair.\n# Comments of the source were not kept. The secrets are not in this file: dmzctl bootstrap creates them.\n", src, which)
	if len(fill) > 0 {
		h += "# FILL IN the FILL-IN-MAC-OF-... values below with the MACs of the backup box before dmzctl validate.\n"
	}
	return h + pyyaml.Dump(cli.ToYAML(m)), nil
}

// ---- the conversion

func mp(m *config.Map, k string) *config.Map {
	v, _ := m.Get(k)
	r, _ := v.(*config.Map)
	return r
}

func ms(m *config.Map, k string) string {
	if m == nil {
		return ""
	}
	v, _ := m.Get(k)
	s, _ := v.(string)
	return s
}

func dropKeys(m *config.Map, keys ...string) *config.Map {
	n := config.NewMap()
	for _, k := range m.Keys() {
		ks, _ := k.(string)
		skip := false
		for _, d := range keys {
			skip = skip || ks == d
		}
		if !skip {
			v, _ := m.Get(k)
			n.Set(k, v)
		}
	}
	return n
}

func kv(kvs ...any) *config.Map {
	m := config.NewMap()
	for i := 0; i+1 < len(kvs); i += 2 {
		m.Set(kvs[i], kvs[i+1])
	}
	return m
}

// scalarAddrs collects every IPv4 address that appears as a value in the document: what is "static elsewhere".
func scalarAddrs(v any, out map[netip.Addr]bool) {
	switch t := v.(type) {
	case *config.Map:
		for _, k := range t.Keys() {
			x, _ := t.Get(k)
			scalarAddrs(x, out)
		}
	case []any:
		for _, x := range t {
			scalarAddrs(x, out)
		}
	case string:
		for _, part := range strings.Split(t, "-") {
			part = strings.TrimSpace(part)
			if p, err := netip.ParsePrefix(part); err == nil {
				out[p.Addr()] = true
			} else if ad, err := netip.ParseAddr(part); err == nil {
				out[ad] = true
			}
		}
	}
}

func dhcpRange(lan *config.Map) (lo, hi netip.Addr, ok bool) {
	d := mp(lan, "dhcp")
	if d == nil {
		return lo, hi, false
	}
	if v, has := d.Get("enabled"); has && !validate.Truthy(v) {
		return lo, hi, false
	}
	l, h, found := strings.Cut(ms(d, "range"), "-")
	if !found {
		return lo, hi, false
	}
	lo, e1 := netip.ParseAddr(strings.TrimSpace(l))
	hi, e2 := netip.ParseAddr(strings.TrimSpace(h))
	return lo, hi, e1 == nil && e2 == nil
}

// Convert builds the pair from the standalone document cfg (R-CLI-66). cfg is not changed.
func Convert(cfg *config.Map, o ConvertOpts) (*Converted, error) {
	if o.Shape != "vip" && o.Shape != "shared" {
		return nil, cli.Errorf("--shape is vip or shared")
	}
	if o.HANIC != "" && o.HAVLAN != 0 {
		return nil, cli.Errorf("--ha-nic and --ha-vlan are two ways to carry the HA link: give one")
	}
	if o.VRID == 0 {
		o.VRID = 10
	}
	if o.VRID < 1 || o.VRID > 255 {
		return nil, cli.Errorf("--vrid must be 1 to 255")
	}
	if o.HAVLAN < 0 || o.HAVLAN > 4094 {
		return nil, cli.Errorf("--ha-vlan must be 1 to 4094")
	}
	if o.HANIC != "" {
		m, err := validate.NormMAC(o.HANIC)
		if err != nil {
			return nil, cli.Errorf("--ha-nic: %v", err)
		}
		o.HANIC = m
	}
	for _, f := range []*string{&o.SecWANMAC, &o.SecLANMAC, &o.SecHAMAC} {
		if *f != "" {
			m, err := validate.NormMAC(*f)
			if err != nil {
				return nil, cli.Errorf("a --secondary-...-mac: %v", err)
			}
			*f = m
		}
	}
	if o.Shape == "shared" && o.TakebackDelay == 0 {
		o.TakebackDelay = 300
	}
	if o.Shape == "shared" && o.TakebackDelay < 30 {
		return nil, cli.Errorf("--takeback-delay must be at least 30 seconds")
	}
	// the source must be a standalone
	if ha := mp(cfg, "ha"); ha != nil {
		if v, has := ha.Get("enabled"); !has || validate.Truthy(v) {
			return nil, cli.Errorf("this config already has HA (ha.enabled): convert takes a standalone file. Use `dmzctl ha status` for a pair, or set ha.enabled: false first")
		}
	}
	if errs := validate.Validate(cfg); len(errs) > 0 {
		return nil, cli.Errorf("the standalone config is invalid, fix it first:\n  - %s", strings.Join(errs, "\n  - "))
	}
	wanV, _ := cfg.Get("wan")
	if _, isList := wanV.([]any); isList {
		return nil, cli.Errorf("a WAN given as a list cannot be converted (R-HA-2)")
	}
	if pf := mp(cfg, "performance"); pf != nil {
		if v, has := pf.Get("flowtable"); has && validate.Truthy(v) {
			return nil, cli.Errorf("performance.flowtable: true is refused with HA (R-HA-2: offloaded flows are not kept in sync by conntrackd): turn it off first")
		}
	}
	wan := mp(cfg, "wan")
	zones := lanZones(cfg)
	if len(zones) == 0 {
		return nil, cli.Errorf("the config has no lan section")
	}
	lan := zones[0]
	if ms(wan, "mode") == "bird" {
		return nil, cli.Errorf("a bird WAN or LAN is not converted: a pair with BGP needs its own routing design (R-HA-22, R-BGP-9 is open); build that pair with dmz-setup")
	}
	for _, z := range zones {
		if ms(z, "mode") == "bird" {
			return nil, cli.Errorf("a bird WAN or LAN is not converted: a pair with BGP needs its own routing design (R-HA-22, R-BGP-9 is open); build that pair with dmz-setup")
		}
	}
	if len(zones) > 1 && o.HAVLAN > 0 {
		return nil, cli.Errorf("--ha-vlan with several LAN zones is not converted: give the HA link its own NIC (--ha-nic)")
	}
	res := &Converted{}

	// the LAN: the old address becomes the shared one
	lanPfx, err := netip.ParsePrefix(ms(lan, "address"))
	if err != nil || !lanPfx.Addr().Is4() {
		return nil, cli.Errorf("lan.address is not an IPv4 address with a prefix length; convert needs it")
	}
	vipLAN := lanPfx.String()
	taken := map[netip.Addr]bool{}
	scalarAddrs(cfg, taken)
	lo, hi, hasRange := dhcpRange(lan)
	inRange := func(ad netip.Addr) bool { return hasRange && ad.Compare(lo) >= 0 && ad.Compare(hi) <= 0 }
	ownLAN := func(flag, val string, avoid map[netip.Addr]bool) (netip.Prefix, error) {
		if val != "" {
			p, err := netip.ParsePrefix(val)
			if err != nil || !p.Addr().Is4() {
				return p, cli.Errorf("%s is not an IPv4 ADDR/LEN", flag)
			}
			if p.Masked() != lanPfx.Masked() {
				return p, cli.Errorf("%s %s is outside the LAN %s", flag, val, lanPfx.Masked())
			}
			return p, nil
		}
		for ad := lanPfx.Addr().Next(); lanPfx.Contains(ad) && lanPfx.Contains(ad.Next()); ad = ad.Next() {
			if !inRange(ad) && !taken[ad] && !avoid[ad] {
				return netip.PrefixFrom(ad, lanPfx.Bits()), nil
			}
		}
		return netip.Prefix{}, cli.Errorf("no free host address above %s in %s for %s: give it explicitly", lanPfx.Addr(), lanPfx.Masked(), flag)
	}
	pLAN, err := ownLAN("--primary-lan", o.PrimaryLAN, nil)
	if err != nil {
		return nil, err
	}
	sLAN, err := ownLAN("--secondary-lan", o.SecondaryLAN, map[netip.Addr]bool{pLAN.Addr(): true})
	if err != nil {
		return nil, err
	}
	if pLAN.Addr() == sLAN.Addr() || pLAN.Addr() == lanPfx.Addr() || sLAN.Addr() == lanPfx.Addr() {
		return nil, cli.Errorf("the two own LAN addresses and the shared one (%s) must differ", lanPfx.Addr())
	}
	for _, p := range []struct {
		flag string
		ad   netip.Addr
	}{{"--primary-lan", pLAN.Addr()}, {"--secondary-lan", sLAN.Addr()}} {
		if inRange(p.ad) {
			return nil, cli.Errorf("%s %s is inside the DHCP range %s - %s of the LAN: a client could be handed it. Choose another address or shrink the range", p.flag, p.ad, lo, hi)
		}
		if taken[p.ad] {
			return nil, cli.Errorf("%s %s is already used in this config (a static address, a reservation or a route): choose another", p.flag, p.ad)
		}
	}

	// R-CLI-66: the first zone's IPv6 gateway becomes the shared ha.vip.lan6 (R-VAL-332) and each node gets an own address of the prefix
	// (R-VAL-331), the next free ones above it, as for IPv4
	var vipLAN6 string
	var pLAN6, sLAN6 netip.Prefix
	if l6 := mp(lan, "ipv6"); l6 != nil && ms(l6, "prefix") != "" {
		pre, err := netip.ParsePrefix(ms(l6, "prefix"))
		if err != nil || !pre.Addr().Is6() {
			return nil, cli.Errorf("lan.ipv6.prefix is not an IPv6 prefix; convert needs it")
		}
		pre = pre.Masked()
		gw := netip.PrefixFrom(pre.Addr().Next(), 64)
		if a := ms(l6, "address"); a != "" {
			if gw, err = netip.ParsePrefix(a); err != nil {
				return nil, cli.Errorf("lan.ipv6.address is not an IPv6 ADDR/LEN; convert needs it")
			}
		}
		next := func(after netip.Addr, avoid map[netip.Addr]bool) (netip.Prefix, error) {
			for ad := after.Next(); pre.Contains(ad); ad = ad.Next() {
				if !taken[ad] && !avoid[ad] {
					return netip.PrefixFrom(ad, gw.Bits()), nil
				}
			}
			return netip.Prefix{}, cli.Errorf("no free IPv6 address above %s in %s", gw.Addr(), pre)
		}
		if pLAN6, err = next(gw.Addr(), nil); err != nil {
			return nil, err
		}
		if sLAN6, err = next(pLAN6.Addr(), nil); err != nil {
			return nil, err
		}
		vipLAN6 = gw.String()
		res.Notes = append(res.Notes, fmt.Sprintf("LAN IPv6: %s becomes the shared gateway (ha.vip.lan6); the nodes' own addresses are %s and %s", gw, pLAN6, sLAN6))
	}

	// R-CLI-66, R-HA-19: every zone after the first keeps its old address as its shared address (ha.vip.zones) and each node gets an own one
	type zoneAddrs struct {
		name     string
		vip      string
		own      [2]netip.Prefix // primary, secondary
		hasMatch bool
	}
	var further []zoneAddrs
	for i, z := range zones[1:] {
		name := zoneName(z)
		pfx, err := netip.ParsePrefix(ms(z, "address"))
		if err != nil || !pfx.Addr().Is4() {
			return nil, cli.Errorf("lan[%d] %s: the address is not an IPv4 address with a prefix length; convert needs it", i+1, name)
		}
		if mp(z, "ipv6") != nil {
			return nil, cli.Errorf("lan[%d] %s: IPv6 on a zone after the first is not supported with HA (ha.vip.lan6 is the first zone's): remove it first", i+1, name)
		}
		zlo, zhi, zr := dhcpRange(z)
		var own [2]netip.Prefix
		avoid := map[netip.Addr]bool{}
		for k := range own {
			for ad := pfx.Addr().Next(); pfx.Contains(ad) && pfx.Contains(ad.Next()); ad = ad.Next() {
				if (zr && ad.Compare(zlo) >= 0 && ad.Compare(zhi) <= 0) || taken[ad] || avoid[ad] {
					continue
				}
				own[k] = netip.PrefixFrom(ad, pfx.Bits())
				avoid[ad] = true
				break
			}
			if !own[k].IsValid() {
				return nil, cli.Errorf("lan[%d] %s: no free host address above %s in %s for the two nodes", i+1, name, pfx.Addr(), pfx.Masked())
			}
		}
		further = append(further, zoneAddrs{name: name, vip: pfx.String(), own: own, hasMatch: mp(z, "match") != nil})
		res.Notes = append(res.Notes, fmt.Sprintf("zone %s: %s becomes its shared address (ha.vip.zones.%s); the nodes' own addresses are %s and %s", name, pfx, name, own[0], own[1]))
	}

	// the HA link
	netS := o.HANet
	if netS == "" {
		netS = "192.168.255.0/30"
	}
	hnet, err := netip.ParsePrefix(netS)
	if err != nil || !hnet.Addr().Is4() || hnet.Bits() > 30 {
		return nil, cli.Errorf("--ha-net must be an IPv4 network of /30 or larger (192.168.255.0/30)")
	}
	hnet = hnet.Masked()
	pHA := netip.PrefixFrom(hnet.Addr().Next(), hnet.Bits())
	sHA := netip.PrefixFrom(pHA.Addr().Next(), hnet.Bits())
	if !hnet.Contains(sHA.Addr()) {
		return nil, cli.Errorf("--ha-net %s has no room for two nodes", hnet)
	}

	// the WAN
	var vipWAN string
	var pWAN, sWAN netip.Prefix
	wanStatic := wan != nil && (ms(wan, "mode") == "" || ms(wan, "mode") == "gateway") && ms(wan, "address") != "dhcp"
	switch o.Shape {
	case "vip":
		if wan != nil && ms(wan, "address") == "dhcp" {
			return nil, cli.Errorf("the static-VIP shape needs a static WAN address (R-HA-2), and this WAN is on DHCP: use --shape shared, which holds the one DHCP address on the active node")
		}
		if wanStatic {
			if o.PrimaryWAN == "" || o.SecondaryWAN == "" {
				return nil, cli.Errorf("a static-VIP pair needs three WAN addresses: one for each node and the shared one (the old address %s becomes the shared one). Give --primary-wan ADDR/LEN and --secondary-wan ADDR/LEN, two free addresses of the WAN network; or, if the ISP gives you only one address, use --shape shared", ms(wan, "address"))
			}
			var e1, e2 error
			pWAN, e1 = netip.ParsePrefix(o.PrimaryWAN)
			sWAN, e2 = netip.ParsePrefix(o.SecondaryWAN)
			if e1 != nil || e2 != nil {
				return nil, cli.Errorf("--primary-wan and --secondary-wan are ADDR/LEN (203.0.113.3/29)")
			}
			vipWAN = ms(wan, "address")
		}
	case "shared":
		if wanStatic {
			if !o.WANDHCP {
				return nil, cli.Errorf("the shared shape needs the WAN on DHCP (R-SW-1), and this WAN is static (%s). Give --wan-dhcp to change the box to a DHCP WAN address on purpose (the ISP must hand out an address by DHCP), or use --shape vip", ms(wan, "address"))
			}
			res.Notes = append(res.Notes, "--wan-dhcp: the WAN address changes from "+ms(wan, "address")+" (static) to DHCP and the static gateway is dropped; the box gets its WAN address from the ISP's DHCP")
		}
		if wan == nil || ms(wan, "mode") == "bird" {
			return nil, cli.Errorf("the shared shape needs a gateway WAN")
		}
	}

	// the shared keys
	var witness netip.Addr
	if o.Witness != "" {
		var err error
		if witness, err = netip.ParseAddr(o.Witness); err != nil || !lanPfx.Contains(witness) {
			return nil, cli.Errorf("--witness must be an address inside the LAN %s", lanPfx.Masked())
		}
		if o.Shape != "shared" {
			return nil, cli.Errorf("--witness is for the shared shape")
		}
	}

	var apiMoved [2]string // the API listener of each node when api.listen named a shared address
	apiFrom := ""
	// R-CLI-83: the router ids and BGP session sources that named a shared address, in document order, with each node's own address
	type ownMove struct {
		path, from string
		own        [2]string
	}
	var rtgMoved []*ownMove
	rtgMove := func(node int, path, from, own string) {
		for _, mv := range rtgMoved {
			if mv.path == path {
				mv.own[node] = own
				return
			}
		}
		mv := &ownMove{path: path, from: from}
		mv.own[node] = own
		rtgMoved = append(rtgMoved, mv)
	}
	// the primary
	build := func(role string, ownLANp, otherLANp, ownHA, otherHA, ownWAN, ownLAN6 netip.Prefix) (*config.Map, error) {
		node := 0
		if role == "secondary" {
			node = 1
		}
		d := config.Clone(cfg).(*config.Map)
		if _, has := d.Get("schema_version"); !has {
			n := config.NewMap()
			n.Set("schema_version", int64(2))
			for _, k := range d.Keys() {
				v, _ := d.Get(k)
				n.Set(k, v)
			}
			d = n
		} else {
			d.Set("schema_version", int64(2)) // R-HA-32: HA is a schema 2 feature
		}
		dz := lanZones(d)
		l := dz[0]
		l.Set("address", ownLANp.String())
		if vipLAN6 != "" {
			mp(l, "ipv6").Set("address", ownLAN6.String())
		}
		for i, z := range further {
			dz[i+1].Set("address", z.own[node].String())
		}
		// R-CLI-82: api.listen on an address that becomes shared moves to this node's own address (the API listens on an own address, R-API-8)
		moved := map[netip.Addr]netip.Addr{lanPfx.Addr(): ownLANp.Addr()}
		if vipLAN6 != "" {
			moved[netip.MustParsePrefix(vipLAN6).Addr()] = ownLAN6.Addr()
		}
		for _, z := range further {
			moved[netip.MustParsePrefix(z.vip).Addr()] = z.own[node].Addr()
		}
		if o.Shape == "vip" && vipWAN != "" {
			moved[netip.MustParsePrefix(vipWAN).Addr()] = ownWAN.Addr() // ha.vip.wan: not an API address (R-API-8), but a router id or a BGP source can be
		}
		if api := mp(d, "api"); api != nil {
			if host, port, err := net.SplitHostPort(ms(api, "listen")); err == nil {
				if a, err := netip.ParseAddr(host); err == nil {
					if own, ok := moved[a.Unmap()]; ok {
						api.Set("listen", net.JoinHostPort(own.String(), port))
						apiMoved[node] = net.JoinHostPort(own.String(), port)
						apiFrom = ms(mp(cfg, "api"), "listen")
					}
				}
			}
		}
		// R-CLI-83: a BGP router id or a neighbor's session source on an address that becomes shared moves to this node's own address in
		// the same place: a router id is one node's (both nodes speak BGP, R-RTG-8), and the peers peer with both nodes' own addresses
		ownOf := func(v string) (netip.Addr, bool) {
			a, err := netip.ParseAddr(v)
			if err != nil {
				return netip.Addr{}, false
			}
			own, ok := moved[a.Unmap()]
			return own, ok
		}
		for _, sec := range []string{"bird", "routing"} {
			if m := mp(d, sec); m != nil {
				if own, ok := ownOf(ms(m, "router_id")); ok {
					rtgMove(node, sec+".router_id", ms(m, "router_id"), own.String())
					m.Set("router_id", own.String())
				}
			}
		}
		if rt := mp(d, "routing"); rt != nil {
			if bgp := mp(rt, "bgp"); bgp != nil {
				nbs, _ := bgp.Get("neighbors")
				list, _ := nbs.([]any)
				for i, x := range list {
					nb, _ := x.(*config.Map)
					if nb == nil {
						continue
					}
					if own, ok := ownOf(ms(nb, "source")); ok {
						rtgMove(node, fmt.Sprintf("routing.bgp.neighbors[%d].source (%s)", i, ms(nb, "name")), ms(nb, "source"), own.String())
						nb.Set("source", own.String())
					}
				}
			}
		}
		w := mp(d, "wan")
		if o.Shape == "vip" && wanStatic {
			w.Set("address", ownWAN.String())
		}
		if o.Shape == "shared" && wanStatic {
			w.Set("address", "dhcp")
			d.Set("wan", dropKeys(w, "gateway"))
		}
		var links []any
		if v, ok := d.Get("links"); ok {
			links, _ = v.([]any)
		}
		var hif *config.Map
		if o.HAVLAN > 0 {
			// the HA link is a VLAN on the LAN NIC (R-WEB-60): the LAN sits on a trunk link of that NIC
			l = mp(d, "lan")
			t := ms(l, "link")
			if t == "" {
				t = "lantrunk"
				links = append(links, kv("name", t, "kind", "ethernet", "match", kv("mac", ms(mp(l, "match"), "mac"))))
				nl := kv()
				for _, k := range l.Keys() {
					ks, _ := k.(string)
					v, _ := l.Get(k)
					switch ks {
					case "match":
						nl.Set("link", t)
					case "name":
					default:
						nl.Set(k, v)
					}
				}
				if _, ok := nl.Get("link"); !ok {
					nl.Set("link", t)
				}
				d.Set("lan", nl)
			} else {
				for _, x := range links {
					if lm, _ := x.(*config.Map); lm != nil && ms(lm, "name") == t && ms(lm, "kind") == "vlan" {
						t = ms(lm, "parent")
					}
				}
			}
			trunk := t
			vl := fmt.Sprintf("v%d", o.HAVLAN)
			for _, x := range links {
				if lm, _ := x.(*config.Map); lm != nil && ms(lm, "name") == vl {
					return nil, cli.Errorf("--ha-vlan %d: a link named %s exists already", o.HAVLAN, vl)
				}
			}
			links = append(links, kv("name", vl, "kind", "vlan", "parent", trunk, "id", int64(o.HAVLAN)))
			hif = kv("link", vl, "address", ownHA.String())
		} else {
			hif = kv("match", kv("mac", o.HANIC), "name", "ha0", "address", ownHA.String())
		}
		if len(links) > 0 {
			d.Set("links", links)
		}
		vip := kv()
		if o.Shape == "vip" && vipWAN != "" {
			vip.Set("wan", vipWAN)
		}
		vip.Set("lan", vipLAN)
		if vipLAN6 != "" {
			vip.Set("lan6", vipLAN6)
		}
		if len(further) > 0 {
			zv := kv()
			for _, z := range further {
				zv.Set(z.name, []any{z.vip})
			}
			vip.Set("zones", zv)
		}
		ha := kv("enabled", true, "role", role, "interface", hif, "peer", otherHA.Addr().String(), "vip", vip, "vrid", int64(o.VRID),
			"auth_pass_file", webbs.AuthPassFile, "sync_key_file", webbs.SyncKeyFile)
		ha.Set("preempt", o.Preempt && role == "primary")
		if o.Shape == "shared" {
			ha.Set("wan", kv("shared", true))
			ha.Set("peer_lan", otherLANp.Addr().String())
			if witness.IsValid() {
				ha.Set("witness", witness.String())
			}
			ha.Set("takeback", kv("mode", "delay", "delay", int64(o.TakebackDelay)))
		}
		d.Set("ha", ha)
		return d, nil
	}
	primary, err := build("primary", pLAN, sLAN, pHA, sHA, pWAN, pLAN6)
	if err != nil {
		return nil, err
	}
	secondary, err := build("secondary", sLAN, pLAN, sHA, pHA, sWAN, sLAN6)
	if err != nil {
		return nil, err
	}
	if apiFrom != "" {
		res.Notes = append(res.Notes, fmt.Sprintf("api.listen: %s becomes a shared address, and the API listens on a node's own address (R-API-8): the primary's API "+
			"is now %s, the secondary's %s. Point Prometheus (one target per node) and dmz-mcp at those; each node has its own certificate pin", apiFrom, apiMoved[0], apiMoved[1]))
	}
	for _, mv := range rtgMoved {
		n := fmt.Sprintf("%s: %s becomes a shared address, and a BGP router id and session source are a node's own (R-CLI-83): the primary's is now %s, "+
			"the secondary's %s", mv.path, mv.from, mv.own[0], mv.own[1])
		if mv.path == "bird.router_id" {
			n += fmt.Sprintf("; change it in %s too (that file is yours)", ms(mp(cfg, "bird"), "config_file"))
		}
		res.Notes = append(res.Notes, n)
	}
	if !o.Preempt {
		res.Notes = append(res.Notes, "no preempt: after a failover the primary does not take the VIPs back by itself")
	}
	sh := o.SecHostname
	if sh == "" {
		sh = ms(cfg, "hostname") + "-b"
		if ms(cfg, "hostname") == "" {
			sh = "gateway-b"
		}
	}
	secondary.Set("hostname", sh)
	// the backup box's MACs
	macOf := map[string]string{"wan": o.SecWANMAC, "lan": o.SecLANMAC, "ha": o.SecHAMAC}
	seen := map[string]bool{}
	fix := func(m *config.Map, role, dev string) {
		if m == nil {
			return
		}
		mm := mp(m, "match")
		if mm == nil {
			return
		}
		old := ms(mm, "mac")
		if old == "" {
			return
		}
		if dev == "" {
			dev = role
		}
		v := macOf[role]
		if role == "link" || v == "" {
			v = macPrefix + dev
			if !seen[v] {
				seen[v] = true
				res.Placeholders = append(res.Placeholders, v)
			}
		}
		mm.Set("mac", v)
	}
	fix(mp(secondary, "wan"), "wan", ms(mp(secondary, "wan"), "name"))
	for i, z := range lanZones(secondary) {
		role := "lan"
		if i > 0 {
			role = "link" // a further zone on a NIC of its own: no flag names its MAC
		}
		fix(z, role, zoneName(z))
	}
	fix(mp(mp(secondary, "ha"), "interface"), "ha", "ha0")
	// the NIC the first zone sits on, directly or under its VLAN, is the LAN NIC (--secondary-lan-mac)
	lanNIC := ms(lanZones(secondary)[0], "link")
	if v, ok := secondary.Get("links"); ok {
		for _, x := range v.([]any) {
			if lm, _ := x.(*config.Map); lm != nil && ms(lm, "name") == lanNIC && ms(lm, "kind") == "vlan" {
				lanNIC = ms(lm, "parent")
			}
		}
		for _, x := range v.([]any) {
			if lm, _ := x.(*config.Map); lm != nil && ms(lm, "kind") == "ethernet" {
				role := "link"
				// the LAN trunk made for --ha-vlan, or the link the first zone sits on, is the LAN NIC
				if ms(lm, "name") == "lantrunk" || (lanNIC != "" && ms(lm, "name") == lanNIC) {
					role = "lan"
				}
				fix(lm, role, ms(lm, "name"))
			}
		}
	}
	// the backup box has NICs of its own: a MAC given for it must not be one of this node's
	mine := map[string]bool{}
	macsOf(primary, mine)
	for _, p := range []struct{ name, mac string }{{"--secondary-wan-mac", o.SecWANMAC}, {"--secondary-lan-mac", o.SecLANMAC}, {"--secondary-ha-mac", o.SecHAMAC}} {
		if p.mac != "" && mine[p.mac] {
			return nil, cli.Errorf("%s %s is a MAC of this node: the backup box has its own NICs", p.name, p.mac)
		}
	}
	sort.Strings(res.Placeholders)
	res.Primary, res.Secondary = primary, secondary

	// the DHCP range must not contain a generated own address (R-WEB-51)
	for which, d := range map[string]*config.Map{"primary": primary, "secondary": secondary} {
		txt, err := dumpPair(d, which, "", nil)
		if err != nil {
			return nil, err
		}
		own := map[string]bool{pLAN.Addr().String(): true, sLAN.Addr().String(): true}
		for _, z := range further {
			own[z.own[0].Addr().String()], own[z.own[1].Addr().String()] = true, true
		}
		for _, f := range webbs.DHCPOverlap(txt) {
			if own[f.Addr] {
				return nil, cli.Errorf("%s file: %s", which, f.Text())
			}
		}
	}
	// the validator
	if errs := validate.Validate(primary); len(errs) > 0 {
		return nil, cli.Errorf("the primary file is not valid:\n  - %s", strings.Join(errs, "\n  - "))
	}
	if _, err := model.Resolve(primary); err != nil {
		return nil, err
	}
	probe := config.Clone(secondary).(*config.Map)
	n := 0
	substitute(probe, &n)
	if errs := validate.Validate(probe); len(errs) > 0 {
		return nil, cli.Errorf("the secondary file is not valid (checked with dummy MACs for the placeholders):\n  - %s", strings.Join(errs, "\n  - "))
	}
	if _, err := model.Resolve(probe); err != nil {
		return nil, err
	}
	pb, e1 := dumpPair(primary, "", "", nil)
	sb, e2 := dumpPair(probe, "", "", nil)
	if err := errors.Join(e1, e2); err != nil {
		return nil, err
	}
	diffs, err := api.CompareZones([]byte(pb), []byte(sb))
	if err != nil {
		return nil, err
	}
	if len(diffs) > 0 {
		return nil, cli.Errorf("the two files differ in shared zone keys (Q-HA-11): %v", diffs)
	}
	return res, nil
}

// substitute replaces the placeholders by distinct dummy MACs, to validate everything else.
func substitute(v any, n *int) {
	switch t := v.(type) {
	case *config.Map:
		for _, k := range t.Keys() {
			x, _ := t.Get(k)
			if s, ok := x.(string); ok && strings.HasPrefix(s, macPrefix) {
				*n++
				t.Set(k, fmt.Sprintf("02:de:ad:00:00:%02x", *n))
				continue
			}
			substitute(x, n)
		}
	case []any:
		for _, x := range t {
			substitute(x, n)
		}
	}
}

// macsOf collects the match.mac values of a document (NIC MACs, lower case).
func macsOf(v any, out map[string]bool) {
	switch t := v.(type) {
	case *config.Map:
		if mm := mp(t, "match"); mm != nil {
			if m := ms(mm, "mac"); m != "" {
				out[strings.ToLower(m)] = true
			}
		}
		for _, k := range t.Keys() {
			x, _ := t.Get(k)
			macsOf(x, out)
		}
	case []any:
		for _, x := range t {
			macsOf(x, out)
		}
	}
}

// lanZones is the lan section as a list of zones: one mapping or a list of them (schema 2).
func lanZones(d *config.Map) []*config.Map {
	v, _ := d.Get("lan")
	switch t := v.(type) {
	case *config.Map:
		return []*config.Map{t}
	case []any:
		var out []*config.Map
		for _, x := range t {
			if m, ok := x.(*config.Map); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

// zoneName is a zone's name as the validator reads it: name, else its link, else lan0.
func zoneName(z *config.Map) string {
	if n := ms(z, "name"); n != "" {
		return n
	}
	if l := ms(z, "link"); l != "" {
		return l
	}
	return "lan0"
}
