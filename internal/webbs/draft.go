// SPDX-License-Identifier: GPL-2.0-only

// Package webbs is the web bootstrap of `dmzd-webbs` (Q-API-2): a browser form on the firewall box that drafts the first gateway.yml
// for a standalone node, validates it with the core validator and installs it. It is a separate program: it imports the core packages
// as a library and changes none of them.
package webbs

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"gopkg.in/yaml.v3"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// Form is what the admin enters for a standalone gateway: one WAN, one flat LAN with optional DHCP and DNS.
type Form struct {
	Hostname   string
	WANName    string
	WANMAC     string
	WANAddress string // CIDR, or "dhcp"
	WANGateway string
	WANDNS     []string
	LANName    string
	LANMAC     string
	LANAddress string // CIDR
	DHCP       bool
	DHCPFrom   string
	DHCPTo     string
	LANDNS     bool
}

// Check reports the first field that cannot be right before the validator sees it. The core validator still decides the rest.
func (f Form) Check() []string {
	var bad []string
	add := func(s string) { bad = append(bad, s) }
	if f.Hostname == "" {
		add("hostname is empty")
	}
	if f.WANName == "" || f.LANName == "" {
		add("interface names are empty")
	}
	if f.WANName == f.LANName {
		add("WAN and LAN names are the same")
	}
	if !validMAC(f.WANMAC) {
		add("WAN MAC is not a MAC address (aa:bb:cc:dd:ee:ff)")
	}
	if !validMAC(f.LANMAC) {
		add("LAN MAC is not a MAC address (aa:bb:cc:dd:ee:ff)")
	}
	if f.WANMAC != "" && strings.EqualFold(f.WANMAC, f.LANMAC) {
		add("WAN and LAN have the same MAC")
	}
	if f.WANAddress != "dhcp" {
		if _, err := netip.ParsePrefix(f.WANAddress); err != nil {
			add("WAN address is neither dhcp nor a CIDR (203.0.113.2/29)")
		}
		if ip := net.ParseIP(f.WANGateway); ip == nil {
			add("WAN gateway is not an IP address")
		}
	}
	lan, err := netip.ParsePrefix(f.LANAddress)
	if err != nil {
		add("LAN address is not a CIDR (10.10.0.1/24)")
	}
	if f.DHCP {
		if err == nil {
			a, errA := netip.ParseAddr(f.DHCPFrom)
			b, errB := netip.ParseAddr(f.DHCPTo)
			switch {
			case errA != nil || errB != nil:
				add("DHCP range needs two IP addresses")
			case !lan.Contains(a) || !lan.Contains(b):
				add("DHCP range is outside the LAN network")
			case a.Compare(b) > 0:
				add("DHCP range starts above its end")
			}
		}
	}
	return bad
}

func validMAC(s string) bool {
	_, err := net.ParseMAC(s)
	return err == nil && len(s) == 17
}

// YAML is the gateway.yml of the form (schema v2, the shape of docs/QUICKSTART.md section 1). It does not validate the form: Validate does.
func (f Form) YAML() ([]byte, error) {
	wan := map[string]any{
		"match": map[string]any{"mac": f.WANMAC},
		"name":  f.WANName,
		"mode":  "gateway",
	}
	// the schema takes address: dhcp (no gateway) or a CIDR with a gateway
	wan["address"] = f.WANAddress
	if f.WANAddress != "dhcp" {
		wan["gateway"] = f.WANGateway
	}
	if len(f.WANDNS) > 0 {
		wan["dns"] = f.WANDNS
	}
	lan := map[string]any{
		"match":   map[string]any{"mac": f.LANMAC},
		"name":    f.LANName,
		"mode":    "flat",
		"address": f.LANAddress,
	}
	// the DHCP block is written either way: the validator enables DHCP when it is absent
	if f.DHCP {
		lan["dhcp"] = map[string]any{"enabled": true, "range": f.DHCPFrom + " - " + f.DHCPTo}
	} else {
		lan["dhcp"] = map[string]any{"enabled": false}
	}
	lan["dns"] = map[string]any{"enabled": f.LANDNS}
	doc := map[string]any{
		"hostname": f.Hostname,
		"wan":      wan,
		"lan":      lan,
		"firewall": map[string]any{
			"lan_to_wan":   "allow",
			"wan_to_local": []string{"icmp"},
			"lan_to_local": []string{"ssh", "dhcp", "dns", "icmp"},
		},
	}
	return yaml.Marshal(doc)
}

// Validate runs the core validator on a gateway.yml. It returns the validator's messages (empty when the document is valid).
func Validate(b []byte) []string {
	doc, err := config.Parse(b)
	if err != nil {
		return []string{"invalid YAML: " + err.Error()}
	}
	if _, err := model.Resolve(doc); err != nil {
		var ce *model.ConfigError
		if errors.As(err, &ce) {
			return ce.Errors
		}
		return []string{err.Error()}
	}
	return nil
}

// Draft is the form's YAML after the form's own checks and the validator. Errors come back as text for the page.
func Draft(f Form) ([]byte, []string, error) {
	if bad := f.Check(); len(bad) > 0 {
		return nil, bad, nil
	}
	b, err := f.YAML()
	if err != nil {
		return nil, nil, fmt.Errorf("draft: %w", err)
	}
	if bad := Validate(b); len(bad) > 0 {
		return b, bad, nil
	}
	return b, nil, nil
}
