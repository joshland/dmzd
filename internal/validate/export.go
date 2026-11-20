// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"errors"
	"net/netip"
)

// The parsers and value helpers the derived model (package model) shares with validation, so that both read a value the same way.

// Str is Python's str() of a loaded value.
func Str(v any) string { return pystr(v) }

// Truthy is Python truthiness of a loaded value.
func Truthy(v any) bool { return truthy(v) }

// ParseIface4 parses an IPv4 interface (host address and network); ParseIface6 an IPv6 one.
func ParseIface4(v any) (netip.Addr, netip.Prefix, error) { return ifaceResult(parseIface4(v)) }
func ParseIface6(v any) (netip.Addr, netip.Prefix, error) { return ifaceResult(parseIface6(v)) }

func ifaceResult(r result[iface]) (netip.Addr, netip.Prefix, error) {
	if r.err != "" {
		return netip.Addr{}, netip.Prefix{}, errors.New(r.err)
	}
	return r.v.ip, r.v.net, nil
}

func addrResult(r result[netip.Addr]) (netip.Addr, error) {
	if r.err != "" {
		return netip.Addr{}, errors.New(r.err)
	}
	return r.v, nil
}

func prefixResult(r result[netip.Prefix]) (netip.Prefix, error) {
	if r.err != "" {
		return netip.Prefix{}, errors.New(r.err)
	}
	return r.v, nil
}

// ParseIP4, ParseIP6 and ParseAddr parse a bare address (IPv4, IPv6, either).
func ParseIP4(v any) (netip.Addr, error)  { return addrResult(parseIP4(v)) }
func ParseIP6(v any) (netip.Addr, error)  { return addrResult(parseIP6(v)) }
func ParseAddr(v any) (netip.Addr, error) { return addrResult(parseAddr(v)) }

// ParseNet4 parses an IPv4 network; strict refuses host bits (otherwise they are masked). ParseNet6 is strict.
func ParseNet4(v any, strict bool) (netip.Prefix, error) { return prefixResult(parseNet4s(v, strict)) }
func ParseNet6(v any) (netip.Prefix, error)              { return prefixResult(parseNet6(v)) }

// ParseNetFam parses a strict network of either family (an endpoint network, R-VPN-32).
func ParseNetFam(v any) (netip.Prefix, error) { return prefixResult(parseNetFam(v)) }

// ParseRange parses "<IP4> - <IP4>".
func ParseRange(v any) (lo, hi netip.Addr, err error) {
	r := parseRange(v)
	if r.err != "" {
		return lo, hi, errors.New(r.err)
	}
	return r.v.lo, r.v.hi, nil
}

// NormMAC is the MAC normalisation of R-CFG-30.
func NormMAC(v any) (string, error) {
	r := normMAC(v)
	if r.err != "" {
		return "", errors.New(r.err)
	}
	return r.v, nil
}

// LastAddr is the last address of a network (the IPv4 broadcast address).
func LastAddr(p netip.Prefix) netip.Addr { return lastAddr(p) }
