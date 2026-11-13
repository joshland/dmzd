// SPDX-License-Identifier: GPL-2.0-only

// Package netns is the network-namespace integration tier (A-4c, R-FW-40): its tests render an example, load the rendered nftables ruleset into a router
// namespace wired to a WAN (an "ISP" host) and to LAN segments with veth pairs, and probe it with TCP, UDP and ICMP from the other side (allowed, refused,
// NAT). It has no production code; everything is in the tests, which skip cleanly where namespaces cannot be made (see TestMain).
package netns
