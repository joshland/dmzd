// SPDX-License-Identifier: GPL-2.0-only

// Package nicfeat is the fixed list of NIC hardware features a configuration may set (Q-LINK-5, R-NET-16).
package nicfeat

// Feature is one key of the fixed list of NIC hardware features (Q-LINK-5, R-NET-16): the configuration key, the name `ethtool -K` takes, and
// the name `ethtool -k` prints.
type Feature struct{ Key, Short, Long string }

// List is the fixed list, in the order the unit sets them.
var List = []Feature{
	{"gro", "gro", "generic-receive-offload"},
	{"gso", "gso", "generic-segmentation-offload"},
	{"tso", "tso", "tcp-segmentation-offload"},
	{"lro", "lro", "large-receive-offload"},
	{"rx_checksum", "rx", "rx-checksumming"},
	{"tx_checksum", "tx", "tx-checksumming"},
	{"rx_vlan", "rxvlan", "rx-vlan-offload"},
	{"tx_vlan", "txvlan", "tx-vlan-offload"},
	{"rx_udp_gro_forwarding", "rx-udp-gro-forwarding", "rx-udp-gro-forwarding"},
}
