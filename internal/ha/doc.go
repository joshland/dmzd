// SPDX-License-Identifier: GPL-2.0-only

// Package ha is the HA guard of a pair that shares one WAN port (spec 11-shared-wan.md, sections 11.1 to 11.10, R-SW-1 to R-SW-22), ported from
// the formula's dmz/haguard.py.
//
//	Machine   the pure state machine (11.4 startup table, R-SW-9 runtime guard, 11.5 takeback). The clock and every observation are arguments.
//	Guard     gathers the observations through the System interface, steps the Machine, owns the hold file, the status file (11.10.3), the
//	          takeback state file (11.10.4), the sync channel handler (11.10.1) and the control socket handler (11.10.2).
//	channel   HMAC signing, verification and replay protection of the sync channel (11.10.1, R-SW-18).
//
// Nothing here touches the system: files, sockets, processes, pings, the transport to the peer and the clock are injected (System, Clock), so every
// branch is a unit test that needs neither root nor sleeping. The daemon supplies real implementations.
package ha
