// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"net"
	"sort"
	"strconv"
	"sync"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// OverlayAPIPort is the port of the API on the admin overlay (R-OVL-7): the one the firewall admits on wgadm-* (R-OVL-4) and the one the peer client calls.
const OverlayAPIPort = 8443

// OverlayListenAddrs are the addresses the API serves on the admin overlay (R-OVL-7): this node's own overlay address of each path, port 8443. None
// when the document has no enabled admin section.
func OverlayListenAddrs(m *model.Model) []string {
	if m == nil || m.Admin == nil {
		return nil
	}
	var out []string
	for _, p := range m.Admin.Paths {
		out = append(out, net.JoinHostPort(p.Self.String(), strconv.Itoa(OverlayAPIPort)))
	}
	return out
}

// OverlayListeners keeps one network listener (R-API-3: the same certificate, tokens and audit log, made by New) on each overlay address (R-OVL-7).
// Reconcile opens the new ones, closes the ones no longer asked for and retries a bind that failed (the wgadm device not up yet). Skip is an address
// that --listen serves already: it is left to that listener.
type OverlayListeners struct {
	New  func() *Listener
	Skip string

	mu sync.Mutex
	ls map[string]*Listener
}

// Reconcile makes the set serve exactly want.
func (o *OverlayListeners) Reconcile(want []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ls == nil {
		o.ls = map[string]*Listener{}
	}
	keep := map[string]bool{}
	for _, a := range want {
		if a == "" || a == o.Skip {
			continue
		}
		keep[a] = true
		l := o.ls[a]
		if l == nil {
			l = o.New()
			l.Source = "admin overlay"
			o.ls[a] = l
		}
		l.Reconcile(a) // a no-op while it serves a; a bind that failed is tried again
	}
	for a, l := range o.ls {
		if !keep[a] {
			l.Close()
			delete(o.ls, a)
		}
	}
}

// Addrs are the addresses served now, sorted.
func (o *OverlayListeners) Addrs() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []string
	for _, l := range o.ls {
		if a := l.Addr(); a != "" {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

// Close closes every listener (the daemon stops).
func (o *OverlayListeners) Close() { o.Reconcile(nil) }
