// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// DNSEvent is one lease event, the same JSON as dnsnames.Event (this package cannot import dnsnames: it would be an import cycle through ctl/dhcp and cli).
type DNSEvent struct {
	Event    string `json:"event"`
	Hostname string `json:"hostname,omitempty"`
	Address  string `json:"address"`
	MAC      string `json:"mac,omitempty"`
	CLTT     int64  `json:"cltt,omitempty"`
	ValidLft int64  `json:"valid_lft,omitempty"`
	State    int    `json:"state,omitempty"`
}

// R-DNSN-9: lease events over the API. maxDNSEvents is how many lease events one request may carry; a bigger batch is refused whole.
const maxDNSEvents = 2048

// DNSEventsRequest is the body of POST /v1/dns/events and POST /v1/dns/forward (Q-DNS-6): lease events in the form of the Kea hook's (DNSEvent).
type DNSEventsRequest struct {
	Events []DNSEvent `json:"events"`
}

var dnsEventTypes = map[string]bool{"lease4_committed": true, "leases4_committed": true, "lease4_renew": true, "lease4_release": true, "lease4_expire": true, "lease4_decline": true, "lease4_recover": true}

// checkDNSEvents refuses what the names daemon must never see from the network: unknown event types, addresses that are not IP addresses, absurd sizes.
func checkDNSEvents(evs []DNSEvent) error {
	if len(evs) == 0 {
		return errors.New("no events")
	}
	if len(evs) > maxDNSEvents {
		return fmt.Errorf("%d events in one request (at most %d)", len(evs), maxDNSEvents)
	}
	for i, ev := range evs {
		if !dnsEventTypes[ev.Event] {
			return fmt.Errorf("event %d: unknown event type %q", i, ev.Event)
		}
		if _, err := netip.ParseAddr(ev.Address); err != nil {
			return fmt.Errorf("event %d: %q is not an IP address", i, ev.Address)
		}
		if len(ev.Hostname) > 255 || len(ev.MAC) > 64 {
			return fmt.Errorf("event %d: a host name or MAC address that long is no lease", i)
		}
	}
	return nil
}

func (s *Service) namesSocket() string {
	if s.NamesSocket != "" {
		return s.NamesSocket
	}
	return paths.RP(s.Root, paths.DNSNamesSocket)
}

// DNSEvents hands events that came over the API (the peer's or an external DHCP server's) to this node's names daemon. They are marked remote, so the daemon does
// not forward them again.
func (s *Service) DNSEvents(evs []DNSEvent) error {
	if err := checkDNSEvents(evs); err != nil {
		return err
	}
	return callNames(s.namesSocket(), map[string]any{"cmd": "event", "events": evs, "remote": true}, 5*time.Second)
}

// callNames sends one request line to the names daemon's socket and checks the answer line (the protocol of dnsnames.Call).
func callNames(sock string, rq map[string]any, timeout time.Duration) error {
	c, err := net.DialTimeout("unix", sock, timeout)
	if err != nil {
		return fmt.Errorf("the lease-names daemon is not reachable at %s: %v", sock, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	b, _ := json.Marshal(rq)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return err
	}
	line, err := bufio.NewReaderSize(c, 1<<20).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return fmt.Errorf("no answer from the lease-names daemon: %v", err)
	}
	var resp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("unreadable answer from the lease-names daemon: %v", err)
	}
	if !resp.OK {
		return fmt.Errorf("%s", strings.TrimSpace(resp.Error))
	}
	return nil
}

// ForwardDNSEvents sends this node's own lease events to the HA peer (POST /v1/dns/events there).
func (s *Service) ForwardDNSEvents(ctx context.Context, evs []DNSEvent) error {
	if err := checkDNSEvents(evs); err != nil {
		return err
	}
	pc, err := s.peer()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return pc.Do(ctx, "POST", "/v1/dns/events", DNSEventsRequest{Events: evs}, nil)
}
