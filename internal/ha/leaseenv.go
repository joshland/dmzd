// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// MaxLeaseBlob is the largest dhcpcd lease file the standby accepts from the peer (R-SW-41). A DHCP message fits in one datagram; 16 KiB is generous.
const MaxLeaseBlob = 16 << 10

// LeaseEnv is the typed record of the lease env file (contract ha-guard 3.5). The peer's copy is parsed into it and the file is written from it,
// so the peer never chooses a byte of the file that wan.sh reads (R-SW-41, report-04).
type LeaseEnv struct {
	IP       netip.Addr // LEASE_IP, IPv4
	Prefix   int        // LEASE_PREFIX, 0..32
	Router   string     // LEASE_ROUTER, an IPv4 address or empty
	Time     int64      // LEASE_TIME, seconds, >= 0
	Server   string     // LEASE_SERVER, an IPv4 address or empty
	Obtained int64      // LEASE_OBTAINED, epoch seconds, >= 0
}

// ParseLeaseEnv parses the text of a lease env file. Any unknown key, a duplicate, a line that is not KEY=value or a value that is not of the
// expected shape refuses the whole record (R-SW-41). LEASE_IP is required.
func ParseLeaseEnv(text string) (LeaseEnv, error) {
	e := LeaseEnv{Prefix: 24} // the hook's default when the key is absent
	seen := map[string]bool{}
	for _, ln := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		k, v, ok := strings.Cut(ln, "=")
		if !ok {
			return LeaseEnv{}, fmt.Errorf("line %s is not KEY=value", clip(ln))
		}
		if seen[k] {
			return LeaseEnv{}, fmt.Errorf("duplicate key %s", clip(k))
		}
		seen[k] = true
		var err error
		switch k {
		case "LEASE_IP":
			e.IP, err = ipv4(v)
		case "LEASE_PREFIX":
			e.Prefix, err = strconv.Atoi(digits(v))
			if err == nil && e.Prefix > 32 {
				err = errors.New("out of range 0..32")
			}
		case "LEASE_ROUTER":
			e.Router, err = optIPv4(v)
		case "LEASE_SERVER":
			e.Server, err = optIPv4(v)
		case "LEASE_TIME":
			e.Time, err = strconv.ParseInt(digits(v), 10, 64)
		case "LEASE_OBTAINED":
			e.Obtained, err = strconv.ParseInt(digits(v), 10, 64)
		default:
			return LeaseEnv{}, fmt.Errorf("unknown key %s", clip(k))
		}
		if err != nil {
			return LeaseEnv{}, fmt.Errorf("%s: %v", k, err)
		}
	}
	if !seen["LEASE_IP"] {
		return LeaseEnv{}, errors.New("no LEASE_IP")
	}
	return e, nil
}

// Text renders the record: one KEY=value per line in a fixed order, a trailing newline. Nothing of the peer's text survives.
func (e LeaseEnv) Text() string {
	return "LEASE_IP=" + e.IP.String() + "\n" +
		"LEASE_PREFIX=" + strconv.Itoa(e.Prefix) + "\n" +
		"LEASE_ROUTER=" + e.Router + "\n" +
		"LEASE_TIME=" + strconv.FormatInt(e.Time, 10) + "\n" +
		"LEASE_SERVER=" + e.Server + "\n" +
		"LEASE_OBTAINED=" + strconv.FormatInt(e.Obtained, 10) + "\n"
}

// digits returns s when it is 1 to 18 ASCII digits and "x" otherwise (so Atoi/ParseInt refuse a sign, a space or a long number).
func digits(s string) string {
	if s == "" || len(s) > 18 {
		return "x"
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return "x"
		}
	}
	return s
}

func ipv4(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Addr{}, errors.New("not an IPv4 address")
	}
	return a, nil
}

func optIPv4(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	a, err := ipv4(s)
	return a.String(), err
}

func clip(s string) string {
	if len(s) > 40 {
		s = s[:40] + "..."
	}
	return strconv.Quote(s)
}

// CheckLeaseBlob accepts a dhcpcd IPv4 lease file: dhcpcd stores the raw DHCP message, so it is at least the 236-byte BOOTP header and the
// magic cookie, at most MaxLeaseBlob, and the cookie is 63 82 53 63 (R-SW-41).
func CheckLeaseBlob(b []byte) error {
	switch {
	case len(b) > MaxLeaseBlob:
		return fmt.Errorf("lease file is %d bytes, over %d", len(b), MaxLeaseBlob)
	case len(b) < 240:
		return fmt.Errorf("lease file is %d bytes, under a DHCP message", len(b))
	case b[236] != 0x63 || b[237] != 0x82 || b[238] != 0x53 || b[239] != 0x63:
		return errors.New("lease file has no DHCP magic cookie")
	}
	return nil
}
