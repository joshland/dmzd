// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// secretMark begins and ends the placeholders the apply replaces with a secret (R-IPSEC-11, R-HA-1); a document never holds one (R-SEC-56).
const secretMark = "@@"

// R-SEC-57: what a free-text field may hold when it is written into another program's configuration as it is.
var (
	// reMatchName is a kernel interface name as networkd's OriginalName= takes it, without its patterns and lists.
	reMatchName = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}\z`)
	// reProposal is a cipher suite, or several with commas, in charon's words.
	reProposal = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9_, -]{0,255}\z`)
	// reIdentity is an IKE identity: an address, a name, a mail address, %any or a distinguished name (C=CH, O=Example, CN=fw).
	reIdentity = regexp.MustCompile(`\A[\p{L}\p{N}%@*][\p{L}\p{N} .,:=@/_*+%&()'-]{0,254}\z`)
	// reFilePath is an absolute path of plain file names.
	reFilePath = regexp.MustCompile(`\A(/[A-Za-z0-9_][A-Za-z0-9._@+-]*)+\z`)
)

const badMatchName = "must be an interface name: 1 to 15 letters, digits, '-', '_', '.' or ':'"

func plainPath(s string) bool {
	return len(s) <= 255 && reFilePath.MatchString(s) && path.Clean(s) == s
}

// checkText is R-SEC-56: no string of the document, key or value, holds a line break, another control character or the mark of a secret placeholder. Most text
// is checked by its own field as well; this holds for every field, the ones added later too, because a renderer writes lines.
func checkText(doc any) []string {
	var errs []string
	var walk func(at string, v any)
	walk = func(at string, v any) {
		switch x := v.(type) {
		case dict:
			for _, k := range x.Keys() {
				name := pystr(k)
				p := name
				if at != "" {
					p = at + "." + name
				}
				if s, ok := k.(string); ok {
					if why := badText(s); why != "" {
						errs = append(errs, strings.TrimPrefix(at+"."+strconv.QuoteToASCII(s), ".")+": a key "+why)
						continue
					}
				}
				val, _ := x.Get(k)
				walk(p, val)
			}
		case []any:
			for i, e := range x {
				walk(fmt.Sprintf("%s[%d]", at, i), e)
			}
		case string:
			if why := badText(x); why != "" {
				errs = append(errs, at+": "+why)
			}
		}
	}
	walk("", doc)
	return errs
}

func badText(s string) string {
	for _, c := range s {
		if unicode.IsControl(c) || c == '\u2028' || c == '\u2029' {
			return "must not contain a line break or another control character (R-SEC-56)"
		}
	}
	if strings.Contains(s, secretMark) {
		return "must not contain '" + secretMark + "' (R-SEC-56)"
	}
	return ""
}

// firewallAddrs are the addresses the document gives to this node, its peer and the pair (R-FW-50): every LAN zone, the WAN, the HA link, the secondaries and the VIPs.
func (r *run) firewallAddrs() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	var add func(v any)
	add = func(v any) {
		switch x := v.(type) {
		case string:
			if res := parseIface4(x); res.err == "" {
				out[res.v.ip] = true
			} else if res := parseIP4(x); res.err == "" {
				out[res.v] = true
			}
		case []any:
			for _, e := range x {
				add(e)
			}
		case dict: // ha.vip, with ha.vip.zones (the slices of a split pair are in it: ExpandSplit)
			for _, k := range x.Keys() {
				e, _ := x.Get(k)
				add(e)
			}
		}
	}
	zones := append([]any{r.wan, r.lan}, r.allLans...)
	if hi, ok := get(r.ha, "interface").(dict); ok {
		zones = append(zones, hi)
	}
	for _, z := range zones {
		if d, ok := z.(dict); ok {
			add(get(d, "address"))
			add(get(d, "secondary"))
		}
	}
	for _, k := range []string{"vip", "peer", "peer_lan"} {
		add(get(r.ha, k))
	}
	return out
}
