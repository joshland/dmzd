// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func wanAddrJSON(addrs ...string) string {
	var ai []string
	for _, a := range addrs {
		ai = append(ai, fmt.Sprintf(`{"family":"inet","local":%q,"prefixlen":29,"scope":"global"}`, a))
	}
	return `[{"ifname":"wan0","addr_info":[` + strings.Join(ai, ",") + `]}]`
}

// R-NET-15, Q-NET-10: the static WAN addresses an apply adds are announced with gratuitous ARP once networkd has put them on the WAN; an address the WAN held
// before the apply is not; check mode announces nothing; a failed send is a note, not the apply's failure.
func TestAnnounce_RNET15_OnlyTheAddressesThisApplyAdded(t *testing.T) {
	a, b, c := netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("203.0.113.3"), netip.MustParseAddr("203.0.113.5")
	x := Extras{Wan: "wan0", WanAnnounce: []netip.Addr{a, b, c}}
	for _, tc := range []struct {
		name   string
		before []string
		after  [][]string // what each later look sees (the last repeats)
		check  bool
		fail   bool
		want   []netip.Addr
		say    string
	}{
		{"a secondary added", []string{"203.0.113.2", "203.0.113.5"}, [][]string{{"203.0.113.2", "203.0.113.3", "203.0.113.5"}}, false, false, []netip.Addr{b}, ""},
		{"a cutover: all three new, networkd a moment late", nil, [][]string{{}, {"203.0.113.2"}, {"203.0.113.2", "203.0.113.3", "203.0.113.5"}}, false, false, []netip.Addr{a, b, c}, ""},
		{"nothing new", []string{"203.0.113.2", "203.0.113.3", "203.0.113.5"}, [][]string{{"203.0.113.2", "203.0.113.3", "203.0.113.5"}}, false, false, nil, ""},
		{"one never appears", []string{"203.0.113.2", "203.0.113.5"}, [][]string{{"203.0.113.2", "203.0.113.5"}}, false, false, nil, "203.0.113.3 not on wan0 after 5 s"},
		{"check mode", nil, [][]string{{"203.0.113.2"}}, true, false, nil, ""},
		{"a send fails", []string{"203.0.113.2", "203.0.113.5"}, [][]string{{"203.0.113.2", "203.0.113.3", "203.0.113.5"}}, false, true, []netip.Addr{b}, "gratuitous ARP for 203.0.113.3 on wan0: no socket"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _, run := newEnv(t, stub(), x, func(o *Options) { o.Check = tc.check })
			looks := 0
			run.OnFunc(`^ip -j -4 addr show dev wan0$`, func() Result {
				looks++
				if looks == 1 {
					return Result{Stdout: wanAddrJSON(tc.before...)}
				}
				i := looks - 2
				if i >= len(tc.after) {
					i = len(tc.after) - 1
				}
				return Result{Stdout: wanAddrJSON(tc.after[i]...)}
			})
			var got []netip.Addr
			e.Announce = func(_ context.Context, dev string, addrs []netip.Addr) []error {
				if dev != "wan0" {
					t.Errorf("announced on %s", dev)
				}
				got = append(got, addrs...)
				if tc.fail {
					return []error{fmt.Errorf("gratuitous ARP for %s on %s: no socket", addrs[0], dev)}
				}
				return nil
			}
			var out strings.Builder
			e.Out = &out
			if _, err := e.Apply(context.Background()); err != nil {
				t.Fatalf("apply: %v", err)
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("announced %v, want %v", got, tc.want)
			}
			if tc.say != "" && !strings.Contains(out.String(), tc.say) {
				t.Errorf("output lacks %q:\n%s", tc.say, out.String())
			}
		})
	}
}

// R-NET-15: with nothing to announce (a DHCP or shared WAN, a split pair, suppress_garp: model.AnnounceAddrs is empty) the apply never looks at the WAN.
func TestAnnounce_RNET15_NothingToAnnounceNeverLooks(t *testing.T) {
	e, _, run := newEnv(t, stub(), Extras{}, nil)
	e.Announce = func(context.Context, string, []netip.Addr) []error { t.Error("announced"); return nil }
	apply(t, e)
	if run.Index("ip -j -4 addr show") >= 0 {
		t.Error("looked at the WAN with nothing to announce")
	}
}
