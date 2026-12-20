// SPDX-License-Identifier: GPL-2.0-only

package mwansel

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwan"
)

// OS is the real Env: the in-process probe and route reader, and nft and conntrack for the two writes (off the probe path).
type OS struct {
	Run  apply.Runner
	Root string // DMZ_ROOT, for /sys and /run
	Log  func(format string, args ...any)
}

func (o OS) Now() time.Time { return time.Now() }

// Carrier is /sys/class/net/<dev>/carrier.
func (o OS) Carrier(dev string) bool {
	b, err := os.ReadFile(filepath.Join(o.Root, "/sys/class/net", dev, "carrier"))
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

func (o OS) Probe(dev string, mark uint32, dst netip.Addr, seq uint16, timeout time.Duration) (bool, time.Duration) {
	ok, rtt, err := mwan.Probe(dev, mark, dst, seq, timeout)
	if err != nil {
		o.Logf("mwan: probe %s on %s: %v", dst, dev, err)
	}
	return ok, rtt
}

// Reconfigure runs networkctl reconfigure dev: only to recover a member whose routes the kernel deleted, never on the failover path (Q-HA-43).
func (o OS) Reconfigure(dev string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if r := o.Run.Run(ctx, apply.Cmd{Argv: []string{"networkctl", "reconfigure", dev}}); !r.OK() {
		return fmt.Errorf("%s", strings.TrimSpace(r.Stderr))
	}
	return nil
}

func (o OS) Gateway(table int) (netip.Addr, bool) { return mwan.TableGateway(table) }

// LeaseDNS reads the DNS servers of networkd's lease of dev (/run/systemd/netif/leases/<ifindex>).
func (o OS) LeaseDNS(dev string) []netip.Addr {
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		return nil
	}
	f, err := os.Open(filepath.Join(o.Root, "/run/systemd/netif/leases", fmt.Sprint(ifi.Index)))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.Addr
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "DNS="); ok {
			for _, w := range strings.Fields(v) {
				if a, err := netip.ParseAddr(w); err == nil && a.Is4() {
					out = append(out, a)
				}
			}
		}
	}
	return out
}

func (o OS) ReadChains(ctx context.Context) (pick, own []uint32, err error) {
	for _, c := range []struct {
		name string
		to   *[]uint32
	}{{"mwan_pick", &pick}, {"mwan_own", &own}} {
		r := o.Run.Run(ctx, apply.Cmd{Argv: []string{"nft", "list", "chain", "inet", "dmz", c.name}})
		if !r.OK() {
			return nil, nil, fmt.Errorf("nft list chain %s: %s", c.name, strings.TrimSpace(r.Stderr))
		}
		*c.to = PickMarks(r.Stdout)
	}
	return pick, own, nil
}

func (o OS) WriteChains(ctx context.Context, c Chains) error {
	r := o.Run.Run(ctx, apply.Cmd{Argv: []string{"nft", "-f", "-"}, Stdin: c.Script()})
	if !r.OK() {
		return fmt.Errorf("nft: %s", strings.TrimSpace(r.Stderr))
	}
	return nil
}

func (o OS) ForgetMark(ctx context.Context, mark uint32) error {
	r := o.Run.Run(ctx, apply.Cmd{Argv: []string{"conntrack", "-D", "--mark", fmt.Sprintf("0x%x", mark)}})
	if !r.OK() && !strings.Contains(r.Stderr, "0 flow entries") { // none to delete is not an error
		return fmt.Errorf("conntrack: %s", strings.TrimSpace(r.Stderr))
	}
	return nil
}

func (o OS) Logf(format string, args ...any) {
	if o.Log != nil {
		o.Log(format, args...)
	}
}
