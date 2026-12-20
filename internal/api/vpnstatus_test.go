// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/vici"
	"git.ashbyte.com/Firewallers/dmzd/internal/vpnstatus"
)

// vpnStatusDoc is the IPsec example (hq and branch) with a road-warrior tunnel of two devices and a WireGuard site.
func vpnStatusDoc(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-ipsec.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + `vpn:
  remote:
    transit: 10.99.255.0/30
    tunnels:
      - name: phones
        listen_port: 51820
        address: 10.99.0.1/24
        peers:
          - {name: alex-phone, ip: 10.99.0.2, public_key: "K9gGyX8OAK8aH8Myj6djqSaXI8jbj6xPk69x2xhtbpA="}
          - {name: sam-laptop, ip: 10.99.0.3, public_key: "TCbZB0wn2J7eWScMCsFLceBxsVI5UZ91R0svO6Y0gfU="}
  s2s:
    transit: 10.99.254.0/30
    tunnels:
      - name: office
        listen_port: 51821
        address: 10.98.0.1/30
        peers:
          - {name: office, public_key: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", endpoint: "198.51.100.20:51820", remote_prefixes: [10.40.0.0/24]}
`
}

// TestVPNStatus_RAPI38_TunnelsPeersAndSAs: GET /v1/vpn/status answers every tunnel of the document with what the box sees now: a WireGuard device
// connected by a recent handshake and its bytes, one never seen, a site whose interface cannot be read (not running), an IPsec tunnel up with
// its proposal and bytes, one down; each named by its VPN namespace, never by a host-side interface.
func TestVPNStatus_RAPI38_TunnelsPeersAndSAs(t *testing.T) {
	m := resolveDoc(t, vpnStatusDoc(t))
	now := time.Unix(1_800_000_000, 0)
	run := &apply.FakeRunner{}
	run.On(`^ip netns exec remote wg show phones dump$`, apply.Result{Stdout: "priv\tpub\t51820\toff\n" +
		fmt.Sprintf("K9gGyX8OAK8aH8Myj6djqSaXI8jbj6xPk69x2xhtbpA=\t(none)\t203.0.113.50:41000\t10.99.0.2/32\t%d\t1500\t9000\t25\n", now.Unix()-30) +
		"TCbZB0wn2J7eWScMCsFLceBxsVI5UZ91R0svO6Y0gfU=\t(none)\t(none)\t10.99.0.3/32\t0\t0\t0\toff\n"})
	run.On(`^ip netns exec s2s wg show office dump$`, apply.Result{Code: 1, Stderr: "Unable to access interface"})
	sas := []vici.SA{{Connection: "hq", State: "ESTABLISHED", Encr: "AES_GCM_16", EstablishedSeconds: 600,
		Children: []vici.Child{{Name: "hq", State: "INSTALLED", Encr: "AES_GCM_16", BytesIn: 100, BytesOut: 200, InstallSeconds: 60}}}}
	v := vpnstatus.Read(context.Background(), m, run, func() ([]vici.SA, error) { return sas, nil }, now)
	by := map[string]vpnstatus.Tunnel{}
	for _, tu := range v.Tunnels {
		by[tu.Name] = tu
	}
	if len(v.Tunnels) != 5 {
		t.Fatalf("tunnels %+v, want phones, office, hq, branch, cloud", v.Tunnels)
	}
	ph := by["phones"]
	if ph.Kind != "wireguard" || ph.Namespace != "remote" || ph.Site || !ph.Running || len(ph.Peers) != 2 {
		t.Errorf("phones: %+v", ph)
	} else {
		a, s := ph.Peers[0], ph.Peers[1]
		if !a.Connected || a.Endpoint != "203.0.113.50:41000" || a.RxBytes != 1500 || a.TxBytes != 9000 || a.Address != "10.99.0.2" || a.Site {
			t.Errorf("alex-phone: %+v", a)
		}
		if s.Connected || s.Handshake != 0 {
			t.Errorf("sam-laptop, never seen: %+v", s)
		}
	}
	of := by["office"]
	if of.Namespace != "s2s" || !of.Site || of.Running || len(of.Peers) != 1 || of.Peers[0].Endpoint != "198.51.100.20:51820" || of.Peers[0].Address != "10.40.0.0/24" {
		t.Errorf("office, a site not running: %+v", of)
	}
	hq := by["hq"]
	if hq.Kind != "ipsec" || !hq.Site || hq.IPsec == nil || hq.IPsec.State != vici.Up || hq.IPsec.BytesOut != 200 || hq.IPsec.ChildSeconds != 60 || hq.IPsec.Peer != "198.51.100.7" {
		t.Errorf("hq: %+v %+v", hq, hq.IPsec)
	}
	if br := by["branch"]; br.IPsec == nil || br.IPsec.State != vici.Down {
		t.Errorf("branch, no SA: %+v", br)
	}
	for _, tu := range v.Tunnels {
		if len(tu.Namespace) > 2 && tu.Namespace[:3] == "vh-" {
			t.Errorf("%s named by a host-side link %q", tu.Name, tu.Namespace)
		}
	}
}

// TestVPNStatus_RAPI38_CharonNotReachable: when charon cannot be asked, each IPsec tunnel says why and no state is made up; WireGuard is unaffected.
func TestVPNStatus_RAPI38_CharonNotReachable(t *testing.T) {
	m := resolveDoc(t, vpnStatusDoc(t))
	calls := 0
	v := vpnstatus.Read(context.Background(), m, &apply.FakeRunner{}, func() ([]vici.SA, error) { calls++; return nil, errors.New("no socket") }, time.Now())
	if calls != 1 {
		t.Errorf("charon asked %d times, want once", calls)
	}
	for _, tu := range v.Tunnels {
		if tu.Kind == "ipsec" && (tu.IPsec.State != "" || tu.IPsec.Error == "" || tu.Running) {
			t.Errorf("%s: %+v", tu.Name, tu.IPsec)
		}
		if tu.Kind == "wireguard" && !tu.Running {
			t.Errorf("%s: wireguard read failed", tu.Name)
		}
	}
}
