// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/vici"
)

// ipsecEnv is a scratch root holding the render fixture with three IPsec tunnels (ipsec-single, internal/render/testdata).
func ipsecEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t, "gateway-standalone.yml")
	src, err := os.ReadFile(filepath.Join("..", "..", "render", "testdata", "ipsec-single", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.cfg, src, 0o644); err != nil {
		t.Fatal(err)
	}
	return e
}

// TestStatus_RIPSEC16_IPsecBesideWireGuard: `dmzctl vpn status` lists each IPsec tunnel with its state, the SA ages, the negotiated proposals, the bytes in and
// out, the last rekey and the node that holds the SAs; a tunnel charon does not list is down, one with an IKE SA and no child is connecting.
func TestStatus_RIPSEC16_IPsecBesideWireGuard(t *testing.T) {
	e := ipsecEnv(t)
	old := listSAs
	t.Cleanup(func() { listSAs = old })
	listSAs = func(*cli.Ctx) ([]vici.SA, error) {
		return []vici.SA{
			{Connection: "hq", State: "ESTABLISHED", Encr: "AES_GCM_16", PRF: "HMAC_SHA2_384", DH: "ECP_384", EstablishedSeconds: 3700,
				Children: []vici.Child{{Name: "hq", State: "INSTALLED", Encr: "AES_GCM_16", BytesIn: 2048, BytesOut: 4096, InstallSeconds: 90}}},
			{Connection: "branch", State: "CONNECTING"},
		}, nil
	}
	out := e.ok("vpn", "status")
	rx(t, out, `(?m)^NS\s+TUNNEL\s+PEER\s+STATE\s+IKE SA\s+CHILD SA\s+PROPOSAL\s+IN\s+OUT\s+REKEY\s+HOLDER$`)
	rx(t, out, `(?m)^ipsec\s+hq\s+198\.51\.100\.7\s+up\s+1h01m\s+1m30s\s+AES_GCM_16 / AES_GCM_16-prfsha2_384-ECP_384\s+2\.0K\s+4\.0K\s+1m30s ago\s+this node$`)
	rx(t, out, `(?m)^ipsec\s+branch\s+198\.51\.100\.9\s+connecting\s`)
	rx(t, out, `(?m)^cloud\s+cloud\s+198\.51\.100\.20\s+down\s`)
	out = e.ok("vpn", "status", "--ns", "cloud")
	if strings.Contains(out, "198.51.100.7") || !strings.Contains(out, "198.51.100.20") {
		t.Errorf("--ns cloud:\n%s", out)
	}
	// charon not reachable: every tunnel says so, nothing fails
	listSAs = func(*cli.Ctx) ([]vici.SA, error) { return nil, errors.New("connect: no such file or directory") }
	out = e.ok("vpn", "status")
	if n := strings.Count(out, "n/a (charon not reachable"); n != 3 {
		t.Errorf("%d unreachable rows:\n%s", n, out)
	}
}
