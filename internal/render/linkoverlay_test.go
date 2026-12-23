// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

func llModel(t *testing.T, role, linkExtra string) *model.Model {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "ha-linklocal-fw", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(b), "role: primary", "role: "+role, 1)
	if linkExtra != "" {
		text = strings.Replace(text, "link: {kind: dedicated", "link: {kind: dedicated, "+linkExtra, 1)
	}
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func activate(m *model.Model) {
	m.Ha.Overlay.PeerKey = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdE="
	m.Ha.Overlay.PeerLL = netip.MustParseAddr("fe80::2")
}

// Q-HA-9 layers 2 and 3: golden bytes of the overlay's files and rules; the inner prefix is the same on both roles, ::1 primary and ::2 secondary.
func TestLinkOverlay_QHA9_Golden(t *testing.T) {
	for _, role := range []string{"primary", "secondary"} {
		m := llModel(t, role, "")
		if m.Ha.Overlay == nil {
			t.Fatal("no overlay in a linklocal config")
		}
		activate(m)
		p := Render(m)
		dir := filepath.Join("testdata", "ha-linklocal-overlay", role)
		files := map[string]string{
			"07-dmz-wgha.netdev":              p.File("/etc/systemd/network/07-dmz-wgha.netdev").Content,
			"27-dmz-wgha.network":             p.File("/etc/systemd/network/27-dmz-wgha.network").Content,
			"dmz-ha-overlay-endpoint.service": p.File("/etc/systemd/system/dmz-ha-overlay-endpoint.service").Content,
			"nftables.nft":                    p.File("/etc/dmz/nftables.nft").Content,
			"kea-dhcp4.conf":                  p.File("/etc/kea/kea-dhcp4.conf").Content, // R-SW-43: the inner addresses
			"conntrackd.conf":                 p.File(paths.ConntrackdConf).Content,      // R-SW-43: the inner addresses
		}
		if strings.Contains(files["07-dmz-wgha.netdev"], "Endpoint=") {
			t.Errorf("%s: networkd cannot resolve a scoped link-local Endpoint= (run 110)", role)
		}
		for name, got := range files {
			path := filepath.Join(dir, name)
			if os.Getenv("UPDATE_GOLDEN") != "" {
				_ = os.MkdirAll(dir, 0o755)
				_ = os.WriteFile(path, []byte(got), 0o644)
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(want) != got {
				t.Errorf("%s/%s differs from the golden", role, name)
			}
		}
	}
}

func TestLinkOverlay_QHA9_InnerULAByRole(t *testing.T) {
	pre, a1, a2 := model.InnerULA(10, true)
	pre2, b2, b1 := model.InnerULA(10, false)
	if pre != pre2 || a1 != b1 || a2 != b2 || !pre.Contains(a1) || pre.Bits() != 126 || a1.As16()[0] != 0xfd {
		t.Errorf("%v %v %v / %v %v %v", pre, a1, a2, pre2, b1, b2)
	}
	if other, _, _ := model.InnerULA(11, true); other == pre {
		t.Error("another vrid must give another prefix")
	}
}

func TestLinkOverlay_QHA9_NotCreatedUnpinned(t *testing.T) {
	m := llModel(t, "primary", "")
	p := Render(m) // no pin facts
	if p.File("/etc/systemd/network/07-dmz-wgha.netdev") != nil || strings.Contains(p.File("/etc/dmz/nftables.nft").Content, "51910") {
		t.Error("an unpinned overlay must render nothing")
	}
	// only the HA link is open to the overlay port, and only the pinned peer's inner address comes in on the interface
	m = llModel(t, "primary", "")
	activate(m)
	nft := Render(m).File("/etc/dmz/nftables.nft").Content
	if !strings.Contains(nft, `iifname "ha0" udp dport 51910 accept`) || strings.Count(nft, "51910") != 1 {
		t.Errorf("rules:\n%s", nft)
	}
}

// noBareSpecifier fails when a unit text has a `%` that is not part of `%%` (systemd would read it as a specifier: report-13).
func noBareSpecifier(t *testing.T, name, text string) {
	t.Helper()
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		if strings.Contains(strings.ReplaceAll(l, "%%", ""), "%") {
			t.Errorf("%s: a bare %% in a unit line (systemd specifier): %s", name, l)
		}
	}
}

// TestUnitEsc_RSW43_Report13 is the central escape: the link-local zone id of the endpoint unit (`%ens20`, run 317: "Failed to resolve unit specifiers").
func TestUnitEsc_RSW43_Report13(t *testing.T) {
	for in, want := range map[string]string{"plain": "plain", "fe80::1%ens20": "fe80::1%%ens20", "%%": "%%%%"} {
		if got := unitEsc(in); got != want {
			t.Errorf("unitEsc(%q) = %q, want %q", in, got, want)
		}
	}
	m := llModel(t, "primary", "")
	activate(m)
	text := Render(m).File(linkOverlayUnit).Content
	if !strings.Contains(text, "endpoint [fe80::2%%ha0]:51910") {
		t.Errorf("the zone id must be written %%%% in the unit:\n%s", text)
	}
	noBareSpecifier(t, "endpoint unit", text)
}

// TestOverlayUnits_RSW43_Report13: Kea and conntrackd, which bind the inner address of wgha0, are ordered after the overlay, wait (bounded) for the address and
// restart on failure; an unpaired pair renders neither drop-in change.
func TestOverlayUnits_RSW43_Report13(t *testing.T) {
	for _, role := range []string{"primary", "secondary"} {
		m := llModel(t, role, "")
		activate(m)
		p := Render(m)
		self := m.Ha.Overlay.Self.String()
		kea := p.File(keaOverlayDropin)
		if kea == nil {
			t.Fatalf("%s: no Kea drop-in", role)
		}
		ct := p.File(ctDropin)
		for name, text := range map[string]string{"kea": kea.Content, "conntrackd": ct.Content} {
			for _, want := range []string{"After=systemd-networkd.service dmz-ha-overlay-endpoint.service", "Wants=dmz-ha-overlay-endpoint.service",
				"ExecStartPre=/bin/sh -c 'for i in $(seq 120); do ip -6 -o addr show dev wgha0 to " + self + "/128", "Restart=on-failure", "RestartSec=5", "StartLimitIntervalSec=0"} {
				if !strings.Contains(text, want) {
					t.Errorf("%s/%s drop-in lacks %q:\n%s", role, name, want, text)
				}
			}
			noBareSpecifier(t, name, text)
		}
		if !strings.Contains(ct.Content, "ExecStart=\nExecStart=/usr/bin/conntrackd") || !strings.Contains(strings.Join(kea.Notify, ","), "daemon-reload") {
			t.Errorf("%s: conntrackd drop-in lost its ExecStart or kea drop-in does not notify daemon-reload:\n%s", role, ct.Content)
		}
	}
	m := llModel(t, "primary", "") // unpaired: nothing new
	p := Render(m)
	if p.File(keaOverlayDropin) != nil || strings.Contains(p.File(ctDropin).Content, "dmz-ha-overlay-endpoint") { // the plain link has its own ordering (report-178)
		t.Error("an unpaired pair must render no overlay ordering")
	}
}

// TestOverlayUnits_RSW43_Report80_WaitSaysWhy: a failed wait for the inner address writes one line to the unit's journal naming the interface, the
// address and where to look, before it fails the start (report-80: Kea and conntrackd restarted every 5 s and the journal did not say why).
func TestOverlayUnits_RSW43_Report80_WaitSaysWhy(t *testing.T) {
	m := llModel(t, "secondary", "")
	activate(m)
	p := Render(m)
	self := m.Ha.Overlay.Self.String()
	want := `done; echo "dmz: the HA overlay wgha0 has no address ` + self + ` after 60 s (interface missing or down: journalctl -b -u systemd-networkd, dmzctl doctor)" >&2; exit 1'`
	for _, f := range []string{keaOverlayDropin, ctDropin} {
		text := p.File(f).Content
		if !strings.Contains(text, want) {
			t.Errorf("%s lacks %q:\n%s", f, want, text)
		}
		noBareSpecifier(t, f, text)
	}
}

// TestOverlayUnits_RSW43_Report14_LeftoverDropinIsRemoved: a pair that is no longer paired (or a rig that reset its pairing) must not keep the Kea drop-in
// that waits 60 s for an inner address wgha0 no longer has (rig run 325: L.apply.health failed after 62 s on sa-a). The path is owned in every document
// without appearing in plan.json (the goldens).
func TestOverlayUnits_RSW43_Report14_LeftoverDropinIsRemoved(t *testing.T) {
	m := llModel(t, "primary", "") // unpaired
	p := Render(m)
	if p.File(keaOverlayDropin) != nil {
		t.Fatal("an unpaired pair renders the drop-in")
	}
	if got := p.Stale([]string{keaOverlayDropin}); len(got) != 1 || got[0] != keaOverlayDropin {
		t.Errorf("a leftover Kea overlay drop-in is not stale: %v", got)
	}
	for _, g := range p.OwnedGlobs {
		if g == keaOverlayDropin {
			t.Error("the quiet owner must not appear in plan.json (the goldens)")
		}
	}
	activate(m)
	p = Render(m)
	if p.File(keaOverlayDropin) == nil || len(p.Stale([]string{keaOverlayDropin})) != 0 {
		t.Error("an active pair must keep its drop-in")
	}
}
