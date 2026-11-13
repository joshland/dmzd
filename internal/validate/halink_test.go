// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func TestHALink_QHA9(t *testing.T) {
	hdr := "schema_version: 2\nlan: {name: lan0}\nha:\n  enabled: true\n  link: "
	for _, tc := range []struct{ name, yml, want string }{
		{"valid linklocal vlan", hdr + "{mode: linklocal, kind: vlan, vlan: 20, heartbeat_interfaces: [lan0]}\n", ""},
		{"valid without a mode", hdr + "{kind: dedicated}\n", ""},
		{"v4 is gone (Q-HA-22)", hdr + "{mode: v4}\n", "ha.link.mode: 'v4' is gone: every HA pair uses the IPv6 link-local transport"},
		{"v1 refuses", "lan: {name: lan0}\nha: {enabled: true, link: {mode: linklocal}}\n", "ha.link: needs schema_version: 2"},
		{"unknown mode", hdr + "{mode: ipx}\n", "ha.link.mode: must be 'linklocal'"},
		{"unknown kind", hdr + "{kind: wire}\n", "ha.link.kind: must be 'dedicated' or 'vlan'"},
		{"vlan needs id", hdr + "{kind: vlan}\n", "ha.link.vlan: required when kind is 'vlan'"},
		{"dedicated forbids vlan", hdr + "{kind: dedicated, vlan: 5}\n", "ha.link.vlan: only with kind 'vlan'"},
		{"vlan range", hdr + "{kind: vlan, vlan: 4095}\n", "ha.link.vlan: must be an integer 1-4094"},
		{"heartbeat without a mode", hdr + "{heartbeat_interfaces: [lan0]}\n", ""},
		{"heartbeat unknown name", hdr + "{mode: linklocal, heartbeat_interfaces: [nope9]}\n", "unknown interface nope9"},
		{"linklocal needs ha enabled", "schema_version: 2\nlan: {name: lan0}\nha: {link: {mode: linklocal}}\n", "'linklocal' needs ha.enabled: true"},
		{"unknown key", hdr + "{colour: red}\n", "ha.link.colour: unknown key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkHALink(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

func TestHAPeerKey_QHA10(t *testing.T) {
	const key = "q3wjnBrzVwCNvnE3Cs2g4nBZ0n1m1sxk6Vf7oQeYb2k="
	hdr := "schema_version: 2\nlan: {name: lan0}\nha:\n  enabled: true\n  link: {mode: linklocal}\n  peer_key: "
	for _, tc := range []struct{ name, yml, want string }{
		{"valid", hdr + key + "\n", ""},
		{"not base64 of 32 bytes", hdr + "abc\n", "ha.peer_key: must be the peer's pair public key"},
		{"not a string", hdr + "5\n", "ha.peer_key: must be the peer's pair public key"},
		{"v1 refuses", "lan: {name: lan0}\nha: {enabled: true, peer_key: " + key + "}\n", "ha.peer_key: needs schema_version: 2"},
		{"valid without ha.link (every pair is link-local, Q-HA-22)", "schema_version: 2\nlan: {name: lan0}\nha: {enabled: true, peer_key: " + key + "}\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkHALink(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

func TestHALink_QHA9_Overlay(t *testing.T) {
	hdr := "schema_version: 2\nlan: {name: lan0}\nha:\n  enabled: true\n  link: "
	for _, tc := range []struct{ name, doc, want string }{
		{"false refused", hdr + "{mode: linklocal, overlay: false}\n", "ha.link.overlay: this key is gone"},
		{"true refused", hdr + "{mode: linklocal, overlay: true}\n", "ha.link.overlay: this key is gone"},
		{"v4 mode refused", hdr + "{mode: v4, overlay: true}\n", "ha.link.overlay: this key is gone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(Validate(doc), "\n")
			if tc.want == "" && strings.Contains(got, "overlay") || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got:\n%s", tc.want, got)
			}
		})
	}
}

// TestHALink_RSW44_V4IsGone: R-SW-44, Q-HA-22. `ha.link.mode: v4` is refused with the reason, and a pair that names no ha.link at all is valid.
func TestHALink_RSW44_V4IsGone(t *testing.T) {
	base := "schema_version: 2\nlan: {name: lan0}\nha:\n  enabled: true\n"
	for _, tc := range []struct{ name, yml, want string }{
		{"v4 refused", base + "  link: {mode: v4}\n", "ha.link.mode: 'v4' is gone"},
		{"no link is the link-local default", base, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(tc.yml))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(checkHALink(doc.(dict)), "; ")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// R-HA-22, Q-HA-24: HA with a bird WAN is accepted in a schema 2 document (the reference gateway-bird-ha is schema 2); the same document without
// schema_version is refused as any schema 1 HA document (R-HA-32). Bird is unvetted and the pair has no rig proof.
func TestHA_RHA22_QHA24_BirdWanAcceptedInV2(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-bird-ha.yml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\nschema_version: 2\n") {
		t.Fatal("the bird HA reference is not a schema 2 document")
	}
	if errs := Validate(doc); len(errs) != 0 {
		t.Fatalf("the schema 2 bird-WAN HA reference is refused: %v", errs)
	}
	v1, err := config.Parse([]byte(strings.Replace(string(b), "\nschema_version: 2\n", "\n", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if got := Validate(v1); len(got) != 1 || got[0] != haSchemaMsg {
		t.Fatalf("the schema 1 form is not refused with the Q-HA-23 message: %v", got)
	}
}
