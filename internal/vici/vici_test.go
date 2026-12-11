// SPDX-License-Identifier: GPL-2.0-only

package vici

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// enc builds the elements of a message.
type enc []byte

func (e enc) section(name string) enc {
	return append(append(e, sectionStart, byte(len(name))), name...)
}
func (e enc) end() enc { return append(e, sectionEnd) }
func (e enc) kv(k, v string) enc {
	e = append(append(e, keyValue, byte(len(k))), k...)
	return append(append(e, byte(len(v)>>8), byte(len(v))), v...)
}

func packet(t byte, name string, body []byte) []byte {
	p := []byte{t}
	if name != "" {
		p = append(append(p, byte(len(name))), name...)
	}
	p = append(p, body...)
	h := make([]byte, 4)
	binary.BigEndian.PutUint32(h, uint32(len(p)))
	return append(h, p...)
}

// listSA is what charon sends for one up tunnel.
func listSA() []byte {
	m := enc{}.section("hq").kv("uniqueid", "3").kv("state", "ESTABLISHED").kv("local-host", "192.0.2.1").kv("remote-host", "192.0.2.2").
		kv("encr-alg", "AES_GCM_16").kv("prf-alg", "HMAC_SHA2_384").kv("dh-group", "ECP_384").kv("established", "120").kv("rekey-time", "10000").
		section("child-sas").section("hq-5").kv("name", "hq").kv("uniqueid", "5").kv("state", "INSTALLED").kv("protocol", "ESP").kv("mode", "TUNNEL").
		kv("encr-alg", "AES_GCM_16").kv("bytes-in", "1000").kv("bytes-out", "2000").kv("packets-in", "10").kv("packets-out", "20").kv("install-time", "100").kv("rekey-time", "3000").
		end().end().end()
	return m
}

// TestStream_RIPSEC16_ListSAs: the client registers for list-sa, sends list-sas, collects the events until the response, and the SA reads as an up tunnel with its
// counters and proposals; a connection charon does not list is down, one with an IKE SA and no child is connecting.
func TestStream_RIPSEC16_ListSAs(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "vici")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("no unix sockets:", err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		read := func() {
			h := make([]byte, 4)
			io.ReadFull(c, h)
			b := make([]byte, binary.BigEndian.Uint32(h))
			io.ReadFull(c, b)
		}
		read()
		c.Write(packet(eventConfirm, "", nil))
		read()
		c.Write(packet(event, "list-sa", listSA()))
		half := enc{}.section("branch").kv("state", "CONNECTING").end()
		c.Write(packet(event, "list-sa", half))
		c.Write(packet(cmdResponse, "", nil))
	}()
	sas, err := ListSAs(sock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(sas) != 2 {
		t.Fatalf("%d SAs", len(sas))
	}
	st, sa, ch := State(sas, "hq")
	if st != Up || sa.IKEProposal() != "AES_GCM_16-prfsha2_384-ECP_384" || ch.ESPProposal() != "AES_GCM_16" {
		t.Errorf("hq: %s %v %v", st, sa, ch)
	}
	if ch.BytesIn != 1000 || ch.BytesOut != 2000 || ch.PacketsOut != 20 || ch.InstallSeconds != 100 || ch.RekeySeconds != 3000 || sa.EstablishedSeconds != 120 {
		t.Errorf("counters: %+v %+v", ch, sa)
	}
	if st, _, _ := State(sas, "branch"); st != Connecting {
		t.Errorf("branch: %s", st)
	}
	if st, _, _ := State(sas, "cloud"); st != Down {
		t.Errorf("cloud: %s", st)
	}
}

// TestParse_RIPSEC16_Malformed: a truncated message is an error, not a panic.
func TestParse_RIPSEC16_Malformed(t *testing.T) {
	for _, b := range [][]byte{{sectionStart, 9, 'a'}, {keyValue, 1, 'k', 0, 9, 'v'}, {sectionEnd}, {listItem, 0, 1, 'x'}, {99}, {sectionStart, 1, 'a'}} {
		if _, err := Parse(b); err == nil {
			t.Errorf("Parse(%v) = nil error", b)
		}
	}
}

// TestPacketTypes_RIPSEC16_StrongSwanWireValues: the packet types are strongSwan's wire numbers (src/libcharon/plugins/vici/README.md: CMD_REQUEST 0,
// CMD_RESPONSE 1, CMD_UNKNOWN 2, EVENT_REGISTER 3, EVENT_UNREGISTER 4, EVENT_CONFIRM 5, EVENT_UNKNOWN 6, EVENT 7). The fake charon above shares the
// constants, so it agreed with a client that read charon's EVENT_CONFIRM as EVENT_UNKNOWN; rig run 1475 showed it ("charon does not know the event list-sa").
func TestPacketTypes_RIPSEC16_StrongSwanWireValues(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want byte
	}{
		{"CMD_REQUEST", cmdRequest, 0}, {"CMD_RESPONSE", cmdResponse, 1}, {"CMD_UNKNOWN", cmdUnknown, 2}, {"EVENT_REGISTER", eventRegister, 3},
		{"EVENT_CONFIRM", eventConfirm, 5}, {"EVENT_UNKNOWN", eventUnknown, 6}, {"EVENT", event, 7},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, strongSwan sends %d", c.name, c.got, c.want)
		}
	}
}

// R-IPSEC-16, report-126: Fedora's charon listens at /run/strongswan/charon.vici, not the default /run/charon.vici; status and metrics found no
// charon there. Find takes whichever of the two exists, the default when neither does.
func TestFind_RIPSEC16_Report126_FedorasSocket(t *testing.T) {
	cases := []struct {
		name  string
		files []string
		want  string
	}{
		{"neither: the default", nil, "/run/charon.vici"},
		{"Arch", []string{"run/charon.vici"}, "/run/charon.vici"},
		{"Fedora", []string{"run/strongswan/charon.vici"}, "/run/strongswan/charon.vici"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			for _, f := range c.files {
				p := filepath.Join(root, f)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got := Find(root); got != root+c.want {
				t.Fatalf("Find = %s, want %s", got, root+c.want)
			}
		})
	}
}
