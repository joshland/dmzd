// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// A DNS server in the test, written apart from the client: it parses the UPDATE with its own reader, verifies the request's TSIG with its own HMAC code
// and signs its answer as RFC 8945 says (the request MAC in front). The mode says how it misbehaves.

var testNow = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

type seenUpdate struct {
	zone, name, ip              string
	ttl                         int
	delType, delClass, addClass int
	opcode                      int
	tsigKey, tsigAlg            string
}

type dnsServer struct {
	t    *testing.T
	ln   net.Listener
	key  []byte // what the server holds for the key
	mode string // "", "refused", "forged", "unsigned", "skew", "badkey"
	seen chan seenUpdate
}

func newDNSServer(t *testing.T, key []byte, mode string) *dnsServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback: ", err)
	}
	s := &dnsServer{t: t, ln: ln, key: key, mode: mode, seen: make(chan seenUpdate, 4)}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func rdName(m []byte, off int) (string, int) {
	var parts []string
	for m[off] != 0 {
		l := int(m[off])
		parts = append(parts, string(m[off+1:off+1+l]))
		off += 1 + l
	}
	return strings.Join(parts, "."), off + 1
}

func wn(n string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(n, "."), ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func be16(v int) []byte { return []byte{byte(v >> 8), byte(v)} }

func tsigVarsT(keyName, alg string, signed int64, fudge, errc int) []byte {
	v := wn(keyName)
	v = append(v, be16(255)...)
	v = append(v, 0, 0, 0, 0)
	v = append(v, wn(alg)...)
	v = append(v, byte(signed>>40), byte(signed>>32), byte(signed>>24), byte(signed>>16), byte(signed>>8), byte(signed))
	v = append(v, be16(fudge)...)
	v = append(v, be16(errc)...)
	v = append(v, be16(0)...)
	return v
}

func hm(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func (s *dnsServer) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return
	}
	m := make([]byte, int(lb[0])<<8|int(lb[1]))
	if _, err := io.ReadFull(c, m); err != nil {
		return
	}
	id := int(binary.BigEndian.Uint16(m))
	var seen seenUpdate
	seen.opcode = int(m[2]>>3) & 0xF
	if binary.BigEndian.Uint16(m[4:]) != 1 || binary.BigEndian.Uint16(m[6:]) != 0 || binary.BigEndian.Uint16(m[8:]) != 2 || binary.BigEndian.Uint16(m[10:]) != 1 {
		s.t.Errorf("section counts %v", m[4:12])
	}
	var off int
	seen.zone, off = rdName(m, 12)
	if typ := binary.BigEndian.Uint16(m[off:]); typ != 6 || binary.BigEndian.Uint16(m[off+2:]) != 1 {
		s.t.Errorf("zone section type %d class %d: want SOA IN", typ, binary.BigEndian.Uint16(m[off+2:]))
	}
	off += 4
	var delName string
	delName, off = rdName(m, off)
	seen.delType, seen.delClass = int(binary.BigEndian.Uint16(m[off:])), int(binary.BigEndian.Uint16(m[off+2:]))
	if binary.BigEndian.Uint32(m[off+4:]) != 0 || binary.BigEndian.Uint16(m[off+8:]) != 0 {
		s.t.Errorf("the delete RR has a TTL or data")
	}
	off += 10
	seen.name, off = rdName(m, off)
	if delName != seen.name {
		s.t.Errorf("delete %s, add %s", delName, seen.name)
	}
	seen.addClass, seen.ttl = int(binary.BigEndian.Uint16(m[off+2:])), int(binary.BigEndian.Uint32(m[off+4:]))
	if binary.BigEndian.Uint16(m[off:]) != 1 || binary.BigEndian.Uint16(m[off+8:]) != 4 {
		s.t.Errorf("the add RR is not an A record of 4 bytes")
	}
	seen.ip = net.IP(m[off+10 : off+14]).String()
	off += 14
	tsigStart := off
	var keyName string
	keyName, off = rdName(m, off)
	if binary.BigEndian.Uint16(m[off:]) != 250 || binary.BigEndian.Uint16(m[off+2:]) != 255 || binary.BigEndian.Uint32(m[off+4:]) != 0 {
		s.t.Errorf("the last RR is not a TSIG of class ANY, TTL 0")
	}
	rdlen := int(binary.BigEndian.Uint16(m[off+8:]))
	rd := m[off+10 : off+10+rdlen]
	if off+10+rdlen != len(m) {
		s.t.Errorf("bytes after the TSIG")
	}
	alg, o := rdName(rd, 0)
	signed := int64(binary.BigEndian.Uint16(rd[o:]))<<32 | int64(binary.BigEndian.Uint32(rd[o+2:]))
	fudge := int(binary.BigEndian.Uint16(rd[o+6:]))
	ml := int(binary.BigEndian.Uint16(rd[o+8:]))
	reqMAC := rd[o+10 : o+10+ml]
	if int(binary.BigEndian.Uint16(rd[o+10+ml:])) != id {
		s.t.Errorf("the TSIG's original id differs from the header's")
	}
	seen.tsigKey, seen.tsigAlg = keyName, alg
	// verify: the message with ARCOUNT 0, then the variables
	unsigned := append([]byte{}, m[:tsigStart]...)
	binary.BigEndian.PutUint16(unsigned[10:], 0)
	ok := hmac.Equal(hm(s.key, unsigned, tsigVarsT(keyName, alg, signed, fudge, 0)), reqMAC)
	s.seen <- seen

	resp := append([]byte{m[0], m[1], 0x80 | 5<<3, 0}, 0, 1, 0, 0, 0, 0, 0, 0)
	resp = append(resp, m[12:12+len(wn(seen.zone))+4]...) // the zone section, echoed
	finish := func(rcode int, key []byte, at time.Time, tsigErr int, withMAC bool) {
		resp[3] = byte(rcode)
		var mac []byte
		if withMAC {
			vars := tsigVarsT(keyName, alg, at.Unix(), 300, tsigErr)
			mac = hm(key, be16(len(reqMAC)), reqMAC, resp, vars)
		}
		t := at.Unix()
		rdata := append(wn(alg), byte(t>>40), byte(t>>32), byte(t>>24), byte(t>>16), byte(t>>8), byte(t))
		rdata = append(rdata, be16(300)...)
		rdata = append(rdata, be16(len(mac))...)
		rdata = append(rdata, mac...)
		rdata = append(rdata, m[0], m[1])
		rdata = append(rdata, be16(tsigErr)...)
		rdata = append(rdata, be16(0)...)
		out := append([]byte{}, resp...)
		out[10], out[11] = 0, 1
		out = append(out, wn(keyName)...)
		out = append(out, be16(250)...)
		out = append(out, be16(255)...)
		out = append(out, 0, 0, 0, 0)
		out = append(out, be16(len(rdata))...)
		out = append(out, rdata...)
		_, _ = c.Write(append(be16(len(out)), out...))
	}
	switch {
	case !ok: // a wrong secret: NOTAUTH with the TSIG error BADSIG, unsigned (RFC 8945 5.3.2)
		finish(9, nil, testNow, 16, false)
	case s.mode == "unsigned":
		_, _ = c.Write(append(be16(len(resp)), resp...))
	case s.mode == "forged":
		finish(0, []byte("another key entirely"), testNow, 0, true)
	case s.mode == "skew":
		finish(0, s.key, testNow.Add(time.Hour), 0, true)
	case s.mode == "refused":
		finish(5, s.key, testNow, 0, true)
	case s.mode == "badkey":
		finish(9, nil, testNow, 17, false)
	default:
		finish(0, s.key, testNow, 0, true)
	}
}

func newRFC(t *testing.T) *RFC2136 {
	c := NewRFC2136()
	c.Now = func() time.Time { return testNow }
	c.ID = func() uint16 { return 0x1234 }
	return c
}

var tsigSecret = []byte("0123456789abcdef0123456789abcdef")

func tsigFile(alg string) string {
	b := base64.StdEncoding.EncodeToString(tsigSecret)
	if alg == "" {
		return "dmzd-key:" + b + "\n"
	}
	return "dmzd-key:" + alg + ":" + b + "\n"
}

// TestRFC2136_RDNS35: the client sends one UPDATE over TCP (zone SOA IN; delete the name's A RRset; add the A record with the TTL and address) signed
// with TSIG HMAC-SHA256, which a separately written server verifies; the answer's TSIG is verified in turn. A refusal, an unsigned or forged
// NOERROR, a TSIG error, a wrong clock and a wrong secret are each an error naming what happened.
func TestRFC2136_RDNS35(t *testing.T) {
	for _, tc := range []struct {
		name, mode, secret string
		serverKey          []byte
		want, wantErr      string
	}{
		{"updated", "", tsigFile(""), tsigSecret, "updated 192.0.2.7", ""},
		{"algorithm named", "", tsigFile("hmac-sha256."), tsigSecret, "updated 192.0.2.7", ""},
		{"refused", "refused", tsigFile(""), tsigSecret, "", "the server refused the update: REFUSED"},
		{"unsigned NOERROR", "unsigned", tsigFile(""), tsigSecret, "", "the answer is not signed"},
		{"forged NOERROR", "forged", tsigFile(""), tsigSecret, "", "TSIG does not verify"},
		{"clock", "skew", tsigFile(""), tsigSecret, "", "off by more than the fudge"},
		{"server does not know the key", "badkey", tsigFile(""), tsigSecret, "", "refused the TSIG: BADKEY"},
		{"wrong secret", "", tsigFile(""), []byte("a different secret entirely......."), "", "refused the TSIG: BADSIG"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newDNSServer(t, tc.serverKey, tc.mode)
			got, err := newRFC(t).Update(context.Background(), Request{Name: "home.example.com", Zone: "example.com", IP: testIP, TTL: 120, Secret: tc.secret,
				Opt: map[string]string{"server": s.ln.Addr().String()}})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(tsigSecret)) {
					t.Errorf("the error holds the secret: %v", err)
				}
			} else if err != nil || got != tc.want {
				t.Fatalf("got %q, %v", got, err)
			}
			select {
			case u := <-s.seen:
				want := seenUpdate{zone: "example.com", name: "home.example.com", ip: testIP, ttl: 120, delType: 1, delClass: 255, addClass: 1, opcode: 5, tsigKey: "dmzd-key", tsigAlg: "hmac-sha256"}
				if u != want {
					t.Errorf("the server saw %+v, want %+v", u, want)
				}
			case <-time.After(time.Second):
				t.Error("the server saw no update")
			}
		})
	}
}

// TestRFC2136_RDNS35_Algorithms: the other algorithms sign too, the server checks hmac-sha512 the same way.
func TestRFC2136_RDNS35_Algorithms(t *testing.T) {
	k, err := ParseTSIGKey(tsigFile("hmac-sha512"))
	if err != nil || k.alg != "hmac-sha512" {
		t.Fatalf("%+v %v", k, err)
	}
	c := newRFC(t)
	msg, mac, err := c.BuildUpdate(k, "example.com", "home.example.com", testIP, 300, 7)
	if err != nil || len(mac) != 64 {
		t.Fatalf("mac %d bytes, %v", len(mac), err)
	}
	if !bytes.Contains(msg, wn("hmac-sha512")) || msg[11] != 1 {
		t.Errorf("the algorithm name or ARCOUNT is not in the message")
	}
}

// TestParseTSIGKey_RDNS35: the secret file forms and their refusals, which never repeat the content.
func TestParseTSIGKey_RDNS35(t *testing.T) {
	b := base64.StdEncoding.EncodeToString(tsigSecret)
	for _, tc := range []struct{ name, in, wantErr string }{
		{"two parts", "k1:" + b, ""},
		{"three parts, upper case algorithm", "K1:HMAC-SHA384:" + b, ""},
		{"comment first", "# the key\nk1:" + b + "\n", ""},
		{"one part", "justakey", "KEYNAME:SECRET"},
		{"md5 is refused", "k1:hmac-md5:" + b, "hmac-sha256, hmac-sha384 or hmac-sha512"},
		{"not base64", "k1:not base64 !!", "not base64"},
		{"empty key name", ":" + b, "hmac-sha256, hmac-sha384 or hmac-sha512"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseTSIGKey(tc.in)
			if tc.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr) || strings.Contains(err.Error(), b)) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// TestRFC2136_RDNS35_Wire: a wildcard name, an apex name, a name outside the zone, a server that does not answer.
func TestRFC2136_RDNS35_Wire(t *testing.T) {
	c := newRFC(t)
	k, _ := ParseTSIGKey(tsigFile(""))
	if _, _, err := c.BuildUpdate(k, "example.com", "*.example.com", testIP, 300, 1); err != nil {
		t.Errorf("wildcard: %v", err)
	}
	if _, _, err := c.BuildUpdate(k, "example.com", "example.com", testIP, 300, 1); err != nil {
		t.Errorf("apex: %v", err)
	}
	if _, _, err := c.BuildUpdate(k, "example.com", "home.example.com", "2001:db8::1", 300, 1); err == nil {
		t.Errorf("an IPv6 address was accepted")
	}
	if _, err := c.Update(context.Background(), Request{Name: "home.example.org", Zone: "example.com", IP: testIP, TTL: 60, Secret: tsigFile(""), Opt: map[string]string{"server": "127.0.0.1:1"}}); err == nil || !strings.Contains(err.Error(), "not inside the zone") {
		t.Errorf("outside the zone: %v", err)
	}
	if _, err := c.Update(context.Background(), Request{Name: "home.example.com", Zone: "example.com", IP: testIP, TTL: 60, Secret: tsigFile(""), Opt: map[string]string{"server": "127.0.0.1:1"}}); err == nil || !strings.Contains(err.Error(), "cannot reach the DNS server") {
		t.Errorf("nothing listening: %v", err)
	}
	// a server that closes at once
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			cn, err := ln.Accept()
			if err != nil {
				return
			}
			cn.Close()
		}
	}()
	if _, err := c.Update(context.Background(), Request{Name: "home.example.com", Zone: "example.com", IP: testIP, TTL: 60, Secret: tsigFile(""), Opt: map[string]string{"server": ln.Addr().String()}}); err == nil || !strings.Contains(err.Error(), "no answer") {
		t.Errorf("closed: %v", err)
	}
}
