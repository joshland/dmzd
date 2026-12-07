// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"strings"
	"time"
)

// RFC 2136 dynamic update with TSIG (RFC 8945), on the standard library (R-DNS-35). One UPDATE message over TCP: in the zone, delete the name's A
// RRset and add the A record with the address, in one atomic update, signed with HMAC-SHA256 (or -384, -512). The answer's TSIG is verified against
// the request's MAC: an unsigned or wrongly signed NOERROR is refused, because anyone on the path could forge it.

const (
	dnsTypeA    = 1
	dnsTypeSOA  = 6
	dnsTypeTSIG = 250
	dnsClassIN  = 1
	dnsClassANY = 255
	opUpdate    = 5
	tsigFudge   = 300
)

var tsigAlgs = map[string]func() hash.Hash{
	"hmac-sha256": sha256.New,
	"hmac-sha384": sha512.New384,
	"hmac-sha512": sha512.New,
}

var rcodeNames = map[int]string{1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE"}
var tsigErrNames = map[int]string{16: "BADSIG", 17: "BADKEY", 18: "BADTIME", 19: "BADMODE", 20: "BADNAME", 21: "BADALG", 22: "BADTRUNC"}

// RFC2136 is the client. Now and Dial are replaced by tests.
type RFC2136 struct {
	Now  func() time.Time
	Dial func(ctx context.Context, addr string) (net.Conn, error)
	ID   func() uint16
}

func NewRFC2136() *RFC2136 {
	return &RFC2136{Now: time.Now,
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: 10 * time.Second}
			return d.DialContext(ctx, "tcp", addr)
		},
		ID: func() uint16 { var b [2]byte; _, _ = rand.Read(b[:]); return binary.BigEndian.Uint16(b[:]) }}
}

type tsigKey struct {
	name string
	alg  string
	h    func() hash.Hash
	key  []byte
}

// ParseTSIGKey is the secret file's first line: `keyname:secret` or `keyname:algorithm:secret` (the secret base64, as BIND's tsig-keygen writes it).
func ParseTSIGKey(secret string) (tsigKey, error) {
	ps := strings.Split(firstLine(secret), ":")
	k := tsigKey{alg: "hmac-sha256"}
	var b64s string
	switch len(ps) {
	case 2:
		k.name, b64s = ps[0], ps[1]
	case 3:
		k.name, k.alg, b64s = ps[0], strings.ToLower(strings.TrimSuffix(ps[1], ".")), ps[2]
	default:
		return k, errors.New("the secret file must hold KEYNAME:SECRET or KEYNAME:ALGORITHM:SECRET (the secret in base64) on one line")
	}
	k.name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(k.name), "."))
	h, ok := tsigAlgs[k.alg]
	if !ok || k.name == "" {
		return k, errors.New("the TSIG algorithm must be hmac-sha256, hmac-sha384 or hmac-sha512")
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64s))
	if err != nil || len(key) == 0 {
		return k, errors.New("the TSIG secret is not base64")
	}
	k.h, k.key = h, key
	return k, nil
}

func wireName(n string) ([]byte, error) {
	n = strings.TrimSuffix(strings.ToLower(n), ".")
	var out []byte
	if n != "" {
		for _, l := range strings.Split(n, ".") {
			if l == "" || len(l) > 63 {
				return nil, fmt.Errorf("%q is not a DNS name", n)
			}
			out = append(out, byte(len(l)))
			out = append(out, l...)
		}
	}
	return append(out, 0), nil
}

func u16(v int) []byte { return []byte{byte(v >> 8), byte(v)} }
func u32(v int) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }
func u48(t int64) []byte {
	return []byte{byte(t >> 40), byte(t >> 32), byte(t >> 24), byte(t >> 16), byte(t >> 8), byte(t)}
}

// tsigVars are the TSIG variables of RFC 8945 4.3.3 that are signed after the message.
func tsigVars(k tsigKey, signed int64, fudge, errc int) ([]byte, error) {
	kn, err := wireName(k.name)
	if err != nil {
		return nil, err
	}
	an, _ := wireName(k.alg)
	v := append([]byte{}, kn...)
	v = append(v, u16(dnsClassANY)...)
	v = append(v, u32(0)...)
	v = append(v, an...)
	v = append(v, u48(signed)...)
	v = append(v, u16(fudge)...)
	v = append(v, u16(errc)...)
	v = append(v, u16(0)...)
	return v, nil
}

func (k tsigKey) mac(parts ...[]byte) []byte {
	m := hmac.New(k.h, k.key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// BuildUpdate is the signed UPDATE message and its MAC.
func (c *RFC2136) BuildUpdate(k tsigKey, zone, name, ip string, ttl int, id uint16) ([]byte, []byte, error) {
	zn, err := wireName(zone)
	if err != nil {
		return nil, nil, err
	}
	nn, err := wireName(name)
	if err != nil {
		return nil, nil, err
	}
	addr := net.ParseIP(ip).To4()
	if addr == nil {
		return nil, nil, fmt.Errorf("%q is not an IPv4 address", ip)
	}
	msg := []byte{byte(id >> 8), byte(id), byte(opUpdate << 3), 0}
	msg = append(msg, u16(1)...) // ZOCOUNT
	msg = append(msg, u16(0)...) // PRCOUNT
	msg = append(msg, u16(2)...) // UPCOUNT
	msg = append(msg, u16(0)...) // ARCOUNT
	msg = append(msg, zn...)
	msg = append(msg, u16(dnsTypeSOA)...)
	msg = append(msg, u16(dnsClassIN)...)
	// delete the A RRset of the name (class ANY, TTL 0, no data) ...
	msg = append(msg, nn...)
	msg = append(msg, u16(dnsTypeA)...)
	msg = append(msg, u16(dnsClassANY)...)
	msg = append(msg, u32(0)...)
	msg = append(msg, u16(0)...)
	// ... and add the new one
	msg = append(msg, nn...)
	msg = append(msg, u16(dnsTypeA)...)
	msg = append(msg, u16(dnsClassIN)...)
	msg = append(msg, u32(ttl)...)
	msg = append(msg, u16(4)...)
	msg = append(msg, addr...)

	now := c.Now().Unix()
	vars, err := tsigVars(k, now, tsigFudge, 0)
	if err != nil {
		return nil, nil, err
	}
	mac := k.mac(msg, vars)
	kn, _ := wireName(k.name)
	an, _ := wireName(k.alg)
	rd := append([]byte{}, an...)
	rd = append(rd, u48(now)...)
	rd = append(rd, u16(tsigFudge)...)
	rd = append(rd, u16(len(mac))...)
	rd = append(rd, mac...)
	rd = append(rd, byte(id>>8), byte(id))
	rd = append(rd, u16(0)...) // error
	rd = append(rd, u16(0)...) // other len
	out := append([]byte{}, msg...)
	out[10], out[11] = 0, 1 // ARCOUNT
	out = append(out, kn...)
	out = append(out, u16(dnsTypeTSIG)...)
	out = append(out, u16(dnsClassANY)...)
	out = append(out, u32(0)...)
	out = append(out, u16(len(rd))...)
	out = append(out, rd...)
	return out, mac, nil
}

func skipName(m []byte, off int) (int, error) {
	for {
		if off >= len(m) {
			return 0, errors.New("short answer")
		}
		l := int(m[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0:
			return off + 2, nil
		case l&0xC0 != 0:
			return 0, errors.New("bad name in the answer")
		}
		off += 1 + l
	}
}

// ParseAnswer checks the answer to the request with this id and MAC: the header, the rcode and the TSIG. It returns nil for a signed NOERROR.
func (c *RFC2136) ParseAnswer(k tsigKey, m []byte, id uint16, reqMAC []byte) error {
	if len(m) < 12 {
		return errors.New("short answer")
	}
	if binary.BigEndian.Uint16(m) != id || m[2]&0x80 == 0 || (m[2]>>3)&0xF != opUpdate {
		return errors.New("the answer is not the answer to this update")
	}
	rcode := int(m[3] & 0xF)
	qd, an, ns, ar := int(binary.BigEndian.Uint16(m[4:])), int(binary.BigEndian.Uint16(m[6:])), int(binary.BigEndian.Uint16(m[8:])), int(binary.BigEndian.Uint16(m[10:]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = skipName(m, off); err != nil {
			return err
		}
		off += 4
	}
	tsigAt, tsigData := -1, []byte(nil)
	for i := 0; i < an+ns+ar; i++ {
		start := off
		if off, err = skipName(m, off); err != nil {
			return err
		}
		if off+10 > len(m) {
			return errors.New("short answer")
		}
		typ, rdlen := int(binary.BigEndian.Uint16(m[off:])), int(binary.BigEndian.Uint16(m[off+8:]))
		off += 10
		if off+rdlen > len(m) {
			return errors.New("short answer")
		}
		if typ == dnsTypeTSIG && i == an+ns+ar-1 {
			tsigAt, tsigData = start, m[off:off+rdlen]
		}
		off += rdlen
	}
	rname := func() string {
		if n, ok := rcodeNames[rcode]; ok {
			return n
		}
		return fmt.Sprintf("rcode %d", rcode)
	}
	if tsigAt < 0 {
		if rcode != 0 {
			return fmt.Errorf("the server refused the update: %s (unsigned answer)", rname())
		}
		return errors.New("the answer is not signed: the server did not accept the TSIG key, or the answer was forged")
	}
	// the TSIG RDATA: algorithm, time signed, fudge, MAC, original id, error, other
	o, err := skipName(tsigData, 0)
	if err != nil || o+10 > len(tsigData) {
		return errors.New("the answer's TSIG cannot be read")
	}
	algWire := tsigData[:o]
	signed := int64(binary.BigEndian.Uint16(tsigData[o:]))<<32 | int64(binary.BigEndian.Uint32(tsigData[o+2:]))
	fudge := int(binary.BigEndian.Uint16(tsigData[o+6:]))
	ml := int(binary.BigEndian.Uint16(tsigData[o+8:]))
	if o+10+ml+6 > len(tsigData) {
		return errors.New("the answer's TSIG cannot be read")
	}
	mac := tsigData[o+10 : o+10+ml]
	terr := int(binary.BigEndian.Uint16(tsigData[o+10+ml+2:]))
	if terr != 0 {
		n, ok := tsigErrNames[terr]
		if !ok {
			n = fmt.Sprintf("error %d", terr)
		}
		return fmt.Errorf("the server refused the TSIG: %s (the key name, the secret and the clock must agree)", n)
	}
	if owner, err := readName(m, tsigAt); err != nil || owner != k.name {
		return errors.New("the answer is signed with another key")
	}
	if an, _ := wireName(k.alg); !strings.EqualFold(string(algWire), string(an)) {
		return errors.New("the answer is signed with another algorithm")
	}
	if d := c.Now().Unix() - signed; d > int64(fudge) || -d > int64(fudge) {
		return errors.New("the answer's TSIG time is off by more than the fudge: check the clocks")
	}
	// the message the server signed: without its TSIG, ARCOUNT one less, the request's MAC in front
	stripped := append([]byte{}, m[:tsigAt]...)
	binary.BigEndian.PutUint16(stripped[10:], uint16(ar-1))
	vars, err := tsigVars(k, signed, fudge, 0)
	if err != nil {
		return err
	}
	want := k.mac(u16(len(reqMAC)), reqMAC, stripped, vars)
	if !hmac.Equal(want, mac) {
		return errors.New("the answer's TSIG does not verify: the secret differs, or the answer was changed on the way")
	}
	if rcode != 0 {
		return fmt.Errorf("the server refused the update: %s", rname())
	}
	return nil
}

// Update sends the UPDATE to options.server (default port 53).
func (c *RFC2136) Update(ctx context.Context, r Request) (string, error) {
	k, err := ParseTSIGKey(r.Secret)
	if err != nil {
		return "", err
	}
	if _, err := relName(r.Name, r.Zone); err != nil {
		return "", err
	}
	addr := r.Opt["server"]
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
	}
	id := c.ID()
	msg, mac, err := c.BuildUpdate(k, r.Zone, r.Name, r.IP, r.TTL, id)
	if err != nil {
		return "", err
	}
	conn, err := c.Dial(ctx, addr)
	if err != nil {
		var ne *net.OpError
		if errors.As(err, &ne) {
			err = ne.Err
		}
		return "", fmt.Errorf("cannot reach the DNS server: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(append(u16(len(msg)), msg...)); err != nil {
		return "", fmt.Errorf("cannot send the update: %v", err)
	}
	var lb [2]byte
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		return "", fmt.Errorf("no answer from the DNS server: %v", err)
	}
	ans := make([]byte, int(lb[0])<<8|int(lb[1]))
	if _, err := io.ReadFull(conn, ans); err != nil {
		return "", fmt.Errorf("no answer from the DNS server: %v", err)
	}
	if err := c.ParseAnswer(k, ans, id, mac); err != nil {
		return "", err
	}
	return "updated " + r.IP, nil
}

func init() {
	register(&Spec{Name: "rfc2136", Label: "RFC 2136", Family: "rfc2136", Zone: ZoneRequired, ZoneHelp: "the zone the server is the primary of, for example example.com",
		Options: []Opt{{Key: "server", Required: true, Help: "the primary's host name or address, optionally :port (default 53); the update goes over TCP"}},
		Secret:  "KEYNAME:SECRET, or KEYNAME:ALGORITHM:SECRET (hmac-sha256 by default; the secret in base64)",
		API:     "RFC 2136 UPDATE with TSIG (RFC 8945) over TCP; answered TSIG verified",
		Check: func(o map[string]string) string {
			h := strings.Trim(o["server"], "[]")
			if host, _, err := net.SplitHostPort(o["server"]); err == nil {
				h = host
			}
			if h == "" || strings.ContainsAny(h, " /@") {
				return "server must be a host name or address, optionally :port"
			}
			return ""
		}, New: func() Client { return NewRFC2136() }})
}

// readName is the name at off, compression followed, lower case without the trailing dot.
func readName(m []byte, off int) (string, error) {
	var parts []string
	for hops := 0; hops < 16; hops++ {
		if off >= len(m) {
			return "", errors.New("short answer")
		}
		l := int(m[off])
		switch {
		case l == 0:
			return strings.ToLower(strings.Join(parts, ".")), nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(m) {
				return "", errors.New("short answer")
			}
			off = (l&0x3F)<<8 | int(m[off+1])
		case l&0xC0 != 0 || off+1+l > len(m):
			return "", errors.New("bad name in the answer")
		default:
			parts = append(parts, string(m[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return "", errors.New("bad name in the answer")
}
