// SPDX-License-Identifier: GPL-2.0-only

// Package enrol is the VPN enrolment of spec 08 section 8.9 (R-ENR-1 to R-ENR-10): the wire format of the request and response blobs, the
// request store logic, the approval data and the client-side state handling, all as pure functions over the model and small interfaces
// (no file system, no wg binary), so that dmzctl and dmz-client wrap them.
//
// Decoding is strict (Q-CLI-3, docs/dev/DEVIATIONS.md): integers must be JSON integers and the texts of every address error are fixed, where
// the formula's Python also accepts floats, numeric strings and booleans and prints the messages of its ipaddress module.
package enrol

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The blob prefixes and limits (R-ENR-1, R-ENR-2, R-ENR-3).
const (
	ReqPrefix  = "dmz-req1:"
	RespPrefix = "dmz-resp1:"
	MaxBlob    = 16 * 1024
	RequestTTL = 7 * 86400 // seconds (R-ENR-3, R-ENR-7)
)

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	tunnelRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,14}$`)
	hostRE   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	keyRE    = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
)

var (
	reqFields  = []string{"v", "name", "public_key", "created"} // required, in the order of the "missing" message (R-ENR-3)
	reqAllowed = map[string]bool{"v": true, "name": true, "public_key": true, "tunnel": true, "created": true, "comment": true}
	respFields = []string{"v", "name", "server_public_key", "server_fingerprint", "endpoint", "address", "dns", "allowed_ips",
		"persistent_keepalive", "tunnel"}
	respAllowed = map[string]bool{"v": true, "name": true, "server_public_key": true, "server_fingerprint": true, "endpoint": true,
		"address": true, "dns": true, "allowed_ips": true, "psk": true, "persistent_keepalive": true, "tunnel": true}
)

// ------------------------------------------------------------- primitives ---

// ValidateKey checks a WireGuard key (R-ENR-3): 44 characters of standard base64 decoding to 32 bytes, surrounding whitespace stripped. what
// names the field in the error.
func ValidateKey(value, what string) (string, error) {
	t := pyStrip(value)
	if !keyRE.MatchString(t) {
		return "", fmt.Errorf("%s: not a WireGuard key (44-character base64)", what)
	}
	return t, nil
}

// Fingerprint is XXXX-XXXX-XXXX-XXXX of a public key (R-ENR-5): the first 16 hex digits, upper case, of SHA-256 of the 32 key bytes.
func Fingerprint(publicKey string) (string, error) {
	t, err := ValidateKey(publicKey, "public key")
	if err != nil {
		return "", err
	}
	raw, _ := base64.StdEncoding.DecodeString(t)
	sum := sha256.Sum256(raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:8]))
	return h[0:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16], nil
}

// ValidateName is the name rule of R-ENR-3.
func ValidateName(name string) (string, error) {
	if !nameRE.MatchString(name) {
		return "", errors.New("name: lowercase letters, digits and hyphens only (max 63)")
	}
	return name, nil
}

// ValidateTunnel is the tunnel name rule of R-ENR-3.
func ValidateTunnel(t string) (string, error) {
	if !tunnelRE.MatchString(t) {
		return "", errors.New("tunnel: invalid tunnel/interface name")
	}
	return t, nil
}

// ValidateEndpoint is the endpoint rule of R-ENR-4: host:port split at the last colon; the host an IPv4 dotted quad or a host name that is not
// all digits and dots; the port 1 to 65535 in ASCII decimal (Q-CLI-3 refuses other Unicode digits, which the formula's isdigit lets pass).
func ValidateEndpoint(ep string) (string, error) {
	i := strings.LastIndexByte(ep, ':')
	if i <= 0 {
		return "", errors.New("endpoint: expected host:port")
	}
	host, port := ep[:i], ep[i+1:]
	if !validPort(port) {
		return "", errors.New("endpoint: port must be 1-65535")
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Is4() {
		return ep, nil
	}
	if !hostRE.MatchString(strings.ToLower(host)) || strings.Trim(host, "0123456789.") == "" {
		return "", fmt.Errorf("endpoint: invalid host '%s'", host)
	}
	return ep, nil
}

func validPort(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	s = strings.TrimLeft(s, "0")
	if len(s) > 5 || s == "" {
		return false
	}
	n, _ := strconv.Atoi(s)
	return n >= 1 && n <= 65535
}

// ------------------------------------------------------------ blob framing ---

// b64decode is Python's base64.urlsafe_b64decode(body + padding) as R-ENR-2 step 4 describes: both alphabets decode and characters outside
// them, the `=` among them, are ignored; a trailing group is complete when its data characters and the `=` after the last of them make four
// (behaviour of CPython 3.14, which the differential test checks). It reports false where binascii raises.
func b64decode(body string) ([]byte, bool) {
	for i := 0; i < len(body); i++ {
		if body[i] >= 0x80 {
			return nil, false // str.encode("ascii") raises
		}
	}
	body += strings.Repeat("=", (4-len(body)%4)%4)
	var out []byte
	quad, pads := 0, 0
	var left byte
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c == '=' {
			pads++
			continue
		}
		var v byte
		switch {
		case c >= 'A' && c <= 'Z':
			v = c - 'A'
		case c >= 'a' && c <= 'z':
			v = c - 'a' + 26
		case c >= '0' && c <= '9':
			v = c - '0' + 52
		case c == '+' || c == '-':
			v = 62
		case c == '/' || c == '_':
			v = 63
		default:
			continue
		}
		pads = 0
		switch quad {
		case 0:
			quad, left = 1, v
		case 1:
			quad = 2
			out = append(out, left<<2|v>>4)
			left = v & 0xf
		case 2:
			quad = 3
			out = append(out, left<<4|v>>2)
			left = v & 3
		case 3:
			quad = 0
			out = append(out, left<<6|v)
			left = 0
		}
	}
	return out, quad == 0 || (quad >= 2 && quad+pads >= 4)
}

// unwrap is R-ENR-2 steps 1 to 4: the JSON object of a blob.
func unwrap(blob, prefix string) (*jobj, error) {
	t := pyRemoveSpace(blob)
	if len(runes(t)) > MaxBlob {
		return nil, errors.New("blob too large")
	}
	if !strings.HasPrefix(t, prefix) {
		return nil, fmt.Errorf("not a %s blob (expected prefix '%s')", strings.TrimSuffix(prefix, ":"), prefix)
	}
	corrupt := errors.New("blob is corrupt (bad base64/JSON)")
	raw, ok := b64decode(t[len(prefix):])
	if !ok || !utf8.Valid(raw) {
		return nil, corrupt
	}
	v, err := parseJSON(string(raw))
	if err != nil {
		return nil, corrupt
	}
	o, ok := v.(*jobj)
	if !ok {
		return nil, errors.New("blob is corrupt (not an object)")
	}
	return o, nil
}

// checkFields is R-ENR-2 step 5.
func checkFields(o *jobj, allowed map[string]bool, required []string) error {
	var extra []string
	for _, k := range o.keys {
		if !allowed[k] {
			extra = append(extra, k)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		return errors.New("unknown field(s): " + strings.Join(extra, ", "))
	}
	var missing []string
	for _, k := range required {
		if _, ok := o.m[k]; !ok {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return errors.New("missing field(s): " + strings.Join(missing, ", "))
	}
	// R-SEC-32: strict decoding (Q-CLI-3)
	if v := o.m["v"]; !isInt(v, 1) { // Q-CLI-3: true and 1.0 are not 1 here
		return fmt.Errorf("unsupported blob version %s", pyRepr(v))
	}
	return nil
}

func isInt(v any, want int64) bool {
	n, ok := v.(*big.Int)
	return ok && n.IsInt64() && n.Int64() == want
}

// -------------------------------------------------------------------- JSON ---

type kv struct{ k, v string }

// object is a JSON object with its keys sorted, values already encoded (R-ENR-1).
func object(fields []kv) string {
	sort.Slice(fields, func(i, j int) bool { return fields[i].k < fields[j].k })
	parts := make([]string, len(fields))
	for i, f := range fields {
		parts[i] = jsonQuote(f.k) + ":" + f.v
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func quoteList(l []string) string {
	q := make([]string, len(l))
	for i, s := range l {
		q[i] = jsonQuote(s)
	}
	return "[" + strings.Join(q, ",") + "]"
}

func encodeBlob(prefix, json string) string {
	return prefix + base64.RawURLEncoding.EncodeToString([]byte(json))
}

// ----------------------------------------------------------------- request ---

// Request is a decoded, validated enrolment request (R-ENR-3). Tunnel and Comment are empty when absent.
type Request struct {
	Name      string
	PublicKey string
	Tunnel    string
	Comment   string
	Created   int64 // Unix seconds, the requester's clock
}

var errCreated = errors.New("created: must be an integer (Unix seconds)")

func requestFromValues(name, key, created, tunnel, comment any) (Request, error) {
	var r Request
	s, _ := name.(string)
	if _, err := ValidateName(s); err != nil {
		return r, err
	}
	r.Name = s
	ks, _ := key.(string)
	k, err := ValidateKey(ks, "public_key")
	if err != nil {
		return r, err
	}
	r.PublicKey = k
	n, ok := created.(*big.Int)
	if !ok || !n.IsInt64() {
		return r, errCreated
	}
	r.Created = n.Int64()
	if tunnel != nil {
		ts, _ := tunnel.(string)
		if _, err := ValidateTunnel(ts); err != nil {
			return r, err
		}
		r.Tunnel = ts
	}
	if pyTruthy(comment) {
		cs, ok := comment.(string)
		if !ok || !validComment(cs) {
			return r, errors.New("comment: printable characters on a single line, max 200")
		}
		r.Comment = cs
	}
	return r, nil
}

// R-SEC-4: an enrolment comment is printable characters only, at most 200
func validComment(s string) bool {
	rs := runes(s)
	if len(rs) > 200 {
		return false
	}
	for _, r := range rs {
		if !pyPrintable(r) {
			return false
		}
	}
	return true
}

// NewRequest validates and builds a request (the formula's make_request). tunnel and comment are optional (empty): an empty comment is
// omitted, an empty tunnel is none.
func NewRequest(name, publicKey, tunnel, comment string, created int64) (Request, error) {
	var tv, cv any
	if tunnel != "" {
		tv = tunnel
	}
	if comment != "" {
		cv = comment
	}
	return requestFromValues(name, publicKey, big.NewInt(created), tv, cv)
}

// Encode is the blob of a request (R-ENR-1), on one line without a trailing newline.
func (r Request) Encode() string {
	f := []kv{{"v", "1"}, {"name", jsonQuote(r.Name)}, {"public_key", jsonQuote(r.PublicKey)}, {"created", strconv.FormatInt(r.Created, 10)}}
	if r.Tunnel != "" {
		f = append(f, kv{"tunnel", jsonQuote(r.Tunnel)})
	}
	if r.Comment != "" {
		f = append(f, kv{"comment", jsonQuote(r.Comment)})
	}
	return encodeBlob(ReqPrefix, object(f))
}

// DecodeRequest decodes a request blob (R-ENR-2, R-ENR-3), strictly (Q-CLI-3).
func DecodeRequest(blob string) (Request, error) {
	o, err := unwrap(blob, ReqPrefix)
	if err != nil {
		return Request{}, err
	}
	if err := checkFields(o, reqAllowed, reqFields); err != nil {
		return Request{}, err
	}
	return requestFromValues(o.m["name"], o.m["public_key"], o.m["created"], o.m["tunnel"], o.m["comment"])
}

// ---------------------------------------------------------------- response ---

// Response is a decoded, validated enrolment response (R-ENR-4). PSK is empty when there is none.
type Response struct {
	Name              string
	ServerPublicKey   string
	ServerFingerprint string
	Endpoint          string
	Address           string // <ip>/<prefix>
	DNS               []string
	AllowedIPs        []string
	PSK               string
	Keepalive         int64
	Tunnel            string
}

// DefaultKeepalive is the persistent keepalive of an approved peer (R-ENR-8 step 9).
const DefaultKeepalive = 25

// parseIface4 reads `a.b.c.d/n`, nothing else (Q-CLI-3: no netmask forms, no leading zeros).
func parseIface4(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() || p.Addr().Zone() != "" {
		return netip.Prefix{}, false
	}
	return p, true
}

// makeResponse validates in the order of the formula's make_response, so the first error is the same.
func makeResponse(name, spk, endpoint, address, tunnel any, dns, allowed []any, psk, keepalive any) (Response, error) {
	var r Response
	as, _ := address.(string)
	ip, ok := parseIface4(as)
	if !ok {
		return r, errors.New("address: expected IPv4 address with prefix, e.g. 10.99.0.2/24")
	}
	r.Address = ip.String()
	errNets := errors.New("allowed_ips: expected IPv4 networks, e.g. 10.99.0.0/24")
	for _, a := range allowed {
		s, ok := a.(string)
		if !ok {
			return r, errNets
		}
		var n netip.Prefix
		if p, err := netip.ParsePrefix(s); err == nil {
			n = p
		} else if ad, err := netip.ParseAddr(s); err == nil {
			n = netip.PrefixFrom(ad, ad.BitLen())
		} else {
			return r, errNets
		}
		if !n.Addr().Is4() {
			return r, errors.New("allowed_ips: IPv4 only")
		}
		r.AllowedIPs = append(r.AllowedIPs, n.Masked().String())
	}
	if len(r.AllowedIPs) == 0 {
		return r, errors.New("allowed_ips: must not be empty")
	}
	r.DNS = []string{}
	for _, d := range dns {
		s, _ := d.(string)
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			return r, errors.New("dns: expected IPv4 addresses")
		}
		r.DNS = append(r.DNS, a.String())
	}
	ka, ok := keepalive.(*big.Int)
	if !ok || !ka.IsInt64() || ka.Int64() < 0 || ka.Int64() > 65535 {
		return r, errors.New("persistent_keepalive: integer 0-65535")
	}
	r.Keepalive = ka.Int64()
	k, err := ValidateKey(strOrEmpty(spk), "server_public_key")
	if err != nil {
		return r, err
	}
	r.ServerPublicKey = k
	r.ServerFingerprint, _ = Fingerprint(k)
	if r.Name, err = ValidateName(strOrEmpty(name)); err != nil {
		return r, err
	}
	if r.Endpoint, err = ValidateEndpoint(strOrEmpty(endpoint)); err != nil {
		return r, err
	}
	if r.Tunnel, err = ValidateTunnel(strOrEmpty(tunnel)); err != nil {
		return r, err
	}
	if pyTruthy(psk) {
		if r.PSK, err = ValidateKey(strOrEmpty(psk), "psk"); err != nil {
			return r, err
		}
	}
	return r, nil
}

// strOrEmpty is the string of a JSON value; for any other value the empty string, which every rule refuses.
func strOrEmpty(v any) string { s, _ := v.(string); return s }

func anyList(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// NewResponse validates and builds a response (the formula's make_response). The server fingerprint is computed from the key.
func NewResponse(name, serverPublicKey, endpoint, address, tunnel string, dns, allowedIPs []string, psk string, keepalive int64) (Response, error) {
	var pv any
	if psk != "" {
		pv = psk
	}
	return makeResponse(name, serverPublicKey, endpoint, address, tunnel, anyList(dns), anyList(allowedIPs), pv, big.NewInt(keepalive))
}

// Encode is the blob of a response (R-ENR-1), on one line without a trailing newline.
func (r Response) Encode() string {
	f := []kv{{"v", "1"}, {"name", jsonQuote(r.Name)}, {"server_public_key", jsonQuote(r.ServerPublicKey)},
		{"server_fingerprint", jsonQuote(r.ServerFingerprint)}, {"endpoint", jsonQuote(r.Endpoint)}, {"address", jsonQuote(r.Address)},
		{"dns", quoteList(r.DNS)}, {"allowed_ips", quoteList(r.AllowedIPs)}, {"persistent_keepalive", strconv.FormatInt(r.Keepalive, 10)},
		{"tunnel", jsonQuote(r.Tunnel)}}
	if r.PSK != "" {
		f = append(f, kv{"psk", jsonQuote(r.PSK)})
	}
	return encodeBlob(RespPrefix, object(f))
}

// DecodeResponse decodes a response blob (R-ENR-2, R-ENR-4), strictly (Q-CLI-3).
func DecodeResponse(blob string) (Response, error) {
	o, err := unwrap(blob, RespPrefix)
	if err != nil {
		return Response{}, err
	}
	if err := checkFields(o, respAllowed, respFields); err != nil {
		return Response{}, err
	}
	lists := map[string][]any{}
	for _, k := range []string{"dns", "allowed_ips"} {
		l, ok := o.m[k].([]any)
		if !ok {
			return Response{}, fmt.Errorf("%s: must be a list", k)
		}
		lists[k] = l
	}
	r, err := makeResponse(o.m["name"], o.m["server_public_key"], o.m["endpoint"], o.m["address"], o.m["tunnel"], lists["dns"],
		lists["allowed_ips"], o.m["psk"], o.m["persistent_keepalive"])
	if err != nil {
		return Response{}, fmt.Errorf("invalid response: %w", err)
	}
	if fp, ok := o.m["server_fingerprint"].(string); !ok || fp != r.ServerFingerprint {
		return Response{}, errors.New("server fingerprint does not match the server key (blob was altered)")
	}
	return r, nil
}

// WGQuickConfig renders the client's wg-quick config from a decoded response (R-ENR-10).
func WGQuickConfig(privateKey string, r Response) (string, error) {
	priv, err := ValidateKey(privateKey, "private key")
	if err != nil {
		return "", err
	}
	l := []string{"[Interface]", "PrivateKey = " + priv, "Address = " + r.Address}
	if len(r.DNS) > 0 {
		l = append(l, "DNS = "+strings.Join(r.DNS, ", "))
	}
	l = append(l, "", "[Peer]", "PublicKey = "+r.ServerPublicKey)
	if r.PSK != "" {
		l = append(l, "PresharedKey = "+r.PSK)
	}
	l = append(l, "Endpoint = "+r.Endpoint, "AllowedIPs = "+strings.Join(r.AllowedIPs, ", "))
	if r.Keepalive != 0 {
		l = append(l, "PersistentKeepalive = "+strconv.FormatInt(r.Keepalive, 10))
	}
	return strings.Join(l, "\n") + "\n", nil
}
