// SPDX-License-Identifier: GPL-2.0-only

package enrol

import (
	"encoding/base64"
	"strings"
	"testing"
)

const (
	keyA = "iDKv07H1+QnigsJ6qbNXlWzd1nz19/ciDHZsjbgYiUk="
	keyS = "NCb7xAYQ1JFrsiYD91TkIfcgLkYesYYrBIoMBg8h+Bs="

	vecReq  = "dmz-req1:eyJjcmVhdGVkIjoxNzAwMDAwMDAwLCJuYW1lIjoiam9zaC1sYXB0b3AiLCJwdWJsaWNfa2V5IjoiaURLdjA3SDErUW5pZ3NKNnFiTlhsV3pkMW56MTkvY2lESFpzamJnWWlVaz0iLCJ0dW5uZWwiOiJ3Z3IwIiwidiI6MX0"
	vecResp = "dmz-resp1:eyJhZGRyZXNzIjoiMTAuOTkuMC4yLzI0IiwiYWxsb3dlZF9pcHMiOlsiMTAuOTkuMC4wLzI0IiwiMTAuMTAuMC4wLzI0Il0sImRucyI6WyIxMC4xMC4wLjI1NCJdLCJlbmRwb2ludCI6InZwbi5leGFtcGxlLm5ldDo1MTgyMCIsIm5hbWUiOiJqb3NoLWxhcHRvcCIsInBlcnNpc3RlbnRfa2VlcGFsaXZlIjoyNSwic2VydmVyX2ZpbmdlcnByaW50IjoiQzZEQS03QjkwLUU5RDktMTAwQiIsInNlcnZlcl9wdWJsaWNfa2V5IjoiTkNiN3hBWVExSkZyc2lZRDkxVGtJZmNnTGtZZXNZWXJCSW9NQmc4aCtCcz0iLCJ0dW5uZWwiOiJ3Z3IwIiwidiI6MX0"
)

func enc(json string) string { return base64.RawURLEncoding.EncodeToString([]byte(json)) }

func reqJSON(extra string) string {
	return `{"created":1,"name":"a1","public_key":"` + keyA + `","v":1` + extra + `}`
}

func respJSON(over map[string]string) string {
	f := map[string]string{"address": `"10.99.0.4/24"`, "allowed_ips": `["10.99.0.0/24"]`, "dns": `["10.10.0.254"]`, "endpoint": `"vpn.example.net:51820"`,
		"name": `"a1"`, "persistent_keepalive": `25`, "server_fingerprint": `"C6DA-7B90-E9D9-100B"`, "server_public_key": `"` + keyS + `"`,
		"tunnel": `"wgr0"`, "v": `1`}
	for k, v := range over {
		if v == "" {
			delete(f, k)
		} else {
			f[k] = v
		}
	}
	var parts []string
	for k, v := range f {
		parts = append(parts, `"`+k+`":`+v)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func TestFingerprint_RENR5(t *testing.T) {
	for k, want := range map[string]string{keyA: "2093-EEED-0698-4692", keyS: "C6DA-7B90-E9D9-100B"} {
		if got, err := Fingerprint(k); err != nil || got != want {
			t.Errorf("Fingerprint(%s) = %q, %v; want %q", k, got, err, want)
		}
	}
	if _, err := Fingerprint("short"); err == nil {
		t.Error("a bad key has no fingerprint")
	}
}

func TestVectors_RENR6(t *testing.T) {
	r, err := NewRequest("josh-laptop", keyA, "wgr0", "", 1700000000)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Encode(); got != vecReq {
		t.Errorf("request blob\n got %s\nwant %s", got, vecReq)
	}
	back, err := DecodeRequest(vecReq)
	if err != nil || back != r {
		t.Errorf("decode request: %+v, %v", back, err)
	}
	resp, err := NewResponse("josh-laptop", keyS, "vpn.example.net:51820", "10.99.0.2/24", "wgr0", []string{"10.10.0.254"},
		[]string{"10.99.0.0/24", "10.10.0.0/24"}, "", 25)
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.Encode(); got != vecResp {
		t.Errorf("response blob\n got %s\nwant %s", got, vecResp)
	}
	rb, err := DecodeResponse(vecResp)
	if err != nil || rb.Address != "10.99.0.2/24" || strings.Join(rb.AllowedIPs, ",") != "10.99.0.0/24,10.10.0.0/24" || rb.PSK != "" {
		t.Errorf("decode response: %+v, %v", rb, err)
	}
}

func TestRequestRoundtripAndWrapping_RENR2(t *testing.T) {
	r, err := NewRequest("a1", keyA, "", "my é laptop \U0001F600", 5)
	if err != nil {
		t.Fatal(err)
	}
	blob := r.Encode()
	wrapped := strings.Join([]string{blob[:20], blob[20:50], blob[50:]}, "\n") + "\n"
	for _, b := range []string{blob, wrapped, " \t" + blob + " \r\n"} {
		got, err := DecodeRequest(b)
		if err != nil || got != r {
			t.Errorf("decode %q: %+v, %v", b, got, err)
		}
	}
}

func TestDecodeRequestErrors_RENR2(t *testing.T) {
	good := reqJSON("")
	big := ReqPrefix + strings.Repeat("A", MaxBlob)
	for _, c := range []struct{ name, blob, want string }{
		{"too large", big, "blob too large"},
		{"too large counts whitespace-free length", ReqPrefix + strings.Repeat("A\n", MaxBlob), "blob too large"},
		{"wrong prefix", RespPrefix + enc(good), "not a dmz-req1 blob (expected prefix 'dmz-req1:')"},
		{"no prefix", "hello", "not a dmz-req1 blob (expected prefix 'dmz-req1:')"},
		{"bad base64 only", ReqPrefix + "!!!!", "blob is corrupt (bad base64/JSON)"},
		{"truncated", ReqPrefix + enc(good)[:30], "blob is corrupt (bad base64/JSON)"},
		{"one char more than a quad", ReqPrefix + "AAAAA", "blob is corrupt (bad base64/JSON)"},
		{"not utf-8", ReqPrefix + base64.RawURLEncoding.EncodeToString([]byte{0xff, 0xfe}), "blob is corrupt (bad base64/JSON)"},
		{"not json", ReqPrefix + enc("{nope"), "blob is corrupt (bad base64/JSON)"},
		{"trailing data", ReqPrefix + enc(good+"x"), "blob is corrupt (bad base64/JSON)"},
		{"list", ReqPrefix + enc("[1]"), "blob is corrupt (not an object)"},
		{"string", ReqPrefix + enc(`"x"`), "blob is corrupt (not an object)"},
		{"unknown sorted", ReqPrefix + enc(reqJSON(`,"zz":1,"evil":2`)), "unknown field(s): evil, zz"},
		{"unknown before missing", ReqPrefix + enc(`{"v":1,"x":1}`), "unknown field(s): x"},
		{"missing in order", ReqPrefix + enc(`{"v":1,"name":"a1"}`), "missing field(s): public_key, created"},
		{"version 2", ReqPrefix + enc(strings.Replace(good, `"v":1`, `"v":2`, 1)), "unsupported blob version 2"},
		{"version string", ReqPrefix + enc(strings.Replace(good, `"v":1`, `"v":"1"`, 1)), "unsupported blob version '1'"},
		{"version null", ReqPrefix + enc(strings.Replace(good, `"v":1`, `"v":null`, 1)), "unsupported blob version None"},
		{"bad name", ReqPrefix + enc(strings.Replace(good, `"a1"`, `"Bad Name"`, 1)), "name: lowercase letters, digits and hyphens only (max 63)"},
		{"bad key", ReqPrefix + enc(strings.Replace(good, keyA, "notakey", 1)), "public_key: not a WireGuard key (44-character base64)"},
		{"bad tunnel", ReqPrefix + enc(reqJSON(`,"tunnel":"Bad/T"`)), "tunnel: invalid tunnel/interface name"},
		{"two-line comment", ReqPrefix + enc(reqJSON(`,"comment":"a\nb"`)), "comment: printable characters on a single line, max 200"},
		{"long comment", ReqPrefix + enc(reqJSON(`,"comment":"`+strings.Repeat("x", 201)+`"`)), "comment: printable characters on a single line, max 200"},
	} {
		_, err := DecodeRequest(c.blob)
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
	if _, err := DecodeRequest(ReqPrefix + enc(reqJSON(`,"comment":"`+strings.Repeat("x", 200)+`"`))); err != nil {
		t.Errorf("200 characters are allowed: %v", err)
	}
}

// Every form the formula tolerates and Q-CLI-3 refuses (docs/dev/DEVIATIONS.md).
func TestStrictDecoding_QCLI3(t *testing.T) {
	reqs := []struct{ name, json, want string }{
		{"created float", `{"created":1.5,"name":"a1","public_key":"` + keyA + `","v":1}`, "created: must be an integer (Unix seconds)"},
		{"created float integral", `{"created":1700000000.0,"name":"a1","public_key":"` + keyA + `","v":1}`, "created: must be an integer (Unix seconds)"},
		{"created exponent", `{"created":1e9,"name":"a1","public_key":"` + keyA + `","v":1}`, "created: must be an integer (Unix seconds)"},
		{"created numeric string", `{"created":"17","name":"a1","public_key":"` + keyA + `","v":1}`, "created: must be an integer (Unix seconds)"},
		{"created true", `{"created":true,"name":"a1","public_key":"` + keyA + `","v":1}`, "created: must be an integer (Unix seconds)"},
		{"created null (the formula takes now)", `{"created":null,"name":"a1","public_key":"` + keyA + `","v":1}`, "created: must be an integer (Unix seconds)"},
		{"created beyond int64", `{"created":99999999999999999999,"name":"a1","public_key":"` + keyA + `","v":1}`, "created: must be an integer (Unix seconds)"},
		{"v true", `{"created":1,"name":"a1","public_key":"` + keyA + `","v":true}`, "unsupported blob version True"},
		{"v 1.0", `{"created":1,"name":"a1","public_key":"` + keyA + `","v":1.0}`, "unsupported blob version 1.0"},
		{"v 1e0", `{"created":1,"name":"a1","public_key":"` + keyA + `","v":1e0}`, "unsupported blob version 1.0"},
	}
	for _, c := range reqs {
		if _, err := DecodeRequest(ReqPrefix + enc(c.json)); err == nil || err.Error() != c.want {
			t.Errorf("request %s: got %v, want %q", c.name, err, c.want)
		}
	}
	resps := []struct {
		name string
		over map[string]string
		want string
	}{
		{"v true", map[string]string{"v": "true"}, "unsupported blob version True"},
		{"address netmask form", map[string]string{"address": `"10.99.0.4/255.255.255.0"`}, "invalid response: address: expected IPv4 address with prefix, e.g. 10.99.0.2/24"},
		{"address hostmask form", map[string]string{"address": `"10.99.0.4/0.0.0.255"`}, "invalid response: address: expected IPv4 address with prefix, e.g. 10.99.0.2/24"},
		{"address no prefix", map[string]string{"address": `"10.99.0.4"`}, "invalid response: address: expected IPv4 address with prefix, e.g. 10.99.0.2/24"},
		{"address garbage (python message)", map[string]string{"address": `"nope/24"`}, "invalid response: address: expected IPv4 address with prefix, e.g. 10.99.0.2/24"},
		{"address number", map[string]string{"address": `5`}, "invalid response: address: expected IPv4 address with prefix, e.g. 10.99.0.2/24"},
		{"address ipv6", map[string]string{"address": `"fd00::1/64"`}, "invalid response: address: expected IPv4 address with prefix, e.g. 10.99.0.2/24"},
		{"allowed garbage", map[string]string{"allowed_ips": `["nope"]`}, "invalid response: allowed_ips: expected IPv4 networks, e.g. 10.99.0.0/24"},
		{"allowed number", map[string]string{"allowed_ips": `[5]`}, "invalid response: allowed_ips: expected IPv4 networks, e.g. 10.99.0.0/24"},
		{"allowed netmask form", map[string]string{"allowed_ips": `["10.0.0.0/255.0.0.0"]`}, "invalid response: allowed_ips: expected IPv4 networks, e.g. 10.99.0.0/24"},
		{"allowed v6", map[string]string{"allowed_ips": `["fd00::/64"]`}, "invalid response: allowed_ips: IPv4 only"},
		{"allowed empty", map[string]string{"allowed_ips": `[]`}, "invalid response: allowed_ips: must not be empty"},
		{"dns garbage", map[string]string{"dns": `["x"]`}, "invalid response: dns: expected IPv4 addresses"},
		{"dns v6", map[string]string{"dns": `["fd00::1"]`}, "invalid response: dns: expected IPv4 addresses"},
		{"dns number", map[string]string{"dns": `[167772160]`}, "invalid response: dns: expected IPv4 addresses"},
		{"dns not a list", map[string]string{"dns": `"10.0.0.1"`}, "dns: must be a list"},
		{"allowed not a list", map[string]string{"allowed_ips": `"10.0.0.0/8"`}, "allowed_ips: must be a list"},
		{"keepalive float", map[string]string{"persistent_keepalive": `25.0`}, "invalid response: persistent_keepalive: integer 0-65535"},
		{"keepalive bool", map[string]string{"persistent_keepalive": `true`}, "invalid response: persistent_keepalive: integer 0-65535"},
		{"keepalive negative", map[string]string{"persistent_keepalive": `-1`}, "invalid response: persistent_keepalive: integer 0-65535"},
		{"endpoint unicode digit port", map[string]string{"endpoint": `"vpn.example.net:٥"`}, "invalid response: endpoint: port must be 1-65535"},
		{"endpoint number", map[string]string{"endpoint": `5`}, "invalid response: endpoint: expected host:port"},
		{"endpoint no port", map[string]string{"endpoint": `"nohostport"`}, "invalid response: endpoint: expected host:port"},
		{"endpoint port 0", map[string]string{"endpoint": `"h:0"`}, "invalid response: endpoint: port must be 1-65535"},
		{"endpoint ipv6", map[string]string{"endpoint": `"[::1]:51820"`}, "invalid response: endpoint: invalid host '[::1]'"},
		{"endpoint all digits", map[string]string{"endpoint": `"1.2.3:51820"`}, "invalid response: endpoint: invalid host '1.2.3'"},
		{"fingerprint altered", map[string]string{"server_fingerprint": `"AAAA-BBBB-CCCC-DDDD"`}, "server fingerprint does not match the server key (blob was altered)"},
		{"fingerprint number", map[string]string{"server_fingerprint": `5`}, "server fingerprint does not match the server key (blob was altered)"},
		{"missing tunnel", map[string]string{"tunnel": ""}, "missing field(s): tunnel"},
		{"psk bad", map[string]string{"psk": `"x"`}, "invalid response: psk: not a WireGuard key (44-character base64)"},
		{"extra", map[string]string{"extra": `1`}, "unknown field(s): extra"},
	}
	for _, c := range resps {
		if _, err := DecodeResponse(RespPrefix + enc(respJSON(c.over))); err == nil || err.Error() != c.want {
			t.Errorf("response %s: got %v, want %q", c.name, err, c.want)
		}
	}
	// A falsy psk means none, as in the formula; the plain good response decodes.
	for _, over := range []map[string]string{nil, {"psk": `null`}, {"psk": `""`}, {"endpoint": `"10.0.0.1:1"`}, {"allowed_ips": `["10.99.0.7/24","10.1.1.1"]`}} {
		r, err := DecodeResponse(RespPrefix + enc(respJSON(over)))
		if err != nil {
			t.Errorf("%v: %v", over, err)
		}
		if over["allowed_ips"] != "" && strings.Join(r.AllowedIPs, ",") != "10.99.0.0/24,10.1.1.1/32" {
			t.Errorf("allowed_ips normalised: %v", r.AllowedIPs)
		}
	}
}

func TestResponsePSKAndConfig_RENR10(t *testing.T) {
	psk := keyA
	r, err := NewResponse("a1", keyS, "vpn.example.net:51820", "10.99.0.4/24", "wgr0", []string{"10.10.0.254"}, []string{"0.0.0.0/0"}, psk, 25)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeResponse(r.Encode())
	if err != nil || back.PSK != psk {
		t.Fatalf("%+v %v", back, err)
	}
	conf, err := WGQuickConfig(keyA, back)
	if err != nil {
		t.Fatal(err)
	}
	want := "[Interface]\nPrivateKey = " + keyA + "\nAddress = 10.99.0.4/24\nDNS = 10.10.0.254\n\n[Peer]\nPublicKey = " + keyS +
		"\nPresharedKey = " + psk + "\nEndpoint = vpn.example.net:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"
	if conf != want {
		t.Errorf("config:\n%s\nwant:\n%s", conf, want)
	}
	r.DNS, r.PSK, r.Keepalive = nil, "", 0
	conf, _ = WGQuickConfig(keyA, r)
	if strings.Contains(conf, "DNS") || strings.Contains(conf, "Preshared") || strings.Contains(conf, "Keepalive") {
		t.Errorf("optional lines present:\n%s", conf)
	}
}

func TestRequestFieldRules_RENR3(t *testing.T) {
	for _, c := range []struct {
		name, key, tunnel, comment string
		ok                         bool
	}{
		{"ok", keyA, "wgr0", "x", true},
		{"Bad Name", keyA, "", "", false},
		{"-a", keyA, "", "", false},
		{"a-", keyA, "", "", false},
		{strings.Repeat("a", 64), keyA, "", "", false},
		{strings.Repeat("a", 63), keyA, "", "", true},
		{"ok", "notakey", "", "", false},
		{"ok", strings.Repeat("A", 44), "", "", false},
		{"ok", keyA[:43], "", "", false},
		{"ok", " " + keyA + "\n", "", "", true},
		{"ok", keyA, "Bad/Tunnel", "", false},
		{"ok", keyA, "a23456789012345", "", true},
		{"ok", keyA, "a234567890123456", "", false},
		{"ok", keyA, "1x", "", false},
		{"ok", keyA, "", "two\nlines", false},
		{"ok", keyA, "", "tab\there", false},
		{"ok", keyA, "", "x y", false},
		{"ok", keyA, "", "x\u200by", false},
	} {
		_, err := NewRequest(c.name, c.key, c.tunnel, c.comment, 1)
		if (err == nil) != c.ok {
			t.Errorf("%+v: err=%v", c, err)
		}
	}
}

func TestExpiryAndClamp_RENR7(t *testing.T) {
	r := Request{Created: 1000}
	if !Expired(r, 1000+RequestTTL+1) || Expired(r, 1000+RequestTTL) || Expired(r, 1000+RequestTTL-1) {
		t.Error("expiry boundary: expired when now-created > 604800")
	}
	if got := ClampCreated(Request{Created: 5000}, 3000).Created; got != 3000 {
		t.Errorf("future created clamped to now: %d", got)
	}
	if got := ClampCreated(Request{Created: 2000}, 3000).Created; got != 2000 {
		t.Errorf("past created kept: %d", got)
	}
}

func TestEndpoint_RENR4(t *testing.T) {
	for ep, want := range map[string]string{
		"vpn.example.net:51820": "", "1.2.3.4:1": "", "VPN.Example.NET:65535": "", "a:1": "",
		"nohost": "endpoint: expected host:port", ":80": "endpoint: expected host:port", "h:": "endpoint: port must be 1-65535",
		"h:65536": "endpoint: port must be 1-65535", "h:+1": "endpoint: port must be 1-65535", "h:00001": "",
		"-a.b:1": "endpoint: invalid host '-a.b'", "a..b:1": "endpoint: invalid host 'a..b'", "1.2.3:1": "endpoint: invalid host '1.2.3'",
		"01.2.3.4:1": "endpoint: invalid host '01.2.3.4'", "[::1]:1": "endpoint: invalid host '[::1]'",
	} {
		_, err := ValidateEndpoint(ep)
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("%q: %q, want %q", ep, got, want)
		}
	}
}

func TestPyHelpers(t *testing.T) {
	for in, want := range map[string]string{`{"a":1,"b":[true,null,1.5,"x'y"]}`: `{'a': 1, 'b': [True, None, 1.5, "x'y"]}`, `1e16`: "1e+16", `1e-5`: "1e-05",
		`0.0001`: "0.0001", `123456789012345680.0`: "1.2345678901234568e+17", `100.0`: "100.0", `-0`: "0", `-0.0`: "-0.0", `1.5e300`: "1.5e+300"} {
		v, err := parseJSON(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got := pyRepr(v); got != want {
			t.Errorf("repr(%s) = %s, want %s", in, got, want)
		}
	}
}
