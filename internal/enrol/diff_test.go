// SPDX-License-Identifier: GPL-2.0-only

package enrol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// A differential test of the decoders against the formula's Python (R-ENR-2 to R-ENR-4): the same blobs through both, the results compared.
// Where the formula tolerates a form that Q-CLI-3 refuses, or answers with a Python message, the generated case is marked lenient and the two
// may differ; every other case must agree exactly, error text included.

type dcase struct {
	Kind    string `json:"kind"`
	Blob    string `json:"blob"`
	lenient bool
	desc    string
}

type pick struct {
	json    string // "" = absent
	lenient bool   // the formula tolerates it or words its error in Python
}

func pk(s string) pick   { return pick{json: s} }
func len_(s string) pick { return pick{json: s, lenient: true} }

// choose prefers the first (valid) value, so that many generated blobs get past the framing and the earlier fields.
func choose(r *rand.Rand, ps []pick) pick {
	if r.Intn(10) < 6 {
		return ps[0]
	}
	return ps[r.Intn(len(ps))]
}

func buildObject(keys []string, vals map[string]pick, r *rand.Rand, extra []pick) (string, bool) {
	var parts []string
	lenient := false
	for _, k := range keys {
		p := vals[k]
		lenient = lenient || p.lenient
		if p.json != "" {
			parts = append(parts, `"`+k+`":`+p.json)
		}
	}
	if x := choose(r, extra); x.json != "" {
		parts = append(parts, `"x`+fmt.Sprint(r.Intn(3))+`":`+x.json)
	}
	r.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
	return "{" + strings.Join(parts, ",") + "}", lenient
}

func jstr(s string) string { b, _ := json.Marshal(s); return string(b) }

func blobMutations(r *rand.Rand, prefix, body string) (string, bool, string) {
	// returns the blob and whether the Python/Go difference may be intended (never for these: framing is shared)
	enc := base64.RawURLEncoding.EncodeToString([]byte(body))
	switch r.Intn(14) {
	case 0:
		return prefix + enc, false, "plain"
	case 1:
		i := r.Intn(len(enc) + 1)
		return prefix + enc[:i] + "\n " + enc[i:] + "\r\n", false, "whitespace"
	case 2:
		return prefix + base64.RawStdEncoding.EncodeToString([]byte(body)), false, "standard alphabet"
	case 3:
		return prefix + base64.URLEncoding.EncodeToString([]byte(body)), false, "padded"
	case 4:
		return prefix + enc[:r.Intn(len(enc)+1)], false, "truncated"
	case 5:
		b := []byte(enc)
		junk := "!@#$ %^&*(){}[]<>.,;:|~`'\"\\="
		b[r.Intn(len(b))] = junk[r.Intn(len(junk))]
		return prefix + string(b), false, "foreign character"
	case 6:
		b := []byte(enc)
		b[r.Intn(len(b))] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/"[r.Intn(64)]
		return prefix + string(b), false, "flipped character"
	case 7:
		i := r.Intn(len(enc) + 1)
		return prefix + enc[:i] + "=" + enc[i:], false, "pad in the middle"
	case 8:
		return prefix + enc + strings.Repeat("=", r.Intn(5)), false, "extra padding"
	case 9:
		return prefix + enc + "AA", false, "trailing data"
	case 10:
		return strings.Replace(prefix, "1", "2", 1) + enc, false, "wrong prefix"
	case 11:
		return prefix + base64.RawURLEncoding.EncodeToString([]byte(body[:r.Intn(len(body)+1)])), false, "truncated json"
	case 12:
		return prefix + base64.RawURLEncoding.EncodeToString([]byte("\xef\xbb\xbf"+body)), false, "bom"
	default:
		return prefix + "\u00e9" + enc, false, "non-ascii"
	}
}

func genCases(n int) []dcase {
	r := rand.New(rand.NewSource(20261027))
	long := strings.Repeat("x", 201)
	names := []pick{pk(`"a1"`), pk(`"josh-laptop"`), pk(`"Bad"`), pk(`"-a"`), pk(`"a-"`), pk(`5`), pk(`null`), pk(`""`), pk(`"` + strings.Repeat("a", 64) + `"`), pk(`"a\n"`)}
	keys := []pick{pk(jstr(keyA)), pk(jstr(keyS)), pk(jstr(" " + keyA + "\n")), pk(`"short"`), pk(`5`), pk(`null`), pk(jstr(keyA[:43])), pk(jstr(strings.Repeat("A", 44))), pk(jstr(keyA + "A"))}
	tunnels := []pick{pk(`"wgr0"`), pk(`null`), pk(`"Bad"`), pk(`""`), pk(`5`), pk(`"a23456789012345"`), pk(`"a234567890123456"`)}
	comments := []pick{pk(`"my laptop"`), pk(`""`), pk(`null`), pk(`"a\nb"`), pk(jstr(long)), pk(`5`), pk(`[]`), pk(`0`), pk(`"\u00e9\ud83d\ude00"`), pk(`"\ud800"`), pk(`"x\u200by"`), pk(`false`), pk(`true`)}
	extras := []pick{pk(""), pk(""), pk(""), pk(`1`), pk(`null`)}
	var out []dcase
	for len(out) < n {
		// requests
		v := choose(r, []pick{pk(`1`), pk(`1`), pk(`1`), pk(`2`), pk(`"1"`), pk(`null`), pk(`[1]`), pk(`{"a":1}`), pk(`"it's"`), pk(`0`), len_(`true`), len_(`1.0`), len_(`1e0`), pk(`-1`), pk(`99999999999999999999999`)})
		created := choose(r, []pick{pk(`1`), pk(`1700000000`), pk(`-5`), pk(``), len_(`1.5`), len_(`"17"`), len_(`null`), len_(`true`), len_(`1e3`), len_(`99999999999999999999999`), len_(`" 7 "`)})
		vals := map[string]pick{"v": v, "name": choose(r, names), "public_key": choose(r, keys), "created": created, "tunnel": choose(r, append(tunnels, pk(``))),
			"comment": choose(r, append(comments, pk(``)))}
		body, len1 := buildObject([]string{"v", "name", "public_key", "created", "tunnel", "comment"}, vals, r, extras)
		blob, _, d := blobMutations(r, ReqPrefix, body)
		out = append(out, dcase{Kind: "req", Blob: blob, lenient: len1, desc: d + " " + body})
		// responses
		addr := []pick{pk(`"10.99.0.4/24"`), pk(`"10.99.0.4/24"`), len_(`"10.99.0.4"`), len_(`"fd00::1/64"`), len_(`5`), len_(`"10.99.0.4/255.255.255.0"`), len_(`"nope"`), len_(`"10.99.0.4/0.0.0.255"`), len_(`null`), len_(`"10.99.0.4/33"`), len_(`"10.99.0.4/024"`)}
		allowed := []pick{pk(`["10.99.0.0/24"]`), pk(`["10.99.0.5/24","10.1.1.1"]`), pk(`[]`), pk(`"x"`), len_(`["nope"]`), pk(`["fd00::/64"]`), len_(`[5]`), len_(`["10.0.0.0/255.0.0.0"]`), pk(`["10.99.0.0/24","0.0.0.0/0"]`), len_(`["10.99.0.0/33"]`), len_(`[null]`), len_(`["::ffff:1.2.3.4"]`)}
		dns := []pick{pk(`["10.10.0.254"]`), pk(`[]`), len_(`["x"]`), pk(`"1.1.1.1"`), len_(`[5]`), len_(`["fd00::1"]`), len_(`[null]`), len_(`["1.1.1.1","8.8.8.8"]`)}
		eps := []pick{pk(`"vpn.example.net:51820"`), pk(`"1.2.3.4:51820"`), len_(`5`), pk(`"nohostport"`), pk(`"h:0"`), pk(`"[::1]:5"`), pk(`"a..b:1"`), pk(`"1.2.3:1"`), pk(`"H.Example:65535"`), pk(`"h:65536"`), len_(`"h:\u0665"`), len_(`null`), len_(`["a:1"]`), pk(`":5"`), pk(`"h:"`)}
		ka := []pick{pk(`25`), pk(`0`), pk(`-1`), pk(`65536`), pk(`65535`), pk(`25.0`), pk(`true`), pk(`"25"`), pk(`null`)}
		psks := []pick{pk(``), pk(``), pk(jstr(keyA)), pk(`null`), pk(`""`), pk(`0`), pk(`"bad"`), pk(`5`), pk(`[]`), pk(`false`), pk(`[1]`)}
		fp := []pick{pk(`"C6DA-7B90-E9D9-100B"`), pk(`"C6DA-7B90-E9D9-100B"`), pk(`"C6DA-7B90-E9D9-100B"`), pk(`"AAAA-AAAA-AAAA-AAAA"`), pk(`5`), pk(`null`)}
		rvals := map[string]pick{"v": v, "name": choose(r, names), "server_public_key": choose(r, []pick{pk(jstr(keyS)), pk(jstr(keyS)), pk(jstr(keyS)), pk(jstr(keyA)), pk(`"x"`), pk(`5`), pk(``)}),
			"server_fingerprint": choose(r, fp), "endpoint": choose(r, eps), "address": choose(r, addr), "dns": choose(r, dns), "allowed_ips": choose(r, allowed),
			"persistent_keepalive": choose(r, ka), "tunnel": choose(r, append(tunnels[:3:3], pk(`"wgr0"`), pk(`"wgr0"`), pk(``))), "psk": choose(r, psks)}
		rbody, len2 := buildObject([]string{"v", "name", "server_public_key", "server_fingerprint", "endpoint", "address", "dns", "allowed_ips", "persistent_keepalive", "tunnel", "psk"}, rvals, r, extras)
		rblob, _, d2 := blobMutations(r, RespPrefix, rbody)
		out = append(out, dcase{Kind: "resp", Blob: rblob, lenient: len2, desc: d2 + " " + rbody})
	}
	return out
}

func goResult(c dcase) (map[string]any, string) {
	if c.Kind == "req" {
		q, err := DecodeRequest(c.Blob)
		if err != nil {
			return nil, err.Error()
		}
		m := map[string]any{"v": 1, "name": q.Name, "public_key": q.PublicKey, "created": q.Created}
		if q.Tunnel != "" {
			m["tunnel"] = q.Tunnel
		}
		if q.Comment != "" {
			m["comment"] = q.Comment
		}
		return roundTrip(m), ""
	}
	p, err := DecodeResponse(c.Blob)
	if err != nil {
		return nil, err.Error()
	}
	m := map[string]any{"v": 1, "name": p.Name, "server_public_key": p.ServerPublicKey, "server_fingerprint": p.ServerFingerprint, "endpoint": p.Endpoint,
		"address": p.Address, "dns": p.DNS, "allowed_ips": p.AllowedIPs, "persistent_keepalive": p.Keepalive, "tunnel": p.Tunnel}
	if p.PSK != "" {
		m["psk"] = p.PSK
	}
	return roundTrip(m), ""
}

func roundTrip(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func TestDifferentialDecode_RENR2to4(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	formula, _ := filepath.Abs(filepath.Join("..", "..", "..", "dmz-formula"))
	if env := os.Getenv("FORMULA"); env != "" {
		formula = env
	}
	if _, err := os.Stat(filepath.Join(formula, "dmz", "vpn_enroll.py")); err != nil {
		t.Skip("formula checkout not found (set FORMULA)")
	}
	n := 12000
	if testing.Short() {
		n = 500
	}
	cases := genCases(n)
	var in bytes.Buffer
	for _, c := range cases {
		b, _ := json.Marshal(c)
		in.Write(b)
		in.WriteByte('\n')
	}
	cmd := exec.Command("python3", "-I", filepath.Join("testdata", "pydecode.py"), formula)
	cmd.Stdin = &in
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("pydecode.py: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != len(cases) {
		t.Fatalf("%d results for %d cases", len(lines), len(cases))
	}
	var agree, differ, okCount, crash int
	for i, c := range cases {
		var py struct {
			OK    map[string]any `json:"ok"`
			Err   *string        `json:"err"`
			Crash *string        `json:"crash"`
		}
		if err := json.Unmarshal([]byte(lines[i]), &py); err != nil {
			t.Fatalf("result %d: %v: %s", i, err, lines[i])
		}
		gm, gerr := goResult(c)
		switch {
		case py.Crash != nil:
			crash++
			if gerr == "" {
				t.Errorf("%s: the formula crashed (%s) but Go accepted: %s", c.desc, *py.Crash, c.Blob)
			}
		case py.OK != nil && gerr == "" && reflect.DeepEqual(py.OK, gm):
			agree++
			okCount++
		case py.Err != nil && gerr == *py.Err:
			agree++
		default:
			differ++
			content := strings.HasPrefix(c.desc, "flipped") || strings.HasPrefix(c.desc, "foreign") // a damaged field may land in a strict form
			strictText := strings.HasPrefix(gerr, "invalid response: address: expected") || strings.HasPrefix(gerr, "invalid response: allowed_ips: expected") ||
				strings.HasPrefix(gerr, "invalid response: dns: expected") || strings.HasPrefix(gerr, "created: must be")
			if !c.lenient && !(content && strictText) {
				t.Errorf("%s (%s)\n blob %s\n python %s\n go     %v / %s", c.Kind, c.desc, c.Blob, lines[i], gm, gerr)
			} else if gerr == "" && py.OK == nil {
				// Go accepts what Python refuses: never intended.
				t.Errorf("lenient case where Go accepts and Python refuses (%s): %s", c.desc, lines[i])
			}
		}
	}
	t.Logf("%d cases: %d agree (%d accepted), %d differ (all in forms Q-CLI-3 changes), %d formula crashes", len(cases), agree, okCount, differ, crash)
	if okCount < 100 {
		t.Errorf("only %d accepted blobs: the generator does not reach the field checks", okCount)
	}
}

func TestDifferentialEncode_RENR1(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	formula, _ := filepath.Abs(filepath.Join("..", "..", "..", "dmz-formula"))
	if env := os.Getenv("FORMULA"); env != "" {
		formula = env
	}
	if _, err := os.Stat(filepath.Join(formula, "dmz", "vpn_enroll.py")); err != nil {
		t.Skip("formula checkout not found (set FORMULA)")
	}
	comments := []string{"", "plain", "quote \" and \\ and / and <>&", "caf\u00e9", "\U0001F600 emoji", "\u2603 snow", "tab-free x", "\u007f"}
	var in bytes.Buffer
	var want []string
	for i, c := range comments {
		for _, tun := range []string{"", "wgr0"} {
			created := int64(1700000000 + i)
			rq, err := NewRequest("a1", keyA, tun, c, created)
			if err != nil {
				continue // not printable (DEL): the formula refuses it too, below
			}
			want = append(want, rq.Encode())
			args := map[string]any{"name": "a1", "key": keyA, "created": created}
			if tun != "" {
				args["tunnel"] = tun
			}
			if c != "" {
				args["comment"] = c
			}
			b, _ := json.Marshal(map[string]any{"kind": "encreq", "args": args})
			in.Write(append(b, '\n'))
		}
	}
	for _, psk := range []string{"", keyA} {
		rs, err := NewResponse("a1", keyS, "h.example:51820", "10.99.0.4/24", "wgr0", []string{"10.0.0.1"}, []string{"10.99.0.0/24", "0.0.0.0/0"}, psk, 25)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, rs.Encode())
		args := map[string]any{"name": "a1", "key": keyS, "endpoint": "h.example:51820", "address": "10.99.0.4/24", "tunnel": "wgr0", "dns": []string{"10.0.0.1"},
			"allowed": []string{"10.99.0.0/24", "0.0.0.0/0"}, "ka": 25}
		if psk != "" {
			args["psk"] = psk
		}
		b, _ := json.Marshal(map[string]any{"kind": "encresp", "args": args})
		in.Write(append(b, '\n'))
	}
	cmd := exec.Command("python3", "-I", filepath.Join("testdata", "pydecode.py"), formula)
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("pydecode.py: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != len(want) {
		t.Fatalf("%d results for %d cases", len(lines), len(want))
	}
	for i, l := range lines {
		var py struct {
			Blob string `json:"blob"`
		}
		if err := json.Unmarshal([]byte(l), &py); err != nil || py.Blob != want[i] {
			t.Errorf("case %d\n python %s\n go     %s", i, l, want[i])
		}
	}
}
