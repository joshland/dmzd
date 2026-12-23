// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

var listIndex = regexp.MustCompile(`\[\d+\]`)

// freeText are the fields that take some of the characters `";{}#'$` + "`" + `\ %` or a space (R-SEC-57), each with what makes that safe. A field that is not here and takes
// one fails injectText: give it a character class in the validator, or write here how its renderer quotes it.
var freeText = map[string]string{
	"ipsec.tunnels[].ike[]":              "a space or a comma ends nothing in swanctl.conf (reProposal)",
	"ipsec.tunnels[].esp[]":              "as ike",
	"ipsec.tunnels[].ike":                "as ike",
	"ipsec.tunnels[].esp":                "as ike",
	"ipsec.tunnels[].local_id":           "reIdentity",
	"ipsec.tunnels[].remote_id":          "reIdentity",
	"ipsec.tunnels[].weak_override":      "compared, never written",
	"wan.ipv6.tunnel.update.username":    "quoted and escaped by tunnel6Quote",
	"firewall.local_ports[].comment":     "fwQuote",
	"firewall.rules[].comment":           "fwQuote (R-FW-55)",
	"firewall.aliases[].comment":         "shown, never written",
	"routes[].name":                      "shown, never written",
	"sync.reason":                        "shown, never written",
	"logging.ship.loki.url":              "a TOML string (%q); a quote, a backslash, $ and SECRET[ are refused (Vector expands them)",
	"logging.ship.loki.credentials_file": "as the url",
	"sysctl.dangerous.*":                 "a sysctl.d value: words and numbers separated by single spaces (dangerousValue, R-SEC-60); only a line break ends it",
}

// isFreeText is a field of freeText; `x.*` stands for every key of the mapping x.
func isFreeText(at string) bool {
	at = listIndex.ReplaceAllString(at, "[]")
	if _, ok := freeText[at]; ok {
		return true
	}
	for k := range freeText {
		if strings.HasSuffix(k, ".*") && strings.HasPrefix(at, strings.TrimSuffix(k, "*")) {
			return true
		}
	}
	return false
}

// injectText changes every string of a valid document, one at a time, and checks R-SEC-56 (nothing with a line break, a NUL or a secret placeholder validates)
// and R-SEC-57 (only the fields of freeText take a character that means something to the programs dmzd writes files for). The document is left as it was.
func injectText(t *testing.T, doc any) {
	t.Helper()
	never := []string{"\n", "\r", "\x00", "\t", "\u0085", "\u2028", "@@SECRET:/etc/dmz/ipsec/x@@", "@@HA_SECRET@@"}
	listed := []string{`"`, ";", " x", "{", "}", "#", "'", "$(x)", "`", `\`, "%"}
	var walk func(at string, v any, set func(any))
	walk = func(at string, v any, set func(any)) {
		switch x := v.(type) {
		case dict:
			for _, k := range x.Keys() {
				val, _ := x.Get(k)
				walk(strings.TrimPrefix(at+"."+pystr(k), "."), val, func(nv any) { x.Set(k, nv) })
			}
		case []any:
			for i := range x {
				walk(at+"[]", x[i], func(nv any) { x[i] = nv })
			}
		case string:
			for _, pay := range never {
				set(x + pay)
				if len(Validate(doc)) == 0 {
					t.Errorf("%s: takes %q", at, pay)
				}
			}
			if !isFreeText(at) {
				for _, pay := range listed {
					set(x + pay)
					if len(Validate(doc)) == 0 {
						t.Errorf("%s: takes %q and is not in freeText", at, pay)
					}
				}
			}
			set(x)
		}
	}
	walk("", doc, nil)
}

// TestText_RSEC56_RSEC57_NothingInjects runs injectText over every example and every other test document (testDocs); TestSnippets_RCFG63_AllValidate runs it over every snippet.
func TestText_RSEC56_RSEC57_NothingInjects(t *testing.T) {
	files, _ := filepath.Glob("../../reference/examples/*.yml")
	if len(files) < 20 {
		t.Fatalf("only %d examples", len(files))
	}
	files = append(files, testDocs(t)...) // A17-N6: the features no example shows
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := config.Parse(b)
			if err != nil {
				t.Fatal(err)
			}
			injectText(t, doc)
			if errs := Validate(doc); len(errs) > 0 {
				t.Errorf("the example no longer validates: %v", errs)
			}
		})
	}
}

// TestText_RSEC56_KeysToo: a mapping key is text as well, and the message never repeats it raw.
func TestText_RSEC56_KeysToo(t *testing.T) {
	for _, k := range []string{"a\nb", "@@HA_SECRET@@"} {
		m := config.NewMap()
		m.Set(k, "x")
		outer := config.NewMap()
		outer.Set("vpn", m)
		errs := Validate(outer)
		if len(errs) != 1 || !strings.Contains(errs[0], "R-SEC-56") || strings.Contains(errs[0], "\n") {
			t.Errorf("%q: %q", k, errs)
		}
	}
}

// TestText_RSEC57_FieldForms: what the classes take and refuse.
func TestText_RSEC57_FieldForms(t *testing.T) {
	for _, tc := range []struct {
		re        *regexp.Regexp
		take, not []string
	}{
		{reIdentity, []string{"fw.example.net", "203.0.113.5", "2001:db8::1", "vpn@example.net", "@fw", "%any", "*", "C=CH, O=Müller & Söhne (AG), CN=fw-a"}, []string{"", " a", "a{", "a}", "a#b", `a"`, "a;b", `a\b`, "a$b", "a\nb"}},
		{reProposal, []string{"aes256gcm16-prfsha384-ecp384", "aes256-sha384-x25519-ke1_mlkem768", "default", "aes256-sha256, aes128-sha256"}, []string{"", "a{", "a=b", "a#", "a\nb", `a"`}},
		{reMatchName, []string{"eth0", "enp1s0f0np0", "eth0.100", "wlan_0", "a:1"}, []string{"", "eth 0", "en*", "a/b", "abcdefghijklmnop", "a\n", `a"`}},
		{reFilePath, []string{"/etc/bird/bird.conf", "/etc/swanctl/x509ca/ca_1.pem"}, []string{"", "etc/x", "/", "/a b", "/a/../b", "/a//b", "/a\nb", `/a"`, "/a%b"}},
	} {
		for _, s := range tc.take {
			if !tc.re.MatchString(s) {
				t.Errorf("%s refuses %q", tc.re, s)
			}
		}
		for _, s := range tc.not {
			if tc.re.MatchString(s) {
				t.Errorf("%s takes %q", tc.re, s)
			}
		}
	}
}

// R-SEC-57 (A17-N4). TestText_RSEC57_LokiURLExpandsNothing: Vector expands ${VAR}, $VAR and SECRET[backend.key] in its configuration text before it reads the
// TOML, so the Loki URL takes none of them.
func TestText_RSEC57_LokiURLExpandsNothing(t *testing.T) {
	base := "schema_version: 2\nhostname: fw\nwan: {match: {name: eth0}, name: wan0, address: 203.0.113.2/29, gateway: 203.0.113.1}\n" +
		"lan: {match: {name: eth1}, name: lan0, address: 10.20.0.2/24}\nlogging: {ship: {loki: {url: \"URL\", credentials_file: /etc/dmz/loki/creds}}}\n"
	for url, ok := range map[string]bool{
		"https://loki.example.net/loki/api/v1/push": true, "https://loki.example.net:3100/a?b=c&d=e": true,
		"https://${HOME}.example.net": false, "https://$HOME.example.net": false, "https://SECRET[file.x].example.net": false,
	} {
		d, err := config.Parse([]byte(strings.Replace(base, "URL", url, 1)))
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(Validate(d), "; ")
		if refused := strings.Contains(got, "logging.ship.loki.url"); refused == ok {
			t.Errorf("%s: %s", url, got)
		}
	}
}

// testDocs are the complete documents of other packages' tests: they show features no example does (relay subnets, remote networks, shaping, split-ha, ...).
func testDocs(t *testing.T) []string {
	var out []string
	for _, g := range []string{"../render/testdata/*/gateway.yml", "../diagram/testdata/*.yml", "../webbs/testdata/*.yml", "testdata/fields/*.yml"} {
		m, _ := filepath.Glob(g)
		out = append(out, m...)
	}
	if len(out) < 10 {
		t.Fatalf("only %d test documents", len(out))
	}
	return out
}

// notShown are the schema's text fields that no example, snippet or test document holds, so injectText never tries them (A17-N6). Each has a character class or
// a type check in the validator; give a new field a snippet rather than a line here.
var notShown = map[string]string{
	"doctor.mtu_target[]":           "an address or a host name (doctor only, never written to a file)",
	"ha.peer_key":                   "a WireGuard key, base64 of 32 bytes",
	"ha.witness_lease.address":      "an address and port",
	"ha.witness_lease.key_file":     "a *_file key: Confine and the plain-name rule",
	"ha.witness_lease.revert_after": "a duration",
	"lan.dhcp.ntp_servers[]":        "an IPv4 address",
	"prompt":                        "a fixed word set",
	"wan.monitor.down_after":        "a duration",
	"wan.monitor.interval":          "a duration",
	"wan.monitor.targets[]":         "an IPv4 address",
}

// R-SEC-57 (A17-N6). TestText_RSEC57_EveryFieldIsTried: every text field of the schema is in an example, a snippet or a test document, so injectText tries it,
// or it is in notShown with its reason; an entry of notShown that a document now holds is removed.
func TestText_RSEC57_EveryFieldIsTried(t *testing.T) {
	raw, err := os.ReadFile("../config/schema_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var sch map[string]any
	if err := json.Unmarshal(raw, &sch); err != nil {
		t.Fatal(err)
	}
	defs, _ := sch["$defs"].(map[string]any)
	leaves := map[string]bool{}
	var schema func(n map[string]any, at string, depth int)
	schema = func(n map[string]any, at string, depth int) {
		for depth < 30 {
			ref, ok := n["$ref"].(string)
			if !ok {
				break
			}
			n, _ = defs[ref[strings.LastIndexByte(ref, '/')+1:]].(map[string]any)
			depth++
		}
		if n == nil || depth >= 30 {
			return
		}
		for _, k := range []string{"anyOf", "oneOf", "allOf"} {
			alts, _ := n[k].([]any)
			for _, a := range alts {
				if m, ok := a.(map[string]any); ok {
					schema(m, at, depth+1)
				}
			}
		}
		types := map[string]bool{}
		switch ty := n["type"].(type) {
		case string:
			types[ty] = true
		case []any:
			for _, x := range ty {
				if s, ok := x.(string); ok {
					types[s] = true
				}
			}
		}
		props, _ := n["properties"].(map[string]any)
		for k, v := range props {
			if m, ok := v.(map[string]any); ok {
				schema(m, strings.TrimPrefix(at+"."+k, "."), depth+1)
			}
		}
		if ap, ok := n["additionalProperties"].(map[string]any); ok {
			schema(ap, at+".*", depth+1)
		}
		if it, ok := n["items"].(map[string]any); ok && types["array"] {
			schema(it, at+"[]", depth+1)
		}
		if types["string"] {
			leaves[at] = true
		}
	}
	schema(sch, "", 0)
	seen := map[string]bool{}
	var walk func(at string, v any)
	walk = func(at string, v any) {
		switch x := v.(type) {
		case dict:
			for _, k := range x.Keys() {
				e, _ := x.Get(k)
				walk(strings.TrimPrefix(at+"."+pystr(k), "."), e)
			}
		case []any:
			for _, e := range x {
				walk(at+"[]", e)
			}
		case string:
			seen[strings.Replace(at, "lan[].", "lan.", 1)] = true // a list of zones or one zone: the same fields
		}
	}
	files, _ := filepath.Glob("../../reference/examples/*.yml")
	snips, _ := filepath.Glob("../../docs/snippets/*.yml")
	for _, f := range append(append(files, snips...), testDocs(t)...) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := config.Parse(b)
		if err != nil {
			t.Fatal(f, err)
		}
		walk("", doc)
	}
	covered := func(leaf string) bool {
		re := regexp.MustCompile("^" + strings.ReplaceAll(regexp.QuoteMeta(leaf), `\*`, `.+`) + "$") // a mapping's keys may hold dots (sysctl names)
		for s := range seen {
			if re.MatchString(s) {
				return true
			}
		}
		return false
	}
	if len(leaves) < 40 {
		t.Fatalf("only %d text fields in the schema", len(leaves))
	}
	for leaf := range leaves {
		_, listed := notShown[leaf]
		switch c := covered(leaf); {
		case !c && !listed:
			t.Errorf("%s: no example, snippet or test document holds it, so injectText never tries it: add it to a snippet", leaf)
		case c && listed:
			t.Errorf("%s: a document holds it now; remove it from notShown", leaf)
		}
	}
	for leaf := range notShown {
		if !leaves[leaf] {
			t.Errorf("%s: in notShown but not in the schema", leaf)
		}
	}
}

// R-SEC-57 (report-181): a declared ethernet link's match.name is an interface name, as the WAN's, a LAN's and a member's are; the migrator writes it
// for --nic (R-MIG-26).
func TestText_RSEC57_Report181_LinkMatchName(t *testing.T) {
	base := "schema_version: 2\nhostname: fw\nlinks:\n- {name: trunk0, kind: ethernet, match: {name: \"NIC\"}}\n- {name: v20, kind: vlan, parent: trunk0, id: 20}\n" +
		"wan: {match: {name: eth0}, name: wan0, address: 203.0.113.2/29, gateway: 203.0.113.1}\nlan: {link: v20, address: 10.20.0.2/24}\n"
	for nic, ok := range map[string]bool{"ens16": true, "enp1s0f0np0": true, "ens16$(x)": false, "en s16": false, "ens16;x": false, "abcdefghijklmnop": false} {
		d, err := config.Parse([]byte(strings.Replace(base, "NIC", nic, 1)))
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(Validate(d), "; ")
		if refused := strings.Contains(got, "links[0].match.name"); refused == ok {
			t.Errorf("%q: %s", nic, got)
		}
	}
}
