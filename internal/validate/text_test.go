// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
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
	"ipsec.tunnels[].ike[]":              "a space, % or ' ends nothing in swanctl.conf (reProposal)",
	"ipsec.tunnels[].esp[]":              "as ike",
	"ipsec.tunnels[].ike":                "as ike",
	"ipsec.tunnels[].esp":                "as ike",
	"ipsec.tunnels[].local_id":           "reIdentity",
	"ipsec.tunnels[].remote_id":          "reIdentity",
	"ipsec.tunnels[].weak_override":      "compared, never written",
	"wan.ipv6.tunnel.update.username":    "quoted and escaped by tunnel6Quote",
	"firewall.local_ports[].comment":     "fwQuote",
	"routes[].name":                      "shown, never written",
	"sync.reason":                        "shown, never written",
	"logging.ship.loki.url":              "a TOML string (%q); a quote and a backslash are refused",
	"logging.ship.loki.credentials_file": "as the url",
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
			if _, ok := freeText[listIndex.ReplaceAllString(at, "[]")]; !ok {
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

// TestText_RSEC56_RSEC57_NothingInjects runs injectText over every example; TestSnippets_RCFG63_AllValidate runs it over every snippet.
func TestText_RSEC56_RSEC57_NothingInjects(t *testing.T) {
	files, _ := filepath.Glob("../../reference/examples/*.yml")
	if len(files) < 20 {
		t.Fatalf("only %d examples", len(files))
	}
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
