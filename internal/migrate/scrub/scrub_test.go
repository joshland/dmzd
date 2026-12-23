// SPDX-License-Identifier: GPL-2.0-only

package scrub

import (
	"encoding/xml"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
)

var key = []byte("0123456789abcdef0123456789abcdef")

// export is a synthetic OPNsense export carrying one of each thing the scrub must remove. The names in it are made up for this test.
const export = `<?xml version="1.0"?>
<opnsense>
  <!-- exported by jdoe@acme-widgets.com from fw1.acme-widgets.com -->
  <system>
    <hostname>fw1</hostname>
    <domain>acme-widgets.com</domain>
    <user uuid="8f6b7c1e-1111-2222-3333-444455556666">
      <name>jdoe</name>
      <descr>Jane Doe</descr>
      <email>jdoe@acme-widgets.com</email>
      <password>$2y$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234</password>
      <authorizedkeys>c3NoLWVkMjU1MTkgQUFBQUMzTnphQzFsWkRJMU5URTVBQUFBSUVUQkxBQkxBQkxBQkxBQkxBQkxBQkxB</authorizedkeys>
      <apikeys><item><key>K3yMaterialThatIsLongEnough</key><secret>S3cretMaterialThatIsLong</secret></item></apikeys>
    </user>
    <user><name>root</name></user>
  </system>
  <interfaces>
    <wan><if>igb0</if><descr>WAN</descr><ipaddr>198.51.100.10</ipaddr><subnet>29</subnet><gateway>WAN_GW</gateway><spoofmac>00:1b:21:aa:bb:cc</spoofmac></wan>
    <lan><if>igb1</if><descr>Office</descr><ipaddr>10.77.5.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:4400:12::1</ipaddrv6><subnetv6>64</subnetv6></lan>
  </interfaces>
  <gateways><gateway_item><name>WAN_GW</name><gateway>198.51.100.9</gateway><descr>Uplink to Smith Telecom circuit 4471</descr></gateway_item></gateways>
  <aliases><alias><name>office_nets</name><content>10.77.0.0/16 nas.acme-widgets.com</content><descr>Jane's network</descr></alias></aliases>
  <dhcpd><lan><staticmap><mac>00:1b:21:12:34:56</mac><ipaddr>10.77.5.20</ipaddr><hostname>janes-laptop</hostname></staticmap></lan></dhcpd>
  <snmpd><syslocation>12 Main St, Springfield</syslocation><rocommunity>c0mmunityString</rocommunity></snmpd>
  <ipsec><phase1><pre-shared-key>IPsecPreSharedKey99</pre-shared-key><remote-gateway>203.0.113.77</remote-gateway></phase1></ipsec>
  <wireguard><server><privkey>aGVsbG8gd29ybGQgdGhpcyBpcyBhIHByaXZhdGUga2V5</privkey><pubkey>cHVibGljIGtleSBvZiB0aGUgc2VydmVy</pubkey></server></wireguard>
  <cert><refid>abc123</refid><descr>web cert</descr><crt>LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUNlekNDQWVTZ0F3SUJBZ0lKQUxmb28=</crt><prv>LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JSUV2UUlCQURBTkJna3Fob2tpRzl3MEJBUUVGQUFTQ0JLY3dnZ1NqQWdFQUFvSUJBUUM=</prv></cert>
  <crl><text>LS0tLS1CRUdJTiBYNTA5IENSTC0tLS0tCk1JSUJ</text></crl>
  <notes>reach Jane at jdoe@acme-widgets.com, the CARP password is IPsecPreSharedKey99</notes>
  <openvpn><custom_options>auth-user-pass IPsecPreSharedKey99</custom_options></openvpn>
  <unboundplus><dots><dot><domain>5.77.10.in-addr.arpa</domain></dot></dots>
    <hosts><host><hostname>loki</hostname><domain>acme-widgets.com</domain></host><host><hostname>network</hostname></host></hosts></unboundplus>
  <loki><enabled>1</enabled><url>http://loki.acme-widgets.com:3100/</url></loki>
  <alias2><type>network</type></alias2>
  <ntpd><timeservers>0.opnsense.pool.ntp.org</timeservers></ntpd>
</opnsense>
`

func scrubbed(t *testing.T, in string, opt Options) (*Result, string) {
	t.Helper()
	if opt.Key == nil {
		opt.Key = key
	}
	r, err := Scrub([]byte(in), opt)
	if err != nil {
		t.Fatal(err)
	}
	return r, string(r.XML)
}

func TestScrub_RMIG22_SecretsAndCertificatesAreRedacted(t *testing.T) {
	r, out := scrubbed(t, export, Options{})
	for _, raw := range []string{"$2y$10$abc", "c3NoLWVkMjU1", "K3yMaterial", "S3cretMaterial", "c0mmunityString", "IPsecPreSharedKey99", "aGVsbG8g",
		"cHVibGlj", "LS0tLS1CRUdJTiBDRVJU", "LS0tLS1CRUdJTiBQUklW", "LS0tLS1CRUdJTiBYNTA5"} {
		if strings.Contains(out, raw) {
			t.Errorf("secret %q is still in the output", raw)
		}
	}
	for _, el := range []string{"password", "authorizedkeys", "key", "secret", "rocommunity", "pre-shared-key", "privkey", "pubkey", "crt", "prv", "text"} {
		if !strings.Contains(out, "<"+el+">"+Redacted+"</"+el+">") {
			t.Errorf("<%s> is not REDACTED", el)
		}
	}
	if r.Certificates != 3 || r.Secrets < 8 {
		t.Errorf("counts: %d certificates, %d secrets", r.Certificates, r.Secrets)
	}
	if !strings.Contains(out, "<custom_options>auth-user-pass "+Redacted+"</custom_options>") {
		t.Errorf("a secret repeated in free text is redacted there too:\n%s", out)
	}
	for _, m := range r.Map {
		if strings.Contains(m, "IPsecPreSharedKey99") || strings.Contains(m, "S3cret") {
			t.Errorf("the map names a secret: %q", m)
		}
	}
}

func TestScrub_RMIG22_NamesUsersAndMailAreReplaced(t *testing.T) {
	r, out := scrubbed(t, export, Options{})
	for _, raw := range []string{"acme-widgets", "jdoe", "fw1", "janes-laptop", "Jane", "Smith", "Main St"} {
		if strings.Contains(out, raw) {
			t.Errorf("identifying %q is still in the output", raw)
		}
	}
	for _, want := range []string{"mail-1@example.invalid", "<syslocation>" + Redacted, "<name>root</name>", "0.opnsense.pool.ntp.org", "<descr>WAN</descr>",
		"<descr>Office</descr>", "<name>WAN_GW</name>", "<name>office_nets</name>", "<if>igb0</if>"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	// a host named like an element is still a name; one named like a value the export uses elsewhere is vocabulary and stays
	if strings.Contains(out, "loki.") || strings.Contains(out, "<hostname>loki<") || !strings.Contains(out, "<loki>") || !strings.Contains(out, "<type>network</type>") {
		t.Errorf("vocabulary:\n%s", out)
	}
	// a reverse zone names its network backwards: it is mapped like the network, and 10.77.5.0/24 is where the LAN went
	m := regexp.MustCompile(`<domain>(\d+)\.(\d+)\.(\d+)\.in-addr\.arpa</domain>`).FindStringSubmatch(out)
	lan := regexp.MustCompile(`<lan><if>igb1</if><descr>Office</descr><ipaddr>(\d+\.\d+\.\d+)\.1<`).FindStringSubmatch(out)
	if m == nil || lan == nil || m[3]+"."+m[2]+"."+m[1] != lan[1] || lan[1] == "10.77.5" {
		t.Errorf("reverse zone %v, LAN %v", m, lan)
	}
	// an interface's description names a zone and stays; any other is a pseudonym, the same text the same one
	if !regexp.MustCompile(`<gateway_item>.*<descr>descr-\d+</descr>`).MatchString(out) {
		t.Errorf("a gateway's description is not replaced:\n%s", out)
	}
	if !regexp.MustCompile(`name-\d+\.name-\d+`).MatchString(out) {
		t.Errorf("a host in a domain keeps its shape (name-N.name-M):\n%s", out)
	}
	found := map[string]bool{}
	for _, v := range r.Map {
		found[strings.ToLower(v)] = true
	}
	for _, v := range []string{"fw1", "acme-widgets.com", "jdoe", "jdoe@acme-widgets.com", "janes-laptop", "jane doe"} {
		if !found[v] {
			t.Errorf("the map lacks %q: %v", v, r.Map)
		}
	}
	_, kept := scrubbed(t, export, Options{KeepDescriptions: true})
	if !strings.Contains(kept, "Uplink to Smith Telecom circuit 4471") || strings.Contains(kept, "nas.acme-widgets.com") {
		t.Errorf("KeepDescriptions keeps descriptions and nothing else")
	}
}

func addrsOf(out, el string) []netip.Addr {
	var r []netip.Addr
	for _, m := range regexp.MustCompile(`<`+el+`>([^<]+)</`+el+`>`).FindAllStringSubmatch(out, -1) {
		if a, err := netip.ParseAddr(m[1]); err == nil {
			r = append(r, a)
		}
	}
	return r
}

func TestScrub_RMIG22_AddressesKeepTheirShape(t *testing.T) {
	_, out := scrubbed(t, export, Options{})
	for _, raw := range []string{"198.51.100.", "10.77.", "203.0.113.77", "2001:db8:4400:12", "00:1b:21:aa:bb:cc", "00:1b:21:12:34:56"} {
		if strings.Contains(out, raw) {
			t.Errorf("address %q is still in the output", raw)
		}
	}
	ip := addrsOf(out, "ipaddr")
	gw := addrsOf(out, "gateway")
	if len(ip) != 3 || len(gw) != 1 {
		t.Fatalf("addresses: %v %v\n%s", ip, gw, out)
	}
	wan := netip.PrefixFrom(ip[0], 29).Masked()
	if !wan.Contains(gw[0]) || ip[0].As4()[3] != 10 || gw[0].As4()[3] != 9 {
		t.Errorf("the WAN address and its gateway keep their last octet and their /29: %v %v", ip[0], gw[0])
	}
	if !ip[1].IsPrivate() || ip[1].As4()[3] != 1 || netip.PrefixFrom(ip[1], 24).Masked() != netip.PrefixFrom(ip[2], 24).Masked() {
		t.Errorf("the LAN address and a static lease stay in one private /24: %v %v", ip[1], ip[2])
	}
	m := regexp.MustCompile(`<content>(\S+)/16 `).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no CIDR in the alias:\n%s", out)
	}
	n := netip.MustParseAddr(m[1])
	if b := n.As4(); b[2] != 0 || b[3] != 0 || !netip.PrefixFrom(n, 16).Contains(ip[1]) {
		t.Errorf("the /16 is still a network and still holds the LAN: %v, LAN %v", n, ip[1])
	}
	v6 := regexp.MustCompile(`<ipaddrv6>([^<]+)<`).FindStringSubmatch(out)
	if v6 == nil || !strings.HasSuffix(v6[1], "::1") {
		t.Errorf("a small IPv6 host part stays: %v", v6)
	}
	if !strings.Contains(out, "<spoofmac>00:1b:21:") {
		t.Errorf("a MAC address keeps its vendor prefix:\n%s", out)
	}
	_, strict := scrubbed(t, export, Options{Strict: true})
	if strings.Contains(strict, "00:1b:21:") {
		t.Error("Strict hides the vendor prefix too")
	}
}

// skeleton is the element and attribute structure of an export, with the text left out.
func skeleton(t *testing.T, data []byte) string {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(string(data)))
	var b strings.Builder
	for {
		tk, err := d.RawToken()
		if err != nil {
			break
		}
		switch e := tk.(type) {
		case xml.StartElement:
			b.WriteString("<" + e.Name.Local)
			for _, a := range e.Attr {
				b.WriteString(" " + a.Name.Local)
				if a.Name.Local == "uuid" {
					b.WriteString("=" + a.Value)
				}
			}
			b.WriteString(">")
		case xml.EndElement:
			b.WriteString("</" + e.Name.Local + ">")
		}
	}
	return b.String()
}

// TestScrub_RMIG22_ScrubbedExportsStillConvert: every test export keeps its structure, and `migrate opnsense` reads the scrubbed one with the
// same number of mapped, review and unmapped items.
func TestScrub_RMIG22_ScrubbedExportsStillConvert(t *testing.T) {
	files, _ := filepath.Glob("../opnsense/testdata/*.xml")
	if len(files) == 0 {
		t.Fatal("no test exports")
	}
	files = append(files, "") // the synthetic export above
	for _, f := range files {
		var in []byte
		if f == "" {
			in = []byte(export)
		} else {
			var err error
			if in, err = os.ReadFile(f); err != nil {
				t.Fatal(err)
			}
		}
		r, err := Scrub(in, Options{Key: key})
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if skeleton(t, in) != skeleton(t, r.XML) {
			t.Errorf("%s: the structure changed", f)
		}
		before, err1 := opnsense.Convert(in, opnsense.Options{Source: "x.xml"})
		after, err2 := opnsense.Convert(r.XML, opnsense.Options{Source: "x.xml"})
		if (err1 == nil) != (err2 == nil) {
			t.Errorf("%s: convert before %v, after %v", f, err1, err2)
			continue
		}
		if err1 != nil {
			continue
		}
		for _, l := range []opnsense.Level{opnsense.Mapped, opnsense.Review, opnsense.Unmapped} {
			if b, a := before.Report.Count(l), after.Report.Count(l); b != a {
				t.Errorf("%s: level %v: %d items before, %d after", f, l, b, a)
			}
		}
	}
}

func TestScrub_RMIG22_Refusals(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"encrypted", "---- BEGIN config.xml ----\nVersion: OPNsense 24.7\nU2FsdGVkX1\n---- END config.xml ----\n", "encrypted"},
		{"not sense", "<?xml version=\"1.0\"?><router><x>1</x></router>", "<router>"},
		{"not xml", "hostname: fw1\n", "not an"},
		{"broken", "<opnsense><system></opnsense>", "not an XML export"},
	} {
		_, err := Scrub([]byte(c.in), Options{Key: key})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error with %q", c.name, err, c.want)
		}
	}
}

// TestScrub_RMIG22_SameKeySameOutput: the mapping is keyed, so one key gives one output and another key a different one.
func TestScrub_RMIG22_SameKeySameOutput(t *testing.T) {
	_, a := scrubbed(t, export, Options{})
	_, b := scrubbed(t, export, Options{})
	_, c := scrubbed(t, export, Options{Key: []byte("another key, also thirty-two by")})
	if a != b || a == c {
		t.Error("the output follows the key")
	}
}

// R-MIG-22: the two nodes of a pair scrubbed as one keep the same pseudonym for every shared value, so the pair still lines up (field,
// 2026-12-22: two exports scrubbed one at a time had different shared addresses and domains, and could not be planned as a pair).
func TestScrub_RMIG22_APairScrubbedAsOneStaysAPair(t *testing.T) {
	raw, err := os.ReadFile("../opnsense/testdata/pair.xml")
	if err != nil {
		t.Fatal(err)
	}
	a := []byte(strings.ReplaceAll(string(raw), "lab.example", "acme-lab.net")) // a documentation domain is kept on purpose
	// node b: its own name and addresses, the same CARP addresses and domain; a host only it has comes first in its file
	b := strings.NewReplacer("fw-a", "fw-b", ">203.0.113.2<", ">203.0.113.4<", ">10.20.0.2<", ">10.20.0.3<", "<advskew>0</advskew>", "<advskew>100</advskew>",
		"<hostname>fw-b</hostname>", "<hostname>fw-b</hostname><!-- zebra.only-b.net -->").Replace(string(a))
	rs, err := ScrubSet([][]byte{a, []byte(b)}, Options{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	outA, outB := string(rs[0].XML), string(rs[1].XML)
	for _, raw := range []string{"fw-a", "fw-b", "acme-lab", "only-b", "203.0.113.3", "10.20.0.1<", "SECRET-CARP"} {
		if strings.Contains(outA, raw) || strings.Contains(outB, raw) {
			t.Errorf("%q is in a scrubbed file", raw)
		}
	}
	vips := func(out string) []string {
		var v []string
		for _, m := range regexp.MustCompile(`<mode>carp</mode><subnet>([^<]+)</subnet>`).FindAllStringSubmatch(out, -1) {
			v = append(v, m[1])
		}
		return v
	}
	if va, vb := vips(outA), vips(outB); len(va) != 2 || !slices.Equal(va, vb) {
		t.Errorf("the shared addresses differ between the nodes: %v and %v", va, vb)
	}
	dom := regexp.MustCompile(`<domain>([^<]+)</domain>`)
	if da, db := dom.FindStringSubmatch(outA), dom.FindStringSubmatch(outB); da == nil || db == nil || da[1] != db[1] {
		t.Errorf("the domain differs between the nodes: %v and %v", da, db)
	}
	inv := map[string]string{}
	for p, raw := range rs[0].Map {
		inv[raw] = p
	}
	if !maps.Equal(rs[0].Map, rs[1].Map) {
		t.Error("the files of one set have different maps")
	}
	if inv["fw-a"] == "" || inv["fw-b"] == "" || inv["fw-a"] == inv["fw-b"] {
		t.Errorf("each node's name has its own pseudonym in the map: %q %q", inv["fw-a"], inv["fw-b"])
	}
	// the map reads the plan back: the shared address and each node's own address have their originals
	for _, raw := range []string{"203.0.113.3", "10.20.0.1", "10.20.0.2", "10.20.0.3"} {
		if inv[raw] == "" {
			t.Errorf("the map lacks the address %s", raw)
		}
	}
	if p := inv["203.0.113.3"]; p != "" && !strings.Contains(outB, "<subnet>"+p+"</subnet>") {
		t.Errorf("node b does not carry the shared address as %s", p)
	}
}

// R-MIG-22: the owner's domain is replaced even where it stands whole in a field the scrub does not know (Kea's ddns_qualifying_suffix):
// such a value is never configuration vocabulary (field, 2026-12-22: the domain survived in about 90 places of both nodes' exports).
func TestScrub_RMIG22_ADomainInAnUnknownFieldIsStillReplaced(t *testing.T) {
	in := `<?xml version="1.0"?>
<opnsense>
  <system><hostname>fw-a</hostname><domain>acme-corp.lol</domain></system>
  <OPNsense><Kea><dhcp4><option_data><domain_name>acme-corp.lol</domain_name><domain_search>acme-corp.lol</domain_search></option_data>
  <ddns_qualifying_suffix>acme-corp.lol</ddns_qualifying_suffix><mode>network</mode></dhcp4></Kea></OPNsense>
</opnsense>`
	r, out := scrubbed(t, in, Options{Key: key})
	if strings.Contains(strings.ToLower(out), "acme-corp") {
		t.Errorf("the domain survived:\n%s", out)
	}
	if !strings.Contains(out, "<mode>network</mode>") {
		t.Errorf("a word of the configuration was renamed:\n%s", out)
	}
	if r.Map == nil {
		t.Error("no map")
	}
}
