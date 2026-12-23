// SPDX-License-Identifier: GPL-2.0-only

// Package scrub removes secrets, certificates and identifying details from an OPNsense or pfSense config.xml, so the export can be shared (a
// bug report, a migration question) and still be read by `dmzctl migrate opnsense` (R-MIG-22).
//
// The XML keeps its structure: every element, attribute and comment stays where it was. What changes is text:
//   - secrets and key material (passwords and their hashes, pre-shared keys, private and public keys, API keys and tokens, SNMP communities,
//     certificates, CSRs, CRLs, and any PEM block or long base64 blob wherever it is) become REDACTED;
//   - names (host names, domains, every domain-like word, user names) become name-N (name_N for a name with an underscore, which
//     is no valid host name and must stay none), e-mail addresses mail-N@example.invalid;
//   - IP and MAC addresses are mapped by internal/anon with KeepHost: prefix-preserving, the last IPv4 octet and the host bits of a CIDR
//     kept, so networks, gateways and broadcast addresses stay what they were;
//   - descriptions and notes become descr-N (the same text the same pseudonym), except an interface's, which names the zone; KeepDescriptions keeps
//     them, still with names and addresses mapped;
//   - SNMP contact and location, coordinates and the RRD graph data are REDACTED.
//
// The output is checked before it is returned: no raw secret (eight characters or more), e-mail address, name, IP or MAC address the scrub
// replaced may be left anywhere in it, or Scrub fails and returns nothing.
package scrub

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/anon"
)

// Redacted replaces a secret or a detail that has no useful pseudonym.
const Redacted = "REDACTED"

// Options say how to scrub.
type Options struct {
	Key              []byte // 32 random bytes; the mapping cannot be reversed without it
	Strict           bool   // MAC addresses lose their vendor prefix too
	KeepDescriptions bool   // descriptions keep their text (names and addresses in it are still mapped)
}

// Result is the scrubbed export and what was done.
type Result struct {
	XML []byte
	// counts of values replaced
	Secrets, Certificates, Details, Descriptions, Emails int
	Names                                                int               // distinct names registered
	Map                                                  map[string]string // pseudonym -> original: names, e-mail addresses, descriptions (never a secret)
}

// ErrEncrypted is returned for an encrypted backup, which holds nothing to scrub until it is decrypted.
var ErrEncrypted = errors.New("this is an encrypted backup: export it again without encryption (OPNsense: System > Configuration > Backups; pfSense: Diagnostics > Backup & Restore)")

// ---- what is what

// secretExact and secretParts name the elements whose text is a secret or key material (lower case).
var secretExact = map[string]bool{
	"prv": true, "crt": true, "csr": true, "cert": true, "certificate": true, "key": true, "pubkey": true, "publickey": true, "privatekey": true,
	"tls": true, "pass": true, "otp_seed": true, "authorizedkeys": true, "presharedkey": true, "sharedkey": true, "rrddata": true,
}
var secretParts = []string{"password", "passwd", "passphrase", "secret", "psk", "pre-shared", "privkey", "private_key", "apikey", "api_key",
	"token", "bindpw", "community", "shared_key", "static_key", "tlsauth", "auth_key", "authkey", "-hash", "_hash"}

// certNames are the secret elements counted as certificates.
var certNames = map[string]bool{"prv": true, "crt": true, "csr": true, "cert": true, "certificate": true}

// detailNames are free-text details with no useful pseudonym.
var detailNames = map[string]bool{"contact": true, "syscontact": true, "syslocation": true, "location": true, "latitude": true, "longitude": true}

// freeText are descriptions and notes: written by a person, about anything.
var freeText = map[string]bool{"descr": true, "description": true, "notes": true, "note": true, "comment": true, "comments": true}

// nameNames carry a host or domain name (and so does every field whose name says domain or hostname: ddnsdomain, domain_search); userNames
// a user or login name.
var nameNames = map[string]bool{"hostname": true, "domain": true, "host": true, "fqdn": true, "domainname": true, "dnsdomain": true,
	"searchdomain": true, "commonname": true, "cn": true}

func isNameField(local string) bool {
	return nameNames[local] || strings.Contains(local, "domain") || strings.Contains(local, "hostname")
}

var userNames = map[string]bool{"username": true, "user": true, "login": true, "authname": true}

// listNames hold lists of hosts and addresses, or a URL: a name in them is a name, not vocabulary.
var listNames = map[string]bool{"content": true, "address": true, "server": true, "servers": true, "target": true, "url": true, "remote": true,
	"members": true, "timeservers": true, "network": true, "source_net": true, "destination_net": true, "dnsserver": true, "gateway": true, "monitor": true, "aliases": true, "alias": true, "altnames": true}

// notNames are words that are configuration vocabulary, never registered as names (a host called "lan" would otherwise rename the zone).
var notNames = map[string]bool{"root": true, "admin": true, "nobody": true, "localhost": true, "wan": true, "lan": true, "any": true, "self": true,
	"pass": true, "block": true, "reject": true, "inet": true, "inet6": true, "tcp": true, "udp": true, "icmp": true, "none": true, "default": true,
	"local": true, "localdomain": true, "home.arpa": true, "example.com": true, "example.net": true, "example.org": true}

// publicSuffixes end domain-like words that name public services, not the site: they stay.
var publicSuffixes = []string{"ntp.org", "opnsense.org", "pfsense.org", "netgate.com", "quad9.net", "cloudflare-dns.com", "cloudflare.com",
	"google.com", "dns.google", "letsencrypt.org", "freebsd.org", "arpa", "invalid", "example", "test", "localhost", "example.com", "example.net",
	"example.org"}

// fileExts are "top-level domains" that are file names (config.xml, pf.conf).
var fileExts = map[string]bool{"xml": true, "conf": true, "txt": true, "php": true, "sh": true, "py": true, "json": true, "yml": true, "yaml": true,
	"log": true, "pem": true, "crt": true, "key": true, "inc": true, "html": true, "htm": true, "js": true, "css": true, "gz": true, "tgz": true,
	"zip": true, "db": true, "cfg": true, "ini": true, "csv": true, "so": true, "md": true}

var (
	emailRE   = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+`)
	domainRE  = regexp.MustCompile(`(?i)\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.[a-z][a-z0-9-]*[a-z]\b`)
	labelRE   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	uuidRE    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`) // a reference to another item, not a name
	base64RE  = regexp.MustCompile(`^[A-Za-z0-9+/]{64,}={0,2}$`)
	pemMarker = "-----BEGIN"
)

// refNames are secret elements that pfSense also uses for a short reference id (<cert>5f3a...</cert> in an OpenVPN server): only a long
// value is key material there.
var refNames = map[string]bool{"cert": true, "certificate": true}

func isSecretValue(local, parent, v string) bool {
	if refNames[local] && len(v) < 40 && !looksSecret(v) {
		return false
	}
	return isSecretName(local, parent) || looksSecret(v)
}

func isSecretName(local, parent string) bool {
	if secretExact[local] || (local == "text" && parent == "crl") {
		return true
	}
	for _, p := range secretParts {
		if strings.Contains(local, p) {
			return true
		}
	}
	return false
}

// looksSecret is key material by its shape, wherever it is.
func looksSecret(v string) bool {
	if strings.Contains(v, pemMarker) {
		return true
	}
	compact := strings.Join(strings.Fields(v), "")
	return base64RE.MatchString(compact)
}

// ---- the token stream

type tok struct {
	t    xml.Token
	path []string // lower-case local names from the root to the element the token is in
}

func readTokens(data []byte) ([]tok, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = true
	var out []tok
	var path []string
	for {
		t, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("not an XML export: %v", err)
		}
		t = xml.CopyToken(t)
		switch e := t.(type) {
		case xml.StartElement:
			path = append(path, strings.ToLower(e.Name.Local))
			out = append(out, tok{t, append([]string(nil), path...)})
		case xml.EndElement:
			out = append(out, tok{t, append([]string(nil), path...)})
			if len(path) > 0 {
				path = path[:len(path)-1]
			}
		default:
			out = append(out, tok{t, append([]string(nil), path...)})
		}
	}
	if len(path) != 0 {
		return nil, errors.New("not an XML export: an element is not closed")
	}
	return out, nil
}

func last(p []string, i int) string {
	if len(p) > i {
		return p[len(p)-1-i]
	}
	return ""
}

// ---- the scrub

type scrubber struct {
	opt     Options
	a       *anon.Anonymizer
	res     *Result
	secrets map[string]bool // raw secret values (for the leak check)
	emails  map[string]string
	descrs  map[string]string
	chunks  []chunk // every text written, by where it is, for the leak check
}

type chunk struct{ where, text string }

func (s *scrubber) chunk(path []string, text string) {
	if strings.TrimSpace(text) != "" {
		s.chunks = append(s.chunks, chunk{strings.Join(path, "/"), text})
	}
}

// Scrub returns the export with secrets, certificates and identifying details removed (R-MIG-22).
func Scrub(data []byte, opt Options) (*Result, error) {
	rs, err := ScrubSet([][]byte{data}, opt)
	if err != nil {
		return nil, err
	}
	return rs[0], nil
}

// ScrubSet scrubs several exports as one (R-MIG-22): one key and one table of names, e-mail addresses and descriptions, so the same address,
// name or description has the same pseudonym in every file (the two nodes of a pair stay a pair). Every name and secret of every file is
// registered before any file is rewritten, and each file's output is checked for every file's raw values. Each Result's Map holds the
// pseudonyms of the whole set, the addresses included.
func ScrubSet(files [][]byte, opt Options) ([]*Result, error) {
	sets := make([][]tok, len(files))
	for i, data := range files {
		toks, err := readExport(data)
		if err != nil {
			if len(files) > 1 {
				return nil, fmt.Errorf("file %d: %w", i+1, err)
			}
			return nil, err
		}
		sets[i] = toks
	}
	a := anon.New(opt.Key, opt.Strict)
	a.KeepHost()
	s := &scrubber{opt: opt, a: a, secrets: map[string]bool{}, emails: map[string]string{}, descrs: map[string]string{}}

	// pass 1: register every name before any text is rewritten, so a name seen late is replaced early too
	// vocabulary: the interface keys (wan, lan, opt1) and every whole value of a field that is not a name, a list of hosts or free text
	// (<type>network</type>, <interface>lan</interface>): a host called so is not renamed, or the references to the word would be too
	vocab := map[string]bool{}
	for _, toks := range sets {
		for _, t := range toks {
			if _, ok := t.t.(xml.StartElement); ok && len(t.path) == 3 && t.path[1] == "interfaces" {
				vocab[t.path[2]] = true
			}
			if cd, ok := t.t.(xml.CharData); ok {
				local := last(t.path, 0)
				v := strings.ToLower(strings.TrimSpace(string(cd)))
				if v != "" && !isNameField(local) && !userNames[local] && !freeText[local] && !listNames[local] && local != "name" && !isSecretName(local, last(t.path, 1)) &&
					!privateDomain(v) {
					vocab[v] = true
				}
			}
		}
	}
	var names []string
	for _, toks := range sets {
		names = append(names, s.namesAndSecrets(toks)...)
	}
	for _, n := range names {
		s.addName(n, vocab)
	}

	// pass 2: rewrite each file
	all := map[string]string{}
	var out []*Result
	for _, toks := range sets {
		s.res, s.chunks = &Result{Map: map[string]string{}}, nil
		s.res.XML = s.rewrite(toks)
		if err := s.leakCheck(); err != nil {
			return nil, err
		}
		for p, raw := range s.res.Map {
			all[p] = raw
		}
		out = append(out, s.res)
	}
	for p, raw := range a.Names() {
		all[p] = raw
	}
	for p, raw := range a.Addresses() {
		all[p] = raw
	}
	for _, r := range out {
		r.Names = len(a.Names())
		r.Map = all
	}
	return out, nil
}

// readExport reads an export's tokens and refuses what is not a readable OPNsense or pfSense export.
func readExport(data []byte) ([]tok, error) {
	if bytes.Contains(data, []byte("---- BEGIN config.xml ----")) {
		return nil, ErrEncrypted
	}
	toks, err := readTokens(data)
	if err != nil {
		return nil, err
	}
	if len(toks) == 0 {
		return nil, errors.New("not an XML export: empty")
	}
	root := ""
	for _, t := range toks {
		if se, ok := t.t.(xml.StartElement); ok {
			root = strings.ToLower(se.Name.Local)
			break
		}
	}
	if root != "opnsense" && root != "pfsense" {
		return nil, fmt.Errorf("not an OPNsense or pfSense export: the root element is <%s>, not <opnsense> or <pfsense>", root)
	}
	return toks, nil
}

// namesAndSecrets registers the secrets of one file (for the leak check and for text elsewhere) and returns its names.
func (s *scrubber) namesAndSecrets(toks []tok) []string {
	var names []string
	for _, t := range toks {
		cd, ok := t.t.(xml.CharData)
		if !ok {
			continue
		}
		v := strings.TrimSpace(string(cd))
		local, parent := last(t.path, 0), last(t.path, 1)
		if v == "" {
			continue
		}
		if isSecretValue(local, parent, v) {
			if len(v) >= 8 && v != Redacted { // a secret used again elsewhere (a password in a description) is redacted there too; an export redacted before holds the word itself
				s.secrets[v] = true
			}
			continue
		}
		if isNameField(local) || userNames[local] || (local == "name" && parent == "user") {
			names = append(names, strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })...)
		}
		for _, m := range domainRE.FindAllString(emailRE.ReplaceAllString(v, " "), -1) {
			// the registered domain is one name and each label before it another, so a host in a domain keeps its shape (name-5.name-2)
			d := registrable(m)
			names = append(names, d)
			if host := strings.TrimSuffix(strings.TrimSuffix(m, d), "."); host != "" && !isPublic(strings.ToLower(m)) {
				names = append(names, strings.Split(host, ".")...)
			}
		}
	}
	return names
}

// rewrite is pass 2 for one file.
func (s *scrubber) rewrite(toks []tok) []byte {
	var out bytes.Buffer
	for _, t := range toks {
		switch e := t.t.(type) {
		case xml.StartElement:
			out.WriteByte('<')
			out.WriteString(qname(e.Name))
			for _, at := range e.Attr {
				v := at.Value
				if l := strings.ToLower(at.Name.Local); l != "uuid" && l != "version" {
					v = s.text(v)
				}
				s.chunk(append(t.path[:len(t.path):len(t.path)], "@"+strings.ToLower(at.Name.Local)), v)
				fmt.Fprintf(&out, ` %s="%s"`, qname(at.Name), escAttr(v))
			}
			out.WriteByte('>')
		case xml.EndElement:
			out.WriteString("</" + qname(e.Name) + ">")
		case xml.CharData:
			v := s.charData(string(e), t.path)
			s.chunk(t.path, v)
			out.WriteString(escText(v))
		case xml.Comment:
			c := string(e)
			if looksSecret(c) {
				c = " " + Redacted + " "
			} else {
				c = strings.ReplaceAll(s.text(c), "--", "- -")
			}
			s.chunk(append(t.path[:len(t.path):len(t.path)], "<!-- -->"), c)
			out.WriteString("<!--" + c + "-->")
		case xml.ProcInst:
			s.chunk(append(t.path[:len(t.path):len(t.path)], "<?"+e.Target+"?>"), string(e.Inst))
			out.WriteString("<?" + e.Target)
			if len(e.Inst) > 0 {
				out.WriteString(" " + string(e.Inst))
			}
			out.WriteString("?>")
		case xml.Directive:
			s.chunk(append(t.path[:len(t.path):len(t.path)], "<!>"), string(e))
			out.WriteString("<!" + string(e) + ">")
		}
	}
	return out.Bytes()
}

func (s *scrubber) addName(n string, vocab map[string]bool) {
	n = strings.Trim(strings.TrimSpace(n), ".")
	l := strings.ToLower(n)
	if len(l) < 3 || !labelRE.MatchString(n) || uuidRE.MatchString(l) || notNames[l] || vocab[l] || allDigits(l) || isPublic(l) {
		return
	}
	if _, err := netip.ParseAddr(n); err == nil {
		return
	}
	if strings.Contains(l, ".") {
		if fileExts[l[strings.LastIndexByte(l, '.')+1:]] {
			return
		}
	}
	// the pseudonym keeps what makes a name invalid, so `migrate opnsense` still reports the same thing about it: an underscore stays one
	p := fmt.Sprintf("name-%d", s.a.NameCount()+1)
	if strings.Contains(n, "_") {
		p = strings.ReplaceAll(p, "-", "_")
	}
	s.a.AddNameAs(n, p)
}

// charData rewrites the text of one element.
func (s *scrubber) charData(raw string, path []string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return raw
	}
	local, parent := last(path, 0), last(path, 1)
	keep := func(nv string) string { // keep the surrounding white space of the original
		i := strings.Index(raw, v)
		return raw[:i] + nv + raw[i+len(v):]
	}
	switch {
	case isSecretValue(local, parent, v):
		if certNames[local] || (local == "text" && parent == "crl") || strings.Contains(v, pemMarker) {
			s.res.Certificates++
		} else {
			s.res.Secrets++
		}
		return keep(Redacted)
	case detailNames[local]:
		s.res.Details++
		return keep(Redacted)
	case freeText[local] && !s.opt.KeepDescriptions && !(len(path) == 4 && path[1] == "interfaces"):
		p, ok := s.descrs[v]
		if !ok {
			p = fmt.Sprintf("descr-%d", len(s.descrs)+1)
			s.descrs[v] = p
			s.res.Map[p] = s.unsecret(v) // the map is for the owner, but it holds no secret either

		}
		s.res.Descriptions++
		return keep(p)
	}
	return keep(s.text(v))
}

var arpaRE = regexp.MustCompile(`(?i)\b((?:\d{1,3}\.){1,4})in-addr\.arpa\b`)

// reverseZones maps the network written in an IPv4 reverse zone (1.10.10.in-addr.arpa is 10.10.1.0/24) like any other network.
func (s *scrubber) reverseZones(v string) string {
	return arpaRE.ReplaceAllStringFunc(v, func(m string) string {
		lab := strings.Split(strings.TrimSuffix(arpaRE.FindStringSubmatch(m)[1], "."), ".")
		oct := make([]string, 4)
		for i := range oct {
			oct[i] = "0"
		}
		for i, o := range lab {
			oct[len(lab)-1-i] = o
		}
		ip, err := netip.ParseAddr(strings.Join(oct, "."))
		if err != nil {
			return m
		}
		mp, err := netip.ParsePrefix(s.a.Text(fmt.Sprintf("%s/%d", ip, 8*len(lab))))
		if err != nil {
			return m
		}
		b := mp.Addr().As4()
		out := make([]string, len(lab))
		for i := range lab {
			out[len(lab)-1-i] = fmt.Sprint(b[i])
		}
		return strings.Join(out, ".") + "." + m[len(m)-len("in-addr.arpa"):]
	})
}

// unsecret replaces every known secret in v.
func (s *scrubber) unsecret(v string) string {
	for sec := range s.secrets {
		v = strings.ReplaceAll(v, sec, Redacted)
	}
	return v
}

// text maps e-mail addresses, names and addresses in free text, and redacts a secret found in it.
func (s *scrubber) text(v string) string {
	for sec := range s.secrets {
		if strings.Contains(v, sec) {
			v = strings.ReplaceAll(v, sec, Redacted)
			s.res.Secrets++
		}
	}
	v = emailRE.ReplaceAllStringFunc(v, func(m string) string {
		k := strings.ToLower(m)
		p, ok := s.emails[k]
		if !ok {
			p = fmt.Sprintf("mail-%d@example.invalid", len(s.emails)+1)
			s.emails[k] = p
			s.res.Map[p] = m
		}
		s.res.Emails++
		return p
	})
	return s.a.Text(s.reverseZones(v))
}

func (s *scrubber) leakCheck() error {
	found := map[string]bool{}
	check := func(where, text string) {
		low := strings.ToLower(text)
		for v := range s.secrets {
			if strings.Contains(text, v) {
				found["a secret in "+where] = true
				break
			}
		}
		for e := range s.emails {
			if strings.Contains(low, e) {
				found["an e-mail address in "+where] = true
				break
			}
		}
		for _, k := range s.a.Leaks(text) {
			found["a raw "+k+" in "+where] = true
		}
	}
	// every text the output holds is a chunk (values, attributes, comments, processing instructions, directives); element names are the
	// export's own vocabulary, and a secret that is a common word ("password") would match them
	for _, c := range s.chunks {
		check(c.where, c.text)
	}
	if len(found) > 0 {
		var kinds []string
		for k := range found {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		if len(kinds) > 8 {
			kinds = append(kinds[:8], fmt.Sprintf("%d more", len(kinds)-8))
		}
		return fmt.Errorf("not written: the scrub left raw values in the output (%s); this is a defect, report it with these element names, without the file", strings.Join(kinds, "; "))
	}
	return nil
}

// registrable is the part of a domain an owner registers: the last two labels, three under a two-letter country code with a generic second
// level (example.co.uk).
func registrable(d string) string {
	l := strings.Split(d, ".")
	if len(l) <= 2 {
		return d
	}
	n := 2
	if len(l[len(l)-1]) == 2 {
		switch strings.ToLower(l[len(l)-2]) {
		case "co", "com", "net", "org", "gov", "ac", "edu", "ne", "or", "go":
			n = 3
		}
	}
	return strings.Join(l[len(l)-n:], ".")
}

// privateDomain is a whole value that is a domain name of the owner's (dotted, not a public or documentation one, not a file name): never
// vocabulary, wherever it stands. A field the scrub does not know (Kea's ddns_qualifying_suffix) once made the export's own domain a word of the
// configuration, so it was renamed nowhere and the leak check, which looks for registered names, did not see it (field, 2026-12-22).
func privateDomain(v string) bool {
	l := strings.ToLower(strings.Trim(v, "."))
	if !strings.Contains(l, ".") || domainRE.FindString(l) != l || isPublic(l) || notNames[l] {
		return false
	}
	if _, err := netip.ParseAddr(l); err == nil {
		return false
	}
	return !fileExts[l[strings.LastIndexByte(l, '.')+1:]]
}

func isPublic(l string) bool {
	for _, p := range publicSuffixes {
		if l == p || strings.HasSuffix(l, "."+p) {
			return true
		}
	}
	return false
}

func allDigits(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' && r != '-' {
			return false
		}
	}
	return true
}

func qname(n xml.Name) string {
	if n.Space != "" {
		return n.Space + ":" + n.Local
	}
	return n.Local
}

var textEsc = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
var attrEsc = strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;")

func escText(s string) string { return textEsc.Replace(s) }
func escAttr(s string) string { return attrEsc.Replace(s) }
