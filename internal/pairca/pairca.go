// SPDX-License-Identifier: GPL-2.0-only

// Package pairca is the pair CA of an HA pair (Q-SEC-6 option B; R-API-18 to R-API-21): one ECDSA P-256 certificate authority per pair, made on the
// primary and carried to the secondary as a common secret (R-SEC-47), that signs each node's own API certificate. Each node keeps its own API key; its
// certificate names the node's own addresses, the shared addresses, its overlay addresses and its host name, so Prometheus, dmz-mcp and the peer sync
// trust one CA file for every node and the VIP. A node without the CA (a standalone node) keeps its self-signed certificate (R-API-3).
package pairca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// Files and lifetimes (R-API-18, R-API-19).
const (
	// CAKeyFile and CACertFile are the pair CA, in the HA key directory (R-SEC-41: /etc/dmz/ha, 0750 root:systemd-network; the key 0600 root, the
	// certificate 0644: it is public, but the directory keeps it from users other than root and networkd).
	CAKeyFile  = secretfiles.DirHA + "/api-ca.key"
	CACertFile = secretfiles.DirHA + "/api-ca.crt"
	// CAValidity is the CA's lifetime; NodeValidity a node certificate's. A node certificate is renewed when less than RenewBefore is left, and
	// AL-API-1 is raised when less than WarnBefore is left (the renewal has failed for two weeks).
	CAValidity   = 10 * 365 * 24 * time.Hour
	NodeValidity = 397 * 24 * time.Hour
	RenewBefore  = 30 * 24 * time.Hour
	WarnBefore   = 14 * 24 * time.Hour
)

// CA is a loaded pair CA.
type CA struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
	KeyPEM  []byte
}

// New makes a CA named after the pair (the common name is "dmzd pair CA <name>").
func New(name string, now time.Time) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "dmzd pair CA " + name, Organization: []string{"dmzd"}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(CAValidity),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return Parse(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
}

// Parse reads a CA from its PEM certificate and key; the key must belong to the certificate and the certificate must be a CA.
func Parse(certPEM, keyPEM []byte) (*CA, error) {
	cert, err := parseCert(certPEM)
	if err != nil {
		return nil, fmt.Errorf("the pair CA certificate: %v", err)
	}
	if !cert.IsCA {
		return nil, errors.New("the pair CA certificate is not a CA")
	}
	key, err := parseKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("the pair CA key: %v", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the pair CA key does not belong to its certificate")
	}
	return &CA{Cert: cert, Key: key, CertPEM: bytes.TrimSpace(certPEM), KeyPEM: bytes.TrimSpace(keyPEM)}, nil
}

// Exists reports whether this node has a pair CA (both files) under root.
func Exists(root string) bool {
	_, e1 := os.Stat(filepath.Join(root, CACertFile))
	_, e2 := os.Stat(filepath.Join(root, CAKeyFile))
	return e1 == nil && e2 == nil
}

// Load reads the pair CA under root. Without one the error is os.ErrNotExist (errors.Is).
func Load(root string) (*CA, error) {
	c, err := os.ReadFile(filepath.Join(root, CACertFile))
	if err != nil {
		return nil, err
	}
	k, err := os.ReadFile(filepath.Join(root, CAKeyFile))
	if err != nil {
		return nil, err
	}
	return Parse(c, k)
}

// LoadPool is the CA certificate alone as a pool (what a verifier needs; the key is not read). nil without one.
func LoadPool(root string) *x509.CertPool {
	b, err := os.ReadFile(filepath.Join(root, CACertFile))
	if err != nil {
		return nil
	}
	cert, err := parseCert(b)
	if err != nil || !cert.IsCA {
		return nil
	}
	p := x509.NewCertPool()
	p.AddCert(cert)
	return p
}

// Save writes the CA under root: the directory as R-SEC-41 makes it, the key 0600 and the certificate 0644, each atomically.
func Save(root string, ca *CA) error {
	dir := filepath.Join(root, secretfiles.DirHA)
	if err := secretfiles.PrepareDir(dir); err != nil {
		return err
	}
	if err := atomicWrite(filepath.Join(root, CAKeyFile), append(append([]byte{}, ca.KeyPEM...), '\n'), 0o600); err != nil {
		return err
	}
	return atomicWrite(filepath.Join(root, CACertFile), append(append([]byte{}, ca.CertPEM...), '\n'), 0o644)
}

// Ensure loads the pair CA under root, or makes and saves one named name when there is none (created is then true). A CA whose files are there but
// unreadable is an error, never replaced.
func Ensure(root, name string, now time.Time) (ca *CA, created bool, err error) {
	ca, err = Load(root)
	if err == nil {
		return ca, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) || fileExists(filepath.Join(root, CACertFile)) || fileExists(filepath.Join(root, CAKeyFile)) {
		return nil, false, fmt.Errorf("the pair CA in %s is not usable (%v): it is not replaced; remove both files to make a new one", CACertFile, err)
	}
	if ca, err = New(name, now); err != nil {
		return nil, false, err
	}
	if err := Save(root, ca); err != nil {
		return nil, false, err
	}
	return ca, true, nil
}

// Fingerprint is the SHA-256 of the CA certificate (DER), lower-case hex: how an operator compares the CA of two nodes.
func (ca *CA) Fingerprint() string { return FingerprintOf(ca.Cert) }

// FingerprintOf is the SHA-256 of a certificate (DER), lower-case hex.
func FingerprintOf(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return hex.EncodeToString(s[:])
}

// Pool is the CA as a verifier's root pool.
func (ca *CA) Pool() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(ca.Cert); return p }

// Names are the subject alternative names of a node certificate.
type Names struct {
	IPs []netip.Addr
	DNS []string
}

// NodeNames are the names a node's API certificate carries (R-API-19): its host name and "dmzd"; its own LAN addresses (each zone's address, its
// secondaries and its IPv6 address), the shared ones (the LAN VIPs, the further zones' VIPs, the IPv6 gateway VIP), its address on the HA link, the
// address of api.listen and its overlay addresses (R-OVL-7). WAN-side addresses are never named (the API is never on the WAN, R-API-8).
func NodeNames(m *model.Model) Names {
	var n Names
	if m == nil {
		return n
	}
	if m.Hostname != "" {
		n.DNS = append(n.DNS, m.Hostname)
	}
	n.DNS = append(n.DNS, "dmzd")
	add := func(a netip.Addr) {
		if a.IsValid() {
			n.IPs = append(n.IPs, a.Unmap())
		}
	}
	for _, l := range m.Lans {
		if l.Addr != nil {
			add(l.Addr.Addr)
		}
		for _, s := range l.Secondary {
			add(s.Addr)
		}
		if l.Vip != nil {
			add(l.Vip.Addr)
		}
		if l.IPv6 != nil {
			add(l.IPv6.Addr.Addr)
			if l.IPv6.Vip != nil {
				add(l.IPv6.Vip.Addr)
			}
		}
	}
	if h := m.Ha; h != nil {
		add(h.VipLan.Addr)
		for _, v := range h.VipSecondary {
			add(v.Addr)
		}
		for _, vs := range h.VipZones {
			for _, v := range vs {
				add(v.Addr)
			}
		}
		if h.Link.Addr != nil {
			add(h.Link.Addr.Addr)
		}
	}
	if m.API != nil && m.API.Listen != "" {
		if ap, err := netip.ParseAddrPort(m.API.Listen); err == nil {
			add(ap.Addr())
		}
	}
	if m.Admin != nil {
		for _, p := range m.Admin.Paths {
			add(p.Self)
		}
	}
	return n.norm()
}

// With adds addresses (the overlay addresses a node is about to get, R-CLI-84) to the names.
func (n Names) With(ips ...netip.Addr) Names {
	out := Names{IPs: append(append([]netip.Addr{}, n.IPs...), ips...), DNS: append([]string{}, n.DNS...)}
	return out.norm()
}

// norm sorts and removes duplicates, so two equal sets compare equal.
func (n Names) norm() Names {
	seenIP := map[netip.Addr]bool{}
	var ips []netip.Addr
	for _, a := range n.IPs {
		a = a.Unmap()
		if a.IsValid() && !seenIP[a] {
			seenIP[a] = true
			ips = append(ips, a)
		}
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Less(ips[j]) })
	seen := map[string]bool{}
	var dns []string
	for _, d := range n.DNS {
		if d != "" && !seen[d] {
			seen[d] = true
			dns = append(dns, d)
		}
	}
	sort.Strings(dns)
	return Names{IPs: ips, DNS: dns}
}

// Issue signs a node certificate for pub with the names (R-API-19): server authentication, NodeValidity, the CommonName the first DNS name.
func (ca *CA) Issue(pub *ecdsa.PublicKey, names Names, now time.Time) ([]byte, error) {
	names = names.norm()
	cn := "dmzd"
	for _, d := range names.DNS {
		if d != "dmzd" {
			cn = d
			break
		}
	}
	notAfter := now.Add(NodeValidity)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	tpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: cn, Organization: []string{"dmzd"}},
		NotBefore: now.Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: names.DNS,
	}
	for _, a := range names.IPs {
		tpl.IPAddresses = append(tpl.IPAddresses, net.IP(a.AsSlice()))
	}
	return x509.CreateCertificate(rand.Reader, tpl, ca.Cert, pub, ca.Key)
}

// Check is why the node certificate certPEM must be issued again (R-API-20): "" when it is signed by ca, valid for more than RenewBefore and names at
// least every name of want (more is fine: an address a rollback took away does not churn the certificate).
func Check(certPEM []byte, ca *CA, want Names, now time.Time) string {
	cert, err := parseCert(certPEM)
	if err != nil {
		return "no usable certificate"
	}
	if err := cert.CheckSignatureFrom(ca.Cert); err != nil {
		return "not signed by the pair CA"
	}
	if left := cert.NotAfter.Sub(now); left < RenewBefore {
		return fmt.Sprintf("expires in %s", left.Round(time.Hour))
	}
	if now.Before(cert.NotBefore) {
		return "not valid yet"
	}
	have := map[string]bool{}
	for _, ip := range cert.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			have[a.Unmap().String()] = true
		}
	}
	for _, d := range cert.DNSNames {
		have[d] = true
	}
	var missing []string
	for _, a := range want.IPs {
		if !have[a.String()] {
			missing = append(missing, a.String())
		}
	}
	for _, d := range want.DNS {
		if !have[d] {
			missing = append(missing, d)
		}
	}
	if len(missing) > 0 {
		return "does not name " + strings.Join(missing, ", ")
	}
	return ""
}

// EnsureNodeCert keeps the node certificate at certFile (its key at keyFile, both real paths) signed by ca for want (R-API-20). The node's key is
// kept; a node without one gets a new ECDSA P-256 key (0600). The certificate is written atomically (0644) only when Check gives a reason, which is
// returned; "" means it was right already.
func EnsureNodeCert(certFile, keyFile string, ca *CA, want Names, now time.Time) (string, error) {
	cur, _ := os.ReadFile(certFile)
	why := Check(cur, ca, want, now)
	key, kerr := readKey(keyFile)
	if why == "" && kerr == nil {
		if cert, err := parseCert(cur); err == nil {
			if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); ok && pub.Equal(&key.PublicKey) {
				return "", nil
			}
		}
		why = "its key is not the node's key"
	}
	if kerr != nil {
		if fileExists(keyFile) {
			return "", fmt.Errorf("the API key %s is not usable (%v): it is not replaced", keyFile, kerr)
		}
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", err
		}
		kb, _ := x509.MarshalECPrivateKey(k)
		if err := atomicWrite(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
			return "", err
		}
		key, why = k, "no key"
	}
	if why == "" {
		why = "renewed"
	}
	der, err := ca.Issue(&key.PublicKey, want, now)
	if err != nil {
		return "", err
	}
	if err := atomicWrite(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", err
	}
	return why, nil
}

// VerifyPeer is the check of a peer's API certificate (R-API-21, the peer-sync contract): accepted when it chains to the pair CA (pool) and names
// host, the address the caller dialled; else when its SHA-256 is the pin (a node of the previous build, or a pair without a CA, keeps working through
// the upgrade window, R-HA-31). Anything else is refused with both reasons.
func VerifyPeer(raw [][]byte, pin string, pool *x509.CertPool, host string, now time.Time) error {
	if len(raw) == 0 {
		return errors.New("the peer sent no certificate")
	}
	var caErr error
	if pool != nil {
		leaf, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return fmt.Errorf("the peer's certificate cannot be read: %v", err)
		}
		inter := x509.NewCertPool()
		for _, r := range raw[1:] {
			if c, err := x509.ParseCertificate(r); err == nil {
				inter.AddCert(c)
			}
		}
		if _, caErr = leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, DNSName: host, CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); caErr == nil {
			return nil
		}
	}
	sum := sha256.Sum256(raw[0])
	if pin != "" && hex.EncodeToString(sum[:]) == strings.ToLower(pin) {
		return nil
	}
	if caErr != nil {
		return fmt.Errorf("the peer's certificate (sha256 %x) is not accepted: not by the pair CA (%v), and it is not the pinned one", sum, caErr)
	}
	return fmt.Errorf("the peer's certificate (sha256 %x) is not the pinned one", sum)
}

// Info describes the node certificate at certFile for a status line and the doctor: whether it is signed by ca (nil: no CA), and its expiry.
type Info struct {
	ByCA     bool
	NotAfter time.Time
	SHA256   string
	Names    Names
}

// Describe reads the certificate at certFile.
func Describe(certFile string, ca *x509.Certificate) (*Info, error) {
	b, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	cert, err := parseCert(b)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(cert.Raw)
	in := &Info{NotAfter: cert.NotAfter, SHA256: hex.EncodeToString(sum[:]), Names: Names{DNS: cert.DNSNames}}
	for _, ip := range cert.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			in.Names.IPs = append(in.Names.IPs, a.Unmap())
		}
	}
	in.Names = in.Names.norm()
	if ca != nil && cert.CheckSignatureFrom(ca) == nil {
		in.ByCA = true
	}
	return in, nil
}

// LoadCert reads the CA certificate alone (public; no key), nil without one.
func LoadCert(root string) *x509.Certificate {
	b, err := os.ReadFile(filepath.Join(root, CACertFile))
	if err != nil {
		return nil
	}
	c, err := parseCert(b)
	if err != nil {
		return nil
	}
	return c
}

func parseCert(b []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM certificate")
	}
	return x509.ParseCertificate(blk.Bytes)
}

func parseKey(b []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM key")
	}
	if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an ECDSA key")
	}
	return ek, nil
}

func readKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseKey(b)
}

func serial() *big.Int {
	s, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return s
}

func fileExists(p string) bool { _, err := os.Lstat(p); return err == nil }

// atomicWrite writes data to path through a temporary file in the same directory (mode set before the rename); a symlink at path is replaced, never
// followed.
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
