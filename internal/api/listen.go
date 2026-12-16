// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/webauth"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// CheckListenAddr refuses an address the API must not bind (R-API-3: the network listener is off by default, binds the management or overlay address
// only and is never on the WAN): a wildcard address would answer on every interface, the WAN included.
func CheckListenAddr(addr string) (net.IP, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("listen address %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("listen address %q: give the management or overlay IP address, not a name", addr)
	}
	if ip.IsUnspecified() {
		return nil, fmt.Errorf("listen address %q: a wildcard address would answer on the WAN; give one interface address", addr)
	}
	return ip, nil
}

// WanSideAddrs are the addresses of the model that sit on the WAN side: the WAN's own (primary, secondaries, the IPv6 address), the HA WAN VIP and the
// shared WAN's underlay address. A WAN that takes its address by DHCP has none here (R-API-8).
func WanSideAddrs(m *model.Model) []netip.Addr {
	var out []netip.Addr
	out = append(out, m.WanAddresses()...)
	if m.Wan != nil && m.Wan.IPv6 != nil && m.Wan.IPv6.Addr != nil {
		out = append(out, m.Wan.IPv6.Addr.Addr)
	}
	if m.Ha != nil {
		if m.Ha.VipWan != nil {
			out = append(out, m.Ha.VipWan.Addr)
		}
		if m.Ha.Shared != nil && m.Ha.Shared.UnderlayAddr != nil {
			out = append(out, m.Ha.Shared.UnderlayAddr.Addr)
		}
	}
	return out
}

// CheckListenNotWAN refuses a listen address that is a WAN-side address of the configuration (R-API-8, Q-API-1: "refuse wan address, allow other ports"). The
// port is not checked: any port may be given, though the `api` service of the firewall opens tcp 8443 only.
func CheckListenNotWAN(ip net.IP, wan []netip.Addr) error {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return nil
	}
	a = a.Unmap()
	for _, w := range wan {
		if w.Unmap() == a {
			return fmt.Errorf("listen address %s is a WAN address; the API listens on a LAN, management or overlay address only (R-API-8)", a)
		}
	}
	return nil
}

// EnsureCert returns a TLS certificate for ip: the one at certPath/keyPath, or a new self-signed ECDSA P-256 certificate written there (mode 0600 for the key).
// R-WEB-11, R-API-3
func EnsureCert(certPath, keyPath string, ip net.IP) (tls.Certificate, error) {
	if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "dmzd"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{ip}, DNSNames: []string{"dmzd"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return tls.LoadX509KeyPair(certPath, keyPath)
}

// Harden sets the limits of R-SEC-36 on an API server: a client that sends its headers slowly, its body slowly or nothing at all, or that keeps an idle connection,
// is cut. There is no WriteTimeout: an apply runs inside its request and may take minutes.
func Harden(srv *http.Server) *http.Server {
	srv.ReadHeaderTimeout = 10 * time.Second
	srv.ReadTimeout = 60 * time.Second
	srv.IdleTimeout = 2 * time.Minute
	srv.MaxHeaderBytes = 64 << 10
	return srv
}

// NetworkServer is the TLS listener: bearer tokens, then the audit log, then the handler.
func NetworkServer(addr string, cert tls.Certificate, tokens *Tokens, audit *Audit, h http.Handler) *http.Server {
	return NetworkServerWeb(addr, cert, tokens, nil, audit, h)
}

// NetworkHandler is what a network listener serves (R-API-25): the audit log, the refusal of the root-only routes, then a bearer token or a web session.
func NetworkHandler(tokens *Tokens, web *webauth.Auth, audit *Audit, h http.Handler) http.Handler {
	return audit.Middleware("", denyRootOnly(RequireAuth(tokens, web, h)))
}

// NetworkServerWeb is NetworkServer that also takes the web interface's sessions (R-API-25); web nil: tokens only.
func NetworkServerWeb(addr string, cert tls.Certificate, tokens *Tokens, web *webauth.Auth, audit *Audit, h http.Handler) *http.Server {
	return Harden(&http.Server{
		Addr:      addr,
		Handler:   NetworkHandler(tokens, web, audit, h),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
	})
}
