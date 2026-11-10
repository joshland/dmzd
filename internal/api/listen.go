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
	"math/big"
	"net"
	"net/http"
	"os"
	"time"
)

// CheckListenAddr refuses an address the API must not bind (PLATFORM-SPEC 12: the network listener is off by default, binds the management or overlay address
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

// EnsureCert returns a TLS certificate for ip: the one at certPath/keyPath, or a new self-signed ECDSA P-256 certificate written there (mode 0600 for the key).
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
	return Harden(&http.Server{
		Addr:      addr,
		Handler:   audit.Middleware("", RequireToken(tokens, h)),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
	})
}
