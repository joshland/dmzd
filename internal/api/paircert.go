// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
)

// CertReloader serves the certificate at CertFile/KeyFile to every TLS handshake and reads the files again when either changed (size or time), so a
// node certificate the pair CA issued anew (R-API-20) is served without a restart. A pair of files that cannot be read keeps the last good certificate.
type CertReloader struct {
	CertFile, KeyFile string

	mu     sync.Mutex
	cert   *tls.Certificate
	certSt [2]int64
	keySt  [2]int64
}

func fileStamp(p string) [2]int64 {
	fi, err := os.Stat(p)
	if err != nil {
		return [2]int64{}
	}
	return [2]int64{fi.Size(), fi.ModTime().UnixNano()}
}

// GetCertificate is tls.Config.GetCertificate.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cs, ks := fileStamp(r.CertFile), fileStamp(r.KeyFile)
	if r.cert == nil || cs != r.certSt || ks != r.keySt {
		c, err := tls.LoadX509KeyPair(r.CertFile, r.KeyFile)
		if err != nil {
			if r.cert == nil {
				return nil, err
			}
			return r.cert, nil // a renewal half written: keep the last good one until both files agree
		}
		r.cert, r.certSt, r.keySt = &c, cs, ks
	}
	return r.cert, nil
}

// ReloadCert makes srv serve the certificate files as they are at each handshake (R-API-20). The static Certificates are dropped: crypto/tls asks
// GetCertificate only when Certificates is empty or the client sent a server name, and a client that dials an address (the peer over the overlay,
// Prometheus by IP) sends none, so the certificate loaded when the listener opened would be served for ever (found by the local bed's V20).
func ReloadCert(srv *http.Server, certFile, keyFile string) {
	srv.TLSConfig.Certificates = nil
	srv.TLSConfig.GetCertificate = (&CertReloader{CertFile: certFile, KeyFile: keyFile}).GetCertificate
}

// PairCert keeps this node's API certificate signed by the pair CA (R-API-20): when the node has the CA (/etc/dmz/ha/api-ca.*), the certificate at
// CertFile is issued anew with the node's key when it is not signed by the CA, has less than 30 days left, or lacks a name of the document in force
// (R-API-19). A node without the CA is left alone: its self-signed certificate stays (R-API-3).
type PairCert struct {
	Root              string
	CertFile, KeyFile string // real paths
	Live              func() ([]byte, error)
	Now               func() time.Time
	Log               func(string)

	lastErr string
}

// Tick runs one check. It returns the reason a certificate was issued ("" when none was).
func (p *PairCert) Tick() string {
	if !pairca.Exists(p.Root) {
		return ""
	}
	ca, err := pairca.Load(p.Root)
	if err != nil {
		p.fail("the pair CA: " + err.Error())
		return ""
	}
	var m *model.Model
	if b, err := p.Live(); err == nil {
		if v, err := config.Parse(b); err == nil {
			m, _ = model.Resolve(v)
		}
	}
	if m == nil {
		return "" // a document that does not resolve keeps the certificate as it is
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	why, err := pairca.EnsureNodeCert(p.CertFile, p.KeyFile, ca, pairca.NodeNames(m), now())
	if err != nil {
		p.fail("the API certificate from the pair CA: " + err.Error())
		return ""
	}
	p.lastErr = ""
	if why != "" && p.Log != nil {
		p.Log(fmt.Sprintf("the API certificate %s was issued by the pair CA (%s) (R-API-20)", p.CertFile, why))
	}
	return why
}

func (p *PairCert) fail(s string) {
	if s != p.lastErr && p.Log != nil {
		p.Log(s)
	}
	p.lastErr = s
}
