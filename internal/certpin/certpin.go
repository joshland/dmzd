// SPDX-License-Identifier: GPL-2.0-only

// Package certpin is the one form of the API certificate's pin: the SHA-256 of the DER certificate as 64 lowercase hex characters, which is what the
// Terraform provider (`cert_sha256`), dmz-mcp (`cert_sha256`) and the peer client compare against. A colon-separated form never matched them.
package certpin

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
)

// FromFile reads a PEM certificate and returns its pin.
func FromFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", fmt.Errorf("%s holds no PEM certificate", path)
	}
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		return "", err
	}
	sum := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(sum[:]), nil
}
