// SPDX-License-Identifier: GPL-2.0-only

package seal

import (
	"crypto/rand"
	"encoding/base64"
	"io"
	"testing"
)

func newReader() io.Reader { return rand.Reader }

func pairingPub(t *testing.T, b64 string) ([]byte, error) {
	t.Helper()
	return base64.StdEncoding.DecodeString(b64)
}
