// SPDX-License-Identifier: GPL-2.0-only

//go:build js

package secretfiles

import "errors"

// MaxSecretFile is the most Read takes from a file (R-SEC-16); the browser build never reads one.
const MaxSecretFile = 64 << 10

// Policy is what Read demands of a secret file; the browser build keeps the type so the validators compile.
type Policy struct {
	MinLen int
	MaxLen int
}

// Read is not available in the browser build: the in-browser migrator (webbs, Q-MIG-3) never opens a file on a host.
func Read(path string, p Policy) ([]byte, error) {
	return nil, errors.New("secret files cannot be read in the browser")
}
