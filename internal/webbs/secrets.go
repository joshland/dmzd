// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"fmt"
	"io"
	"os"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// R-WEB-37 (Q-WEB-4): a secret never passes through webbs. The install names the exact command for every secret file the config needs and that does
// not exist yet, and the takeover (which arms the HE update timer) waits for the HE update password.

// MissingSecret is one secret file the config names and the disk lacks.
type MissingSecret struct {
	Path    string
	Purpose string
	Command string // always `sudo dmzctl secret set PATH`
	HE      bool   // the HE tunnel update password: the update timer is not armed without it
}

// MissingSecrets lists, in document order, the secret files the config b names that do not exist under root ("" is the real root). The contents are
// never read.
func MissingSecrets(b []byte, root string) ([]MissingSecret, error) {
	doc, err := config.Parse(b)
	if err != nil {
		return nil, err
	}
	var out []MissingSecret
	for _, r := range secretfiles.Needed(doc) {
		if _, err := os.Lstat(strings.TrimRight(root, "/") + r.Path); err == nil {
			continue
		}
		cmd := "sudo dmzctl secret set " + r.Path
		out = append(out, MissingSecret{Path: r.Path, Purpose: r.Purpose, Command: cmd, HE: r.Pattern == secretfiles.KeyHE})
	}
	return out, nil
}

// ReportMissingSecrets prints what MissingSecrets found and reports whether the takeover may go on: false while the HE update password is missing
// (the update timer is not armed without its file, R-WEB-37). Other missing secrets are named but do not block.
func ReportMissingSecrets(w io.Writer, miss []MissingSecret) (armTimer bool) {
	armTimer = true
	if len(miss) == 0 {
		return true
	}
	fmt.Fprintln(w, "These secret files are named by the configuration and do not exist. Enter each one yourself, in a terminal (the value never passes through webbs):")
	for _, m := range miss {
		fmt.Fprintf(w, "  %s   (%s)\n    %s\n", m.Path, m.Purpose, m.Command)
		if m.HE {
			armTimer = false
		}
	}
	if !armTimer {
		fmt.Fprintln(w, "The HE tunnel update timer is not armed until the update password file exists: set it, then run the takeover (sudo dmzctl bootstrap).")
	}
	return armTimer
}
