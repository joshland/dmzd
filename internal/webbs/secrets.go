// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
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
	return MissingSecretsWith(b, func(p string) bool {
		_, err := os.Lstat(strings.TrimRight(root, "/") + p)
		return err == nil
	})
}

// MissingSecretsWith is MissingSecrets with the presence check given: the console, which runs as the operating user, cannot see into a root-only
// secret directory and asks sudo (R-WEB-71).
func MissingSecretsWith(b []byte, exists func(path string) bool) ([]MissingSecret, error) {
	doc, err := config.Parse(b)
	if err != nil {
		return nil, err
	}
	var out []MissingSecret
	for _, r := range secretfiles.Needed(doc) {
		if exists(r.Path) {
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

// SecretState is one referenced secret as the review shows it on the device (R-WEB-71): its state, never its value.
type SecretState struct {
	Path, Purpose string
	Key           string // the configuration key (ha.auth_pass_file): what the daemon's secret API names (Q-SEC-8)
	State         string // "set", "not set", or "not visible" (the directory is root's: webbs runs as the operating user)
}

// SecretStates lists every secret file the config b names with what this user can see of it under root ("" is the real root). Contents are never read.
func SecretStates(b []byte, root string) ([]SecretState, error) {
	doc, err := config.Parse(b)
	if err != nil {
		return nil, err
	}
	var out []SecretState
	for _, r := range secretfiles.Needed(doc) {
		st := "set"
		fi, err := os.Lstat(strings.TrimRight(root, "/") + r.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			st = "not set"
		case err != nil:
			st = "not visible"
		case fi.Size() == 0:
			st = "not set"
		}
		out = append(out, SecretState{Path: r.Path, Purpose: r.Purpose, Key: r.Key, State: st})
	}
	return out, nil
}

// SecretScript is the workstation's script (R-WEB-71): for each node file, every secret its config names, set on that node over ssh with
// `sudo dmzctl secret set PATH`, which prompts there without echo. No value is in it; webbs stores none. hosts are the default host names, one per file;
// the script takes them as its arguments.
func SecretScript(files [][]byte, hosts []string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n# Written by dmzd-webbs (R-WEB-71): sets every secret the configuration names, on the node, over ssh.\n")
	b.WriteString("# Each prompts on the node without echo; no value passes through webbs or this script. An existing secret is left (dmzctl secret set --force replaces it).\n")
	b.WriteString("set -u\n")
	any := false
	for i, f := range files {
		doc, err := config.Parse(f)
		if err != nil {
			continue
		}
		refs := secretfiles.Needed(doc)
		if len(refs) == 0 {
			continue
		}
		any = true
		v := fmt.Sprintf("HOST%d", i+1)
		fmt.Fprintf(&b, "\n%s=${%d:-%s}\n", v, i+1, shellWord(hosts[i]))
		for _, r := range refs {
			fmt.Fprintf(&b, "ssh -t \"$%s\" sudo dmzctl secret set %s   # %s\n", v, r.Path, r.Purpose)
		}
	}
	if !any {
		return ""
	}
	return b.String()
}

// shellWord keeps a default host name safe inside ${N:-...}: anything but letters, digits, '.', '-', '_' and '@' is dropped.
func shellWord(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-_@", r) {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "node"
	}
	return b.String()
}

// OfferSecrets is the device's console path of R-WEB-71: it asks once whether to set the missing secrets now and, if so, runs `sudo dmzctl secret set
// PATH` for each, which prompts on this terminal without echo; webbs never holds a value. A failed one is named and the rest go on. It returns the paths set.
func OfferSecrets(miss []MissingSecret, ask func(string) (string, bool), run func([]string) error, w io.Writer) []string {
	if len(miss) == 0 {
		return nil
	}
	line, ok := ask(fmt.Sprintf("%d secret file(s) are not set. Set them now, one by one, through sudo (each value is typed into dmzctl, not webbs)? [y/N] ", len(miss)))
	if v := strings.ToLower(strings.TrimSpace(line)); !ok || (v != "y" && v != "yes") {
		return nil
	}
	var set []string
	for _, m := range miss {
		fmt.Fprintf(w, "%s (%s)\n", m.Path, m.Purpose)
		if err := run([]string{"sudo", "--", "dmzctl", "secret", "set", m.Path}); err != nil {
			fmt.Fprintf(w, "  not set (%v); later: %s\n", err, m.Command)
			continue
		}
		set = append(set, m.Path)
	}
	return set
}
