// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"os"
	"strings"
)

// defaultPath is where the tools dmzctl runs live on every supported distribution.
const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// withStandardPath returns path with the standard directories appended when it lacks them. A dmzctl started with an empty or short PATH (a remote command
// through a restricted sudo, a service) ran every tool as "command not found": the diagnostic archive of 2026-12-04 from one node held no journal at all (R-CLI-100).
func withStandardPath(path string) string {
	have := map[string]bool{}
	var out []string
	for _, d := range strings.Split(path, ":") {
		if d != "" && !have[d] {
			have[d] = true
			out = append(out, d)
		}
	}
	for _, d := range strings.Split(defaultPath, ":") {
		if !have[d] {
			have[d] = true
			out = append(out, d)
		}
	}
	return strings.Join(out, ":")
}

func init() { _ = os.Setenv("PATH", withStandardPath(os.Getenv("PATH"))) }
