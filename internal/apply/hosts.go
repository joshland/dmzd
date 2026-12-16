// SPDX-License-Identifier: GPL-2.0-only

package apply

import "strings"

// keepHosts is the content of /etc/hosts (R-CFG-64, report-143): dmzd's lines first, then every line of the present file that is not dmzd's, in its order.
// dmzd's are its own lines, any line of 127.0.1.1 (the box's name: a renamed box must not keep the old one) and a line that says nothing beyond
// dmzd's for the same address (a distribution's "127.0.0.1 localhost"). A line with another name or a comment is the admin's and stays.
func keepHosts(own, cur []byte) []byte {
	ours := map[string]map[string]bool{} // address -> names
	exact := map[string]bool{}
	for _, l := range strings.Split(string(own), "\n") {
		exact[l] = true
		if f := strings.Fields(l); len(f) > 1 && !strings.HasPrefix(f[0], "#") {
			if ours[f[0]] == nil {
				ours[f[0]] = map[string]bool{}
			}
			for _, n := range f[1:] {
				ours[f[0]][n] = true
			}
		}
	}
	dmzds := func(l string) bool {
		f := strings.Fields(l)
		if len(f) == 0 {
			return false
		}
		if exact[l] || f[0] == "127.0.1.1" {
			return true
		}
		names := ours[f[0]]
		if names == nil {
			return false
		}
		for _, n := range f[1:] {
			if !names[n] {
				return false
			}
		}
		return true
	}
	var kept []string
	for _, l := range strings.Split(string(cur), "\n") {
		if !dmzds(l) {
			kept = append(kept, l)
		}
	}
	rest := strings.Trim(strings.Join(kept, "\n"), "\n")
	if rest == "" {
		return own
	}
	return append(append([]byte{}, own...), rest+"\n"...)
}
