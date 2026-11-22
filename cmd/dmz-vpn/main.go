// SPDX-License-Identifier: GPL-2.0-only

// Command dmz-vpn brings a VPN network namespace up, reloads or removes it (R-CLI-36, R-VPN-10). It is run by dmz-vpn@.service, not by hand.
package main

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"git.ashbyte.com/Firewallers/dmzd/internal/clicomplete"
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/vpnrun"
)

func main() {
	banner.Main("dmz-vpn")
	if clicomplete.Handle("dmz-vpn", &clicomplete.Node{Opts: []clicomplete.Opt{{Names: []string{"-h", "--help"}}, {Names: []string{"--state-dir"}, Value: true, File: true}}, Subs: []*clicomplete.Node{{Name: "up"}, {Name: "reload"}, {Name: "down"}, {Name: "completion", ArgVals: []string{"bash"}}}}, os.Args[1:], os.Stdout) { // R-CLI-69
		return
	}
	os.Exit(vpnrun.Main(os.Args[1:], vpnrun.OSEnv{}, paths.RP(os.Getenv("DMZ_ROOT"), paths.VPNStateDir), func(s string) { os.Stderr.WriteString(s) }))
}
