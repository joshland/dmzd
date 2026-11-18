// SPDX-License-Identifier: GPL-2.0-only

// Command dmz-vpn brings a VPN network namespace up, reloads or removes it (R-CLI-36, R-VPN-10). It is run by dmz-vpn@.service, not by hand.
package main

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"os"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/vpnrun"
)

func main() {
	banner.Main("dmz-vpn")
	os.Exit(vpnrun.Main(os.Args[1:], vpnrun.OSEnv{}, paths.RP(os.Getenv("DMZ_ROOT"), paths.VPNStateDir), func(s string) { os.Stderr.WriteString(s) }))
}
