// SPDX-License-Identifier: GPL-2.0-only

package main

// The command groups register themselves with cli.Register in their init functions.
import (
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/addr"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/backup"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/bootstrap"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/conn"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/dhcp"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/diag"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/diagram"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/dns"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/doctor"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/emergency"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/expire"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/fasttakeover"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/featurescmd"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/fw"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/ha"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/helpcmd"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/host"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/installer"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/installerdialog"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/ipv6"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/journalcmd"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/migrate"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/monitor"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/routing"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/secret"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/selftest"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/setup"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/shaping"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/status"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/unmanage"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/vpn"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/webbs"
)
