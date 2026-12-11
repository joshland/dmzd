// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/shaping"
)

func init() { Register("shaping", renderShaping) }

const (
	shapingUnit       = "/etc/systemd/system/dmz-shaping.service"
	shapingSampleUnit = "/etc/systemd/system/dmz-shaping-sample.service"
	shapingTimer      = "/etc/systemd/system/dmz-shaping-sample.timer"
)

// renderShaping is R-NET-12 (the WAN shaper) and R-HA-40 (only the active node shapes). Nothing is rendered without `wan.shaping`, so a document that does
// not set it renders what it did before.
//
// Why a script and a unit, not systemd-networkd: networkd's [CAKE] section knows a bandwidth and byte overheads but not the ack-filter or CAKE's link
// keywords as one word, networkd has no way to install the ingress redirect to an IFB device (a tc `mirred` filter), and its files are static: they
// would shape the HA standby too. The script is idempotent (`tc qdisc replace`), so the role-change path, the apply and the boot unit can all run it.
func renderShaping(m *model.Model, p *plan.Plan) {
	sh := m.Wan.Shaping
	if sh == nil {
		return
	}
	p.Own(paths.ShapingScript, shapingUnit, shapingSampleUnit, shapingTimer)
	p.AddFile(paths.ShapingScript, shapingScript(m, sh), plan.Mode(0o755), plan.Component("network"), plan.Notify("apply shaping"))
	p.AddFile(shapingSampleUnit, shapingSampleUnitText, plan.Component("network"), plan.Notify("daemon-reload"))
	p.AddFile(shapingTimer, shapingTimerText, plan.Component("network"), plan.Notify("daemon-reload"))
	p.AddPackage("iproute2")
	if m.Ha != nil {
		return // the role-change path (notify.sh, R-HA-40) starts and stops it
	}
	p.AddFile(shapingUnit, shapingUnitText(m), plan.Component("network"), plan.Notify("daemon-reload"))
	p.AddService("dmz-shaping.service", "network", true, "started")
}

func shapingScript(m *model.Model, sh *shaping.Config) string {
	ha := "0"
	if m.Ha != nil {
		ha = "1"
	}
	wan := m.ShapedInterface()
	return `#!/bin/sh
# dmzd. CAKE shaping of the WAN: shaping.sh up | down | role MASTER|BACKUP|FAULT|STOP | reapply
# Egress: CAKE on ` + wan + ` at ` + sh.Up + `. Ingress: ` + wan + ` redirects to the IFB device ` + shaping.IFBName(wan) + ` (CAKE at ` + sh.Down + `).
# Safe to run again. With HA only the active node shapes: role and reapply follow the VRRP state (R-HA-40).
WAN=` + wan + `
IFB=` + shaping.IFBName(wan) + `
HA=` + ha + `
STATEFILE=` + paths.HAStateFile + `
TIMER=dmz-shaping-sample.timer
# R-HA-56 (report-129): with HA, role runs on a VRRP transition, so its lines go to the HA log file and never wait on the journal
log() { if [ "$HA" = 1 ]; then printf 'dmz-shaping: %s\n' "$*" >> ` + paths.HALogFile + ` 2>/dev/null; else logger -t dmz-shaping "$*"; fi; }

up() {
    ip link show dev "$WAN" >/dev/null 2>&1 || { log "$WAN is not there: not shaping"; return 1; }
    ip link show dev "$IFB" >/dev/null 2>&1 || ip link add name "$IFB" type ifb || { log "cannot create $IFB"; return 1; }
    ip link set dev "$IFB" up || return 1
    tc qdisc replace dev "$WAN" root cake ` + sh.EgressArgs() + ` || { log "egress cake on $WAN failed"; return 1; }
    tc qdisc replace dev "$IFB" root cake ` + sh.IngressArgs() + ` || { log "ingress cake on $IFB failed"; return 1; }
    tc qdisc replace dev "$WAN" handle ffff: ingress || return 1
    tc filter del dev "$WAN" parent ffff: 2>/dev/null
    tc filter add dev "$WAN" parent ffff: protocol all prio 10 matchall action mirred egress redirect dev "$IFB" || { log "ingress redirect failed"; return 1; }
    systemctl --no-block start "$TIMER" 2>/dev/null
    log "shaping $WAN: up ` + sh.Up + `, down ` + sh.Down + `"
}

down() {
    systemctl --no-block stop "$TIMER" 2>/dev/null
    tc qdisc del dev "$WAN" root 2>/dev/null
    tc qdisc del dev "$WAN" ingress 2>/dev/null
    ip link del dev "$IFB" 2>/dev/null
    return 0
}

case "${1:-}" in
up) up ;;
down) down ;;
role)
    case "${2:-}" in
    MASTER) up ;;
    BACKUP|FAULT|STOP) down ;;
    esac
    ;;
reapply)
    if [ "$HA" = 1 ]; then
        if [ "$(cat "$STATEFILE" 2>/dev/null)" = MASTER ]; then up; else down; fi
    else
        up
    fi
    ;;
*) echo "usage: $0 up|down|role STATE|reapply" >&2; exit 2 ;;
esac
`
}

func shapingUnitText(m *model.Model) string {
	dev := "sys-subsystem-net-devices-" + unitEsc(m.ShapedInterface()) + ".device"
	return strings.Join([]string{"# dmzd.", "[Unit]",
		"Description=dmz WAN shaping (CAKE)",
		"After=systemd-networkd.service " + dev,
		"Wants=" + dev,
		"", "[Service]", "Type=oneshot", "RemainAfterExit=yes",
		"ExecStart=" + paths.ShapingScript + " up",
		"ExecStop=" + paths.ShapingScript + " down",
		"", "[Install]", "WantedBy=multi-user.target", ""}, "\n")
}

const shapingSampleUnitText = `# dmzd.
[Unit]
Description=dmz WAN shaping: sample the interface counters (the passive peak)

[Service]
Type=oneshot
ExecStart=/usr/bin/dmzctl shaping sample
`

const shapingTimerText = `# dmzd.
[Unit]
Description=dmz WAN shaping: sample every minute while the node shapes

[Timer]
OnActiveSec=60
OnUnitActiveSec=60
AccuracySec=5
`
