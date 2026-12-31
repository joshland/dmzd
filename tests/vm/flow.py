#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""The takeover-first bring-up (Q-CLI-18) on local KVM guests, the runbook's order, with the binaries of this checkout (tests/vm/README.md).

    flow.py [--keep] [V1 V2 V3 V4 ...]       every scenario when none is named; each boots a fresh overlay of base.qcow2

V1 happy path, DHCP WAN: `dmzctl takeover` confirms itself; wan0/lan0; dmzd; provisioning (webbs answers on the management address, the opening, the
   installer); the journal; an apply keeps the opening and is confirmed; reboot: the boot finishes, sshd, webbs, the opening and both expiry timers are
   back (R-CLI-73); `provision off` removes it all; a second reboot is clean.
V2 failure path: sshd masked, the check "sshd" fails, the takeover rolls back by itself: eth0/eth1 again, the WAN address and default route, name
   resolution, forwarding off and IPv6 on (lo has ::1), dmzd's boot files gone (R-CLI-52, R-CLI-64).
V3 happy path, static WAN (as the rig nodes): the same checks as V1 up to the first apply, with a static address, gateway and DNS on eth0; after the
   takeover resolved still uses that DNS server (behind the resolved stub, R-CLI-70). An admin's /etc/hosts entry is kept (R-CFG-64).
V4 a long-lived poller (as a CI runner): a loop in the guest fetches from the host every 2 s through the WAN during the takeover; after it, the
   fetches succeed again and the gap is printed.
V5 the runbook's step 5: after the takeover the full configuration (DHCP and DNS on the LAN, the box as the clients' resolver) is installed with
   `dmzd-webbs install FILE --replace`, applied through dmzd and confirmed; a second guest on the LAN hub (its WAN NIC down) gets a lease, the box as
   its DNS server, resolves a name and reaches the internet through the box's NAT; provisioning ends with `provision off`.
V6 the rig 1b loss (report-44): a static IPv4 WAN set by hand (no networkd file, so nothing but the rollback can put it back) next to a SLAAC IPv6
   address, then the failure path: the rollback must restore the address and the default gateway itself.
V7 MCP from a workstation on the LAN (docs/admin/MCP.md, docs/admin/REMOTE.md): after the takeover a second guest (192.168.177.50, an ordinary user) holds an SSH
   key that the firewall binds to `dmzd proxy --scope apply`; `dmzctl --host` reads the status, and `dmz-mcp` over stdio lists its tools, reads the
   status, validates, plans a change (ssh on the WAN side), applies it by the plan's hash and confirms it; the change is live on the firewall.
V8 changes on a running box (docs/admin/HOWTO-NETWORK.md, HOWTO-ROUTED-NETWORKS.md): a static WAN with a second address; a LAN server (a second guest with a
   web server) published by `firewall.port_forwards` (tcp 8080 -> server:80) and pinned by `firewall.snat` to the second WAN address; from the host
   (the internet side) the forward answers, and the server's outbound traffic leaves with the pinned address (the SNAT rule's counter moves).
V9 a box like x762 (docs/admin/BGP.md, HOWTO-ROUTED-NETWORKS.md): a router guest on the LAN (192.168.177.2) speaks BGP (AS 65100) and announces nested
   networks 10.60.1.0/24 and 10.60.2.0/24 under the firewall's `remote_networks` 10.60.0.0/16; it relays DHCP from its segment 10.50.1.0/24 (systemd-
   networkd's relay) to the firewall's `relay_subnets`; a client there gets a lease, the firewall registers its name (`dns.register_leases`), the
   client resolves and reaches the internet, and the nested networks reach the internet through the firewall.
V10 a VIP pair (docs/install/HA-SETUP.md): an ISP guest (NAT to the internet, gateway 203.0.113.1 of the WAN segment), fw-a and fw-b (WAN segment, LAN, a
   direct HA link), a LAN client. Each node takes over with its own config; the VIPs sit on the master; the client gets a lease with the LAN VIP as
   gateway and reaches the internet; stopping keepalived on the master moves the VIPs and the client keeps working; then, on both nodes, an extra WAN
   VIP, a port forward on it and an SNAT through it: the ISP reaches the client's web server on the new VIP and sees the client's traffic from it.
V11 the class of the rig 1b run 760 loss: a suppressed unit (timesyncd) whose next start never finishes; the failure path suppresses it and the
   rollback starts it again. The rollback must still put the address and the default gateway back (they come first, and the restored units start
   without blocking) and run to its end. Own LAN hub (runs beside V9, V10).
V12 a connection that was open before the takeover (a CI runner's, a log shipper's, an ssh session): one TCP connection from the guest to the host
   sends a line every 2 s across the takeover; it must keep working (report-47: with nf_conntrack_tcp_loose = 0 and `ct state invalid drop`, a flow
   conntrack never saw begin was dropped for good).
V13 a standalone box becomes a shared-WAN pair (docs/install/HA-CONVERT.md, the x762 path): the ISP guest serves DHCP on the WAN segment; fw-a is taken over
   and runs the full single config with a LAN client; `dmzctl ha convert --shape shared` writes both files; the same secrets go on both nodes; the
   primary applies its file under the rollback window and confirms; fw-b takes over with the secondary file; both pair (`ha pair --yes`, tests
   only); the client still works; when the active node's guard stops, the other node takes the WAN lease and the client keeps working.
V14 a VIP pair grows (docs/admin/FIELD-OPERATIONS.md 4b): it starts with one LAN; then a second zone with its own VIP (ha.vip.zones), a zone rule and BGP
   to a router guest in the zone (nested 10.60.1.0/24, 10.60.2.0/24) are applied through dmzd on both nodes; both sessions up, the routes on both
   nodes, the standby prepends, nested egress and LAN-to-nested work, and keep working after the master stops.
V15 `dmzctl ha add` (docs/install/HA-ADD.md, R-CLI-76 to R-CLI-80): V13's bed, but the second box has no config, only sshd and a sudo login; one
   command on the standalone box matches the NICs by the wire, converts, applies, hands over the secrets, takes the second box over, pairs and
   confirms; one node (the primary) active, the client works, the dead-man is cancelled, failover works. The package install is skipped here (the
   base image has the same dmzd package on both guests).
V16 `dmzctl ha add` stops after the primary's apply (the second box refuses its takeover): the primary is put back to its standalone config at once
   and the client works through it again.
V18 report-73, Q-HA-37: `dmzctl ha add` whose pairing fails after the second box's takeover (its `ha pair` is made to fail): the second box is
   stopped and rolled back before the primary reverts; afterwards only the primary holds the LAN address and the WAN lease (checked for a minute),
   the client works, and both boxes' command journals are on (Q-HA-36) with the second box's takeover in its journal.
V19 Q-ALERT-4 (R-ALERT-10, R-ALERT-11): the standalone box of V15's bed with a DHCP WAN. The ISP stops serving DHCP and the box's lease is dropped:
   `dmzctl doctor` says AL-WAN-2 at once and the engine fires it after 30 s; the lease back, it clears. Then the ISP guest also takes the box's
   WAN address: the doctor and the engine say AL-NET-9.
V20 `dmzctl ha peer setup` (R-OVL-5, R-CLI-84 to R-CLI-86; docs/admin/FIELD-OPERATIONS.md 11): V15's pair, whose ha add now ends with the API link (the
   admin overlay and admin.peer on both nodes, a handshake, a peer token each, the key pull); `--undo` removes it; an overlay without a peer on both
   nodes (the device up), then `ha peer setup` links it (the standby applied and confirmed first); a second run changes nothing; `--undo` again; the
   pair, the WAN lease and the client unchanged.
V17 report-72: a static WAN (V3) and a DHCP-learned default on the LAN NIC, sshd masked, so the takeover rolls back by itself (V2); the static
   default route must come back and stay for 30 s.
V21 report-81, R-HA-35: V10's VIP pair (own hubs 12390 to 12392) and a client with an idle TCP flow to the ISP, which speaks first after the failover.
   conntrackd is restarted on the standby; with the role step disabled the standby holds no copy of the flow and the flow dies at the failover, with
   the step the restart asks for a resync and the flow survives.
V22 report-84, R-NAT-8, R-NAT-9: V21's VIP pair (own hubs 12396 to 12398) and a client with a UDP keepalive to the ISP. An entry without NAT is put into
   the active node's kernel (`conntrack -I`, as conntrackd's commit does): its packets are dropped and counted, never seen by the ISP with the private
   source, and the daemon deletes it; then, with dmzd stopped on the node that holds such an entry, a failover and a takeback commit it on the other
   node and the MASTER step deletes it. After every move the ISP sees only the WAN VIP.
V23 WITNESS-PLAN c2, b1, f1 (contract ha-lease 9): V13's shared-WAN pair with `ha.witness_lease` and a witness (dmzd-witness, its own key) on the LAN client (10.20.0.99), with
   this checkout's guard. The pair comes up with one active node and the lease held; the witness stops politely (a faulted notice with a cause: today's failover
   applies, the holder keeps the WAN) and its hello brings the nodes back; SIGKILL of the witness: unreachable, the standby is held and says why, the holder keeps
   the WAN; the HA link and the LAN heartbeat are cut with both nodes reaching the witness: exactly one node keeps the WAN; a planned handover
   (`ha failover`) and a takeback work with the witness; the active guard stops (SIGTERM): the node is fenced, the lease released, the peer told, the standby takes
   over; the witness down and the active node dead: the standby stays dark until `dmzctl ha takeover --force`. Own hubs 12408 to 12410.
S2 publishing by name on the S1 pair (R-FW-47 to R-FW-49, Q-FW-20): the two clients are the servers, the ISP guest is the visitor. Names reach their servers, unknown
   ones close, port 80 serves Let's Encrypt checks only; the proxy has no privilege and reaches its servers only; a failover needs no restart; a reload keeps an
   open connection; a killed proxy comes back and moves no slice; a reboot; the key removed.
S1 split-ha (R-SPLIT, Q-HA-48; docs/spec/split-ha.md): an ISP guest, fw-a and fw-b (WAN segment, LAN, a direct HA link) with `ha.mode: split` and two slices (a owned
   by fw-a, b by fw-b), and two LAN clients with DHCP reservations, one per slice. Each node holds only its own slice's VIPs; each client gets its slice's VIP as
   gateway and reaches the ISP from its slice's WAN VIP; one client keeps a TCP connection open to the ISP. keepalived is stopped on fw-a: its slice moves to fw-b,
   the client keeps its gateway address, its connection (conntrackd's two-way sync, R-SPLIT-7) and its source address at the ISP (per-slice SNAT, R-SPLIT-6); fw-a
   comes back and takes its slice back only after the 300 s hold-down (preemption by default, R-SPLIT-5, Q-HA-48). Placement of the slices at start is an election of both nodes together (both guards, the elector of R-SPLIT-11, restart at once). `dmzctl ha status` shows the slice owners (R-SPLIT-8). Own hubs 12420 to 12422.
V32 firewall rules (Q-FW-21 phase 1; R-FW-55 to R-FW-57): a LAN client (a second guest, static) reaches the host's http server through the box; a block rule
   for it, applied and confirmed, stops that flow but not the box's own, and `dmzctl fw rules lan0` counts its hits; a block of everything to the box,
   applied with a one-minute window and not confirmed, leaves ssh open (the lock-out guard) and is rolled back by the timer.
V34 report-180: a box whose WAN, LAN and management are VLANs on one NIC (the field's fw0). Arch's own networkd made eth0.100/.200/.300; the
   configuration declares the trunk (keeping its kernel name), wan0/lan0/mgmt0 as VLANs on it and the management address as an `interfaces:` entry.
   The takeover confirms; the VLANs are dmzd's and the OS's are gone; a connection open on the management VLAN keeps working, while nothing new is
   admitted there (a plain interface, R-FW-51); the peer on the trunk reaches the LAN address and the box its gateway; a reboot keeps it. A second box whose takeover fails its checks rolls back:
   the OS's VLAN devices, their addresses and the default route return. Own hub 12440.
V35 Q-CLI-28: the same trunk box, but nothing written by hand: `dmzctl links add vlan` declares the three VLANs, the roles are in node.yml (as the
   migrator writes them), and `dmzctl links apply` brings the box up on dmzd's own networkd files with dmzd not running and forwarding off. The
   takeover then keeps the very same devices (no VLAN dropped or remade, the session on the LAN VLAN stays) and turns forwarding on; a reboot keeps it.
V36 R-CLI-121, R-CLI-122 on Debian 13: an installed box the way the netinst installer leaves it (ifupdown, the LAN on a VLAN of the trunk,
   `ens4.200`), the dmzd .debs of DMZVM_PKG_DIR installed with apt; dmzd.service neither enabled nor started by the package. `links add vlan` and
   `links role` with --no-apply change node.yml and nothing else; a live `links apply` refuses beside ifupdown; `links apply --at-boot` and a reboot:
   ifupdown disabled (never stopped), ifup@ masked, the box on dmzd's wan0/lan0 with its addresses, the installer's ens4.200 gone, forwarding off,
   the peer reaches both addresses.
V37 the same on Fedora 45: NetworkManager (the LAN VLAN made with nmcli), the .rpms of DMZVM_PKG_DIR installed with dnf; NetworkManager disabled.
Every check prints `TEST <id> PASS|FAIL <detail>`; exit 1 if any failed. Guests are stopped at the end unless --keep.
"""
import traceback
import json
import re
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import vm  # noqa: E402

REPO = os.environ.get("DMZVM_REPO") or os.path.abspath(os.path.join(HERE, "..", ".."))  # another checkout (an older version) to build from
BIN = os.environ.get("DMZVM_BIN") or os.path.join(vm.HERE, "bin")
LAN, ADDR, IP = "eth1", "192.168.177.1/24", "192.168.177.1"
results = []
KEEP = False  # --keep: no guest is stopped, the scenarios' helpers included


def stop_(*names):
    if not KEEP:
        for n in names:
            vm.stop(n)


def rec(tid, ok, detail=""):
    results.append((tid, ok))
    print(f"TEST {tid} {'PASS' if ok else 'FAIL'} {detail}".rstrip(), flush=True)
    return ok


def sh(name, script, timeout=300):
    rc, out, err = vm.run(name, ["/bin/sh", "-c", script], timeout)
    return rc, out + err


def build():
    os.makedirs(BIN, exist_ok=True)
    subprocess.run(["go", "build", "-trimpath", "-o", BIN + "/", "./cmd/dmzctl", "./cmd/dmzd", "./cmd/dmzd-webbs", "./cmd/dmz-mcp", "./cmd/dmz-ha-guard", "./cmd/dmzd-witness"], cwd=REPO, check=True,
                   env=dict(os.environ, CGO_ENABLED="0"))


def boot(name, idx=1, push=True, **kw):
    vm.stop(name)
    time.sleep(1)
    vm.start(name, os.path.join(vm.HERE, os.environ.get("DMZVM_BASE", "base.qcow2")), True, idx=idx, **kw)
    if not vm.wait_agent(name, 240):
        raise RuntimeError(f"{name}: the guest agent did not answer")
    if not push:
        return
    for b in ("dmzctl", "dmzd", "dmzd-webbs", "dmz-ha-guard"):
        vm.put(name, os.path.join(BIN, b), f"/usr/bin/{b}.new")
        sh(name, f"mv /usr/bin/{b}.new /usr/bin/{b} && chmod 755 /usr/bin/{b}")
    vm.put(name, os.path.join(REPO, "packaging/arch/dmz-provision-resume.service"), "/usr/lib/systemd/system/dmz-provision-resume.service")
    vm.put(name, os.path.join(REPO, "packaging/arch/dmzd.service"), "/usr/lib/systemd/system/dmzd.service")  # R-ALERT-11: its address families
    # the package's directories as this checkout has them: the base image's 1.40.77 package predates /var/lib/dmz/ha (2.5.15, R-HA-59), and keepalived
    # 2.4.3 hangs in `keepalived -t` on a track_file in a missing directory beside vrrp_no_swap (V10, 2026-12-30)
    vm.put(name, os.path.join(REPO, "packaging/arch/dmzd.tmpfiles"), "/usr/lib/tmpfiles.d/dmzd.conf")
    sh(name, "systemd-tmpfiles --create /usr/lib/tmpfiles.d/dmzd.conf >/dev/null 2>&1; systemctl daemon-reload && dmzctl journal on >/dev/null")


def reboot(name):
    sh(name, "(sleep 1; systemctl reboot) >/dev/null 2>&1 &", 15)
    time.sleep(20)
    if not vm.wait_agent(name, 240):
        return False
    rc, st = 1, ""
    for _ in range(60):   # the boot has finished (no job waits): running or degraded
        rc, st = sh(name, "systemctl is-system-running", 15)
        if st.strip() in ("running", "degraded"):
            break
        time.sleep(3)
    return st.strip()


def active(name, *units):
    _, out = sh(name, "systemctl is-active " + " ".join(units) + " 2>&1", 30)
    return out.split()


def takeover(name, extra=""):
    return sh(name, f"dmzctl takeover --lan {LAN} --address {ADDR} {extra} 2>&1; echo rc=$?", 900)


def happy(name, sid, reboot_too=True):
    rc, out = takeover(name)
    _, st = sh(name, "dmzctl host status | sed -n 's/^state *//p'")
    if not rec(f"{sid}.confirmed", st.strip() == "confirmed", f"state={st.strip()!r} {out[-300:]!r}" if st.strip() != "confirmed" else ""):
        return
    shown = "Verified and confirmed" in out and "provisioning mode is on" in out
    rec(f"{sid}.console", shown, "the console shows the confirm and the webbs URL" + ("" if shown else f": {out[-600:]!r}"))
    _, links = sh(name, "ls /sys/class/net")
    rec(f"{sid}.names", "wan0" in links.split() and "lan0" in links.split(), links.replace("\n", " "))
    rec(f"{sid}.dmzd", active(name, "dmzd") == ["active"], "dmzd.service runs (R-CLI-72)")
    _, d = sh(name, "grep -c '^nameserver 10.0.2.3$' /etc/resolv.conf")
    rec(f"{sid}.dns", d.strip() == "1", "the box resolves through the WAN's DNS server, not resolved's public fallback (R-CLI-70)")
    _, code = sh(name, f"curl -sk -o /dev/null -w '%{{http_code}}' https://{IP}:8444/")
    rec(f"{sid}.webbs", code.strip() in ("200", "303"), f"webbs on {IP}:8444 answers http {code.strip()}")
    _, n = sh(name, "nft list chain inet dmz input | grep -c dmzd-provision")
    rec(f"{sid}.opening", n.strip() == "1", f"{n.strip()} opening(s)")
    rec(f"{sid}.installer", sh(name, "id installer")[0] == 0, "the installer account exists (R-SEC-46)")
    _, jr = sh(name, "dmzctl journal show")
    rec(f"{sid}.journal", "takeover" in jr and "verify" in jr, "the journal holds the takeover and its checks (R-LOG-12)")
    rc, out = sh(name, "sed -i 's/wan_to_local: \\[icmp\\]/wan_to_local: [icmp, ssh]/' /etc/dmz/dmzd.yml && dmzctl apply 2>&1 && dmzctl confirm 2>&1")
    _, n = sh(name, "nft list chain inet dmz input | grep -c dmzd-provision")
    rec(f"{sid}.apply", rc == 0 and n.strip() == "1", "an apply through dmzd keeps the opening and is confirmed (R-WEB-65)" if rc == 0 else out[-300:])
    if not reboot_too:
        return
    st = reboot(name)
    rec(f"{sid}.boot", st in ("running", "degraded"), f"the boot finished: {st!r} (R-CLI-68 time-wait-sync)")
    a = active(name, "sshd", "dmzd", "dmz-webbs", "dmz-provision-expire.timer", "dmz-installer-expire.timer")
    rec(f"{sid}.resume", a == ["active"] * 5, f"sshd dmzd webbs timers: {a} (R-CLI-73)")
    _, n = sh(name, "nft list chain inet dmz input | grep -c dmzd-provision")
    rec(f"{sid}.resume-opening", n.strip() == "1", f"{n.strip()} opening(s) after the reboot")
    rc, out = sh(name, "dmzctl provision off 2>&1")
    _, n = sh(name, "nft list chain inet dmz input | grep -c dmzd-provision")
    _, en = sh(name, "systemctl is-enabled dmz-provision-resume 2>&1")
    rec(f"{sid}.off", rc == 0 and n.strip() == "0" and sh(name, "id installer")[0] != 0 and en.strip() == "disabled",
        f"provision off: opening {n.strip()}, resume unit {en.strip()}")
    st = reboot(name)
    a = active(name, "sshd", "dmzd")
    _, w = sh(name, "systemctl is-active dmz-webbs; ip -br addr show wan0")
    rec(f"{sid}.clean-boot", st in ("running", "degraded") and a == ["active", "active"] and "wan0" in w and "inactive" in w,
        f"{st!r} {a} {w.strip()!r}")


def v1():
    boot("v1")
    happy("v1", "V1")


def v2():
    boot("v2")
    sh("v2", "systemctl mask --runtime --now sshd.service sshd.socket >/dev/null 2>&1")
    rc, out = takeover("v2")
    _, st = sh("v2", "dmzctl host status | sed -n 's/^state *//p'")
    rec("V2.rolled-back", st.strip() == "rolled-back", f"state={st.strip()!r}" + ("" if st.strip() == "rolled-back" else f" {out[-600:]!r}"))
    rec("V2.named-check", 'check "sshd" failed' in out, "the output names the failed check")
    _, a = sh("v2", "ip -br addr; ip route show default; sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.disable_ipv6")
    rec("V2.names", "eth0 " in a and "eth1 " in a and "wan0" not in a, a.replace("\n", " | "))
    rec("V2.wan", "10.0.2.15/24" in a and "default via 10.0.2.2 dev eth0" in a, "the WAN address and default route are back")
    rec("V2.sysctl", a.strip().endswith("0\n0") or a.split()[-2:] == ["0", "0"], "forwarding off, IPv6 on again")
    rec("V2.lo6", "::1/128" in a, "lo has ::1 again")
    rec("V2.dns", sh("v2", "getent hosts archlinux.org")[0] == 0, "name resolution works")
    _, f = sh("v2", "ls /etc/sysctl.d/90-dmz.conf /etc/modules-load.d/dmz.conf /etc/systemd/system/dmz-nic-tune.service 2>/dev/null | wc -l")
    rec("V2.files", f.strip() == "0", f"{f.strip()} of dmzd's boot files left")
    sh("v2", "systemctl unmask --runtime sshd.service sshd.socket; systemctl start sshd")


def v3():
    boot("v3")
    sh("v3", "printf '[Match]\\nMACAddress=52:54:00:aa:00:01\\n\\n[Network]\\nAddress=10.0.2.15/24\\nGateway=10.0.2.2\\nDNS=10.0.2.3\\n' "
             "> /etc/systemd/network/20-wan.network && networkctl reload && sleep 3 && ip route show default")
    sh("v3", "printf '192.0.2.10 pinned.example.net # admin\\n' >> /etc/hosts")
    happy("v3", "V3", reboot_too=False)
    _, h = sh("v3", "cat /etc/hosts; echo \"name=$(cat /proc/sys/kernel/hostname)\"; getent hosts pinned.example.net")
    name = h.split("name=")[1].split()[0] if "name=" in h else "?"
    rec("V3.hosts", h.count("192.0.2.10 pinned.example.net # admin") == 1 and "127.0.1.1 " + name in h and h.rstrip().endswith("pinned.example.net"),
        "the admin's /etc/hosts entry is kept beside dmzd's lines (R-CFG-64, report-143): " + h.strip().replace("\n", " | "))
    _, a = sh("v3", "ip -br addr show wan0; ip route show default")
    rec("V3.static", "10.0.2.15/24" in a and "default via 10.0.2.2 dev wan0" in a and "dhcp" not in a, a.replace("\n", " | "))
    _, d = sh("v3", "cat /etc/resolv.conf")
    rec("V3.dns", "nameserver 10.0.2.3" in d, f"the box resolves through its own DNS server, not resolved's public fallback (R-CLI-70, R-APPLY-40): {d.strip()!r}")


def v4():
    boot("v4")
    sh("v4", "nohup sh -c 'while :; do if curl -s -m 2 -o /dev/null http://10.0.2.2:8765/meta-data; then echo \"$(date +%s) ok\"; "
             "else echo \"$(date +%s) fail\"; fi; sleep 2; done' > /root/poll.log 2>&1 &")
    time.sleep(6)
    rc, out = takeover("v4")
    time.sleep(10)
    _, log = sh("v4", "cat /root/poll.log")
    lines = [ln.split() for ln in log.splitlines() if len(ln.split()) == 2]
    fails = [int(t) for t, r in lines if r == "fail"]
    tail_ok = len(lines) >= 3 and all(r == "ok" for _, r in lines[-3:])
    gap = (max(fails) - min(fails) + 2) if fails else 0
    rec("V4.poller", tail_ok, f"the poller works again after the takeover; it failed for about {gap} s ({len(fails)} of {len(lines)} fetches)")


FULL = """schema_version: 2
hostname: dmzvm
wan:
  match: {mac: "52:54:00:aa:00:01"}
  name: wan0
  mode: gateway
  address: dhcp
  dns: [10.0.2.3]
lan:
  match: {mac: "52:54:00:bb:00:01"}
  name: lan0
  address: 192.168.177.1/24
  domain: lan.example.net
  dhcp:
    enabled: true
    range: 192.168.177.100 - 192.168.177.199
  dns: {enabled: true}
firewall:
  lan_to_wan: allow
  wan_to_local: [icmp]
  lan_to_local: [ssh, dhcp, dns, icmp, api]
"""


def v5():
    boot("v5")
    rc, out = takeover("v5")
    _, st = sh("v5", "dmzctl host status | sed -n 's/^state *//p'")
    if not rec("V5.confirmed", st.strip() == "confirmed", f"state={st.strip()!r}"):
        return
    _, n = sh("v5", "nft list chain inet dmz input | grep -c dmzd-provision; test -f /var/lib/dmz/provision.json && echo state")
    rec("V5.provision", n.split()[:2] == ["1", "state"], "the takeover started provisioning" if n.split()[:2] == ["1", "state"] else out[-1200:])
    sh("v5", "cat > /root/full.yml <<'X'\n" + FULL + "X\n")
    rc, out = sh("v5", "dmzd-webbs install /root/full.yml --replace 2>&1 && dmzctl apply --check 2>&1 | tail -3 && dmzctl apply 2>&1 | tail -4 && dmzctl confirm 2>&1", 600)
    rec("V5.full-apply", rc == 0, "install --replace, apply --check, apply, confirm" if rc == 0 else out[-500:])
    a = active("v5", "dnsdist", "kea-dhcp4", "dmzd")
    rec("V5.services", a == ["active"] * 3, f"dnsdist kea-dhcp4 dmzd: {a}")
    rec("V5.box-dns", sh("v5", "getent hosts archlinux.org")[0] == 0, "the box resolves through its own resolver")
    _, n = sh("v5", "nft list chain inet dmz input | grep -c dmzd-provision")
    rec("V5.opening", n.strip() == "1", "the provisioning opening survived the full apply (R-WEB-65)")
    # the client: a second guest on the LAN hub, its WAN NIC down, DHCP on eth1
    boot("v5c", idx=2, push=False)
    sh("v5c", "ip link set eth0 down; rm -f /etc/systemd/network/20-wan.network; "
              "printf '[Match]\\nName=eth1\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-lan.network; "
              "systemctl restart systemd-networkd")
    addr = ""
    for _ in range(30):
        _, addr = sh("v5c", "ip -4 -br addr show eth1")
        if "192.168.177." in addr:
            break
        time.sleep(3)
    rec("V5.lease", "192.168.177.1" in addr and "/24" in addr, f"the client got {addr.split()[2] if len(addr.split()) > 2 else addr.strip()!r}")
    _, dns = sh("v5c", "resolvectl dns eth1")
    rec("V5.client-dns-server", "192.168.177.1" in dns, f"the lease names the box as the resolver: {dns.strip()!r}")
    rec("V5.client-resolves", sh("v5c", "getent hosts archlinux.org")[0] == 0, "the client resolves a name through the box")
    _, code = sh("v5c", "curl -s -m 10 -o /dev/null -w '%{http_code}' https://archlinux.org/")
    rec("V5.client-nat", code.strip() in ("200", "301", "302"), f"the client reaches the internet through the box's NAT: http {code.strip()}")
    # the apply restarted chrony a moment ago: doctor's time.sync is a defect until the clock is synchronised again
    rc, out = sh("v5", "dmzctl provision off 2>&1 && chronyc waitsync 30 0.5 >/dev/null 2>&1; dmzctl doctor 2>&1 | grep -E 'DEFECT|defect'", 180)
    rec("V5.off", rc == 0 and "0 defects" in out, "provision off, then doctor: " + out.strip()[-300:])
    stop_("v5c")


def v6():
    boot("v6")
    sh("v6", "rm -f /etc/systemd/network/20-wan.network; networkctl reload; sleep 2; ip -4 addr flush dev eth0; ip addr add 10.0.2.15/24 dev eth0; "
             "ip route replace default via 10.0.2.2 dev eth0 proto static; ip -6 addr add fec0::5054:ff:feaa:1/64 dev eth0 valid_lft 86400 preferred_lft 14400; printf 'nameserver 10.0.2.3\\n' > /run/systemd/resolve/resolv.conf; sleep 8")
    _, a = sh("v6", "ip -br addr show eth0; ip route show default")
    rec("V6.setup", "10.0.2.15/24" in a and "default via 10.0.2.2" in a and "fec0::" in a, a.replace("\n", " | "))
    sh("v6", "systemctl mask --runtime --now sshd.service sshd.socket >/dev/null 2>&1")
    rc, out = takeover("v6")
    _, st = sh("v6", "dmzctl host status | sed -n 's/^state *//p'")
    rec("V6.rolled-back", st.strip() == "rolled-back", f"state={st.strip()!r} " + out[-300:] if st.strip() != "rolled-back" else "")
    _, a = sh("v6", "ip -br addr show eth0; ip route show default")
    rec("V6.gateway", "10.0.2.15/24" in a and "default via 10.0.2.2 dev eth0" in a, "the static address and default gateway are back: " + a.replace("\n", " | "))
    rec("V6.verified", "1 static address" in out, "the rollback verified the static address (not 0)")


def v7():
    boot("v7")
    rc, out = takeover("v7")
    _, st = sh("v7", "dmzctl host status | sed -n 's/^state *//p'")
    if not rec("V7.confirmed", st.strip() == "confirmed", f"state={st.strip()!r}"):
        return
    boot("v7c", idx=2)  # the workstation: dmzd-tools is on the base image; the checkout's dmz-mcp and dmzctl are pushed below
    sh("v7c", "ip link set eth0 down; rm -f /etc/systemd/network/20-wan.network; "
              "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=192.168.177.50/24\\n' > /etc/systemd/network/30-lan.network; "
              "systemctl restart systemd-networkd; sleep 3; useradd -m op; su op -c 'ssh-keygen -q -t ed25519 -N \"\" -f ~/.ssh/id_dmz'")
    vm.put("v7c", os.path.join(BIN, "dmz-mcp"), "/usr/bin/dmz-mcp")
    vm.put("v7c", os.path.join(HERE, "guest/mcp_drive.py"), "/home/op/mcp_drive.py")
    _, pub = sh("v7c", "cat /home/op/.ssh/id_dmz.pub")
    sh("v7", "install -d -m 700 /root/.ssh && printf 'command=\"dmzd proxy --scope apply --name mcp\",restrict %s\\n' '" + pub.strip() + "' >> /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys")
    # the host key, checked by the operator once (here: copied from the firewall); StrictHostKeyChecking stays on
    _, hk = sh("v7", "cat /etc/ssh/ssh_host_ed25519_key.pub")
    sh("v7c", "chmod 755 /usr/bin/dmz-mcp; install -d -m 700 -o op -g op /home/op/.config/dmz; printf '192.168.177.1 %s\\n' '" + hk.strip() + "' > /home/op/.ssh/known_hosts; "
              "printf '{\"host\": \"root@192.168.177.1\", \"identity\": \"/home/op/.ssh/id_dmz\", \"allow_apply\": true}\\n' > /home/op/.config/dmz/mcp.json; "
              "chmod 600 /home/op/.config/dmz/mcp.json; chown -R op:op /home/op")
    rc, out = sh("v7c", "su op -c 'dmzctl --host root@192.168.177.1 --identity ~/.ssh/id_dmz status' 2>&1")
    rec("V7.dmzctl-host", rc == 0 and out.strip() != "", "dmzctl --host over the scoped key: " + out.strip().splitlines()[0][:120] if rc == 0 and out.strip() else out[-300:])
    _, cfg = sh("v7", "cat /etc/dmz/node.yml; grep -v '^schema_version' /etc/dmz/dmzd.yml")  # R-CLI-101: the pair, as one document for the change
    change = cfg.replace("wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]")
    sh("v7c", "cat > /home/op/change.yml <<'X'\n" + change + "X\nchown op /home/op/change.yml")
    _, res = sh("v7c", "cd /home/op && su op -c 'python3 mcp_drive.py change.yml' 2>&1", 300)
    steps = {}
    for ln in res.splitlines():
        try:
            d = json.loads(ln)
            steps[d["step"]] = d
        except ValueError:
            pass
    for st_ in ("initialize", "tools", "status", "validate", "plan", "apply", "confirm"):
        d = steps.get(st_, {"ok": False, "text": res[-400:]})
        rec(f"V7.mcp-{st_}", d["ok"], "" if d["ok"] else d["text"][-400:])
    _, ch = sh("v7", "nft list chain inet dmz input | grep -c 'tcp dport 22'; grep -c 'ssh:mcp' /var/log/dmz/api-audit.log")
    rec("V7.live", ch.split()[:1] != ["0"] and len(ch.split()) > 1 and ch.split()[1] != "0", f"the change is in the ruleset and the audit log names ssh:mcp: {ch.split()}")
    stop_("v7c")


def client(name, idx, addr=None):
    """A second guest on the LAN hub as a client: its WAN NIC down, eth1 by DHCP or a static address with the box as the gateway."""
    boot(name, idx=idx, push=False)
    net = f"Address={addr}\\nGateway=192.168.177.1\\nDNS=192.168.177.1" if addr else "DHCP=ipv4"
    sh(name, "ip link set eth0 down; rm -f /etc/systemd/network/20-wan.network; "
             f"printf '[Match]\\nName=eth1\\n\\n[Network]\\n{net}\\n' > /etc/systemd/network/30-lan.network; systemctl restart systemd-networkd; sleep 4")


def v8():
    boot("v8", hostfwd=("tcp:127.0.0.1:18080-:8080",))
    sh("v8", "printf '[Match]\\nMACAddress=52:54:00:aa:00:01\\n\\n[Network]\\nAddress=10.0.2.15/24\\nGateway=10.0.2.2\\nDNS=10.0.2.3\\n' "
             "> /etc/systemd/network/20-wan.network && networkctl reload && sleep 3")
    rc, out = takeover("v8")
    _, st = sh("v8", "dmzctl host status | sed -n 's/^state *//p'")
    if not rec("V8.confirmed", st.strip() == "confirmed", f"state={st.strip()!r}"):
        return
    # the change, as an operator makes it: edit gateway.yml, validate, apply --check, apply, confirm
    # R-CLI-101: the WAN is in node.yml, the firewall in dmzd.yml
    edit = ("python3 - <<'X'\nimport re\np='/etc/dmz/node.yml'\ns=open(p).read()\n"
            "s=s.replace('  gateway: 10.0.2.2\\n','  gateway: 10.0.2.2\\n  secondary: [10.0.2.16/24]\\n',1)\nopen(p,'w').write(s)\n"
            "p='/etc/dmz/dmzd.yml'\ns=open(p).read()\n"
            "s=s.replace('  lan_to_local: [ssh, icmp, api]\\n','  lan_to_local: [ssh, icmp, api]\\n  port_forwards:\\n    - {proto: tcp, port: 8080, to: 192.168.177.20, to_port: 80}\\n"
            "  snat:\\n    - {from: 192.168.177.20/32, wan_ip: 10.0.2.16}\\n',1)\nopen(p,'w').write(s)\nX\n")
    rc, out = sh("v8", edit + "dmzctl validate 2>&1 && dmzctl apply --check 2>&1 | tail -3 && dmzctl apply 2>&1 | tail -3 && dmzctl confirm 2>&1", 600)
    rec("V8.apply", rc == 0, "secondary WAN address, port forward and SNAT applied and confirmed" if rc == 0 else out[-600:])
    client("v8s", 2, "192.168.177.20/24")
    sh("v8s", "mkdir -p /srv/www && echo dmzvm-server > /srv/www/index.html && (nohup python3 -m http.server 80 --directory /srv/www >/dev/null 2>&1 &) ; sleep 2")
    got = ""
    for _ in range(10):
        r = subprocess.run(["curl", "-s", "-m", "5", "http://127.0.0.1:18080/"], capture_output=True, text=True)
        got = r.stdout.strip()
        if got == "dmzvm-server":
            break
        time.sleep(2)
    rec("V8.port-forward", got == "dmzvm-server", f"the internet side reaches the LAN server through tcp 8080: {got!r}")
    _, a = sh("v8", "ip -br addr show wan0")
    rec("V8.secondary", "10.0.2.16/24" in a, a.strip())
    rc, _ = sh("v8s", "curl -s -m 10 -o /dev/null http://10.0.2.2:8765/meta-data")
    _, cnt = sh("v8", "nft -a list ruleset | grep 'pinned: 192.168.177.20/32 -> 10.0.2.16'")
    pk = cnt.split("packets ")[1].split()[0] if "packets " in cnt else "0"
    rec("V8.snat", rc == 0 and pk != "0", f"the server's outbound traffic goes out pinned to 10.0.2.16 (rule counter {pk} packets; fetch rc {rc})")
    stop_("v8s")


X762 = """schema_version: 2
hostname: dmzvm
wan:
  match: {mac: "52:54:00:aa:00:01"}
  name: wan0
  mode: gateway
  address: dhcp
  dns: [10.0.2.3]
lan:
  match: {mac: "52:54:00:bb:00:01"}
  name: lan0
  address: 192.168.177.1/24
  domain: lan.example.net
  remote_networks: [10.60.0.0/16]
  dhcp:
    enabled: true
    range: 192.168.177.100 - 192.168.177.150
    relay_subnets:
      - subnet: 10.50.1.0/24
        range: 10.50.1.100 - 10.50.1.150
        via: 192.168.177.2
        gateway: 10.50.1.1
        options: {dns_servers: [192.168.177.1]}
  dns: {enabled: true, register_leases: true}
routing:
  router_id: 192.168.177.1
  bgp:
    enabled: true
    asn: 65001
    neighbors:
      - name: core
        address: 192.168.177.2
        asn: 65100
        source: lan0
        import: bgp-in
        redistribute: [connected]
  filters:
    - name: bgp-in
      rules:
        - {match: 10.60.0.0/16, ge: 16, le: 24, action: accept}
firewall:
  lan_to_wan: allow
  wan_to_local: [icmp]
  lan_to_local: [ssh, dhcp, dns, icmp, api]
"""

ROUTER_BIRD = """router id 192.168.177.2;
protocol device {}
protocol direct { ipv4; interface "dum0", "dum1"; }
protocol kernel { ipv4 { export where source = RTS_BGP; }; }
protocol bgp fw {
  local 192.168.177.2 as 65100;
  neighbor 192.168.177.1 as 65001;
  ipv4 { import all; export where source = RTS_DEVICE; };
}
"""


ROUTER14_BIRD = """router id 10.30.0.4;
protocol device {}
protocol direct { ipv4; interface "dum0", "dum1"; }
protocol kernel { ipv4 { export where source = RTS_BGP; }; }
protocol bgp fwa {
  local 10.30.0.4 as 65100;
  neighbor 10.30.0.2 as 65001;
  ipv4 { import all; export where source = RTS_DEVICE; };
}
protocol bgp fwb {
  local 10.30.0.4 as 65100;
  neighbor 10.30.0.3 as 65001;
  ipv4 { import all; export where source = RTS_DEVICE; };
}
"""


def v9():
    boot("v9")
    rc, out = takeover("v9")
    _, st = sh("v9", "dmzctl host status | sed -n 's/^state *//p'")
    if not rec("V9.confirmed", st.strip() == "confirmed", f"state={st.strip()!r}"):
        return
    sh("v9", "cat > /root/x762.yml <<'X'\n" + X762 + "X\n")
    rc, out = sh("v9", "dmzd-webbs install /root/x762.yml --replace 2>&1 && dmzctl apply 2>&1 | tail -3 && dmzctl confirm 2>&1", 900)
    rec("V9.apply", rc == 0, "BGP, relay subnet, remote networks and lease names applied and confirmed" if rc == 0 else out[-800:])
    # the router: eth0 on the firewall's LAN, eth1 the relayed segment; two dummy networks it announces
    boot("v9r", idx=3, push=False, wan=False, lans=(12345, 12346))
    sh("v9r", "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
              "printf '[Match]\\nName=eth0\\n\\n[Network]\\nAddress=192.168.177.2/24\\nGateway=192.168.177.1\\nDNS=192.168.177.1\\n' > /etc/systemd/network/30-up.network; "
              "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=10.50.1.1/24\\nDHCPServer=yes\\n\\n[DHCPServer]\\nRelayTarget=192.168.177.1\\n' > /etc/systemd/network/31-down.network; "
              "systemctl restart systemd-networkd; ip link add dum0 type dummy; ip link add dum1 type dummy; ip addr add 10.60.1.1/24 dev dum0; "
              "ip addr add 10.60.2.1/24 dev dum1; ip link set dum0 up; ip link set dum1 up; sleep 3")
    sh("v9r", "cat > /etc/bird.conf <<'X'\n" + ROUTER_BIRD + "X\nsystemctl restart bird")
    est = ""
    for _ in range(30):
        _, est = sh("v9", "birdc show protocols 2>&1 | grep -i core")
        if "Established" in est:
            break
        time.sleep(3)
    rec("V9.bgp", "Established" in est, est.strip())
    _, rt = sh("v9", "sleep 5; ip route | grep '10.60'")
    rec("V9.nested-routes", "10.60.1.0/24 via 192.168.177.2" in rt and "10.60.2.0/24 via 192.168.177.2" in rt, rt.strip().replace("\n", " | "))
    rc, _ = sh("v9r", "curl -s -m 10 --interface 10.60.2.1 -o /dev/null http://10.0.2.2:8765/meta-data")
    rec("V9.nested-egress", rc == 0, "a nested network (10.60.2.1) reaches the WAN side through the firewall (remote_networks are masqueraded)")
    # the relayed client
    boot("v9c", idx=4, push=False, wan=False, lans=(12346,))
    sh("v9c", "hostnamectl set-hostname relayclient; rm -f /etc/systemd/network/20-wan.network; "
              "printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-lan.network; systemctl restart systemd-networkd")
    addr = ""
    for _ in range(40):
        _, addr = sh("v9c", "ip -4 -br addr show eth0")
        if "10.50.1." in addr:
            break
        time.sleep(3)
    rec("V9.relay-lease", "10.50.1.1" in addr, f"the client behind the relay got {addr.split()[2] if len(addr.split()) > 2 else addr.strip()!r}")
    rec("V9.relay-client-dns", sh("v9c", "getent hosts archlinux.org")[0] == 0, "the relayed client resolves through the firewall")
    rc, _ = sh("v9c", "curl -s -m 10 -o /dev/null https://archlinux.org/")
    rec("V9.relay-client-nat", rc == 0, "the relayed client reaches the internet")
    ip = addr.split()[2].split("/")[0] if len(addr.split()) > 2 else "?"
    got = ""
    for _ in range(15):
        _, got = sh("v9", "getent hosts relayclient.lan.example.net")
        if ip in got:
            break
        time.sleep(2)
    rec("V9.lease-name", ip in got, f"relayclient.lan.example.net -> {got.strip()!r} (lease {ip})")
    stop_("v9c", "v9r")


def ha_cfg(node, extra=False, grow=False):
    me, peer = (1, 2) if node == "a" else (2, 1)
    x = ""
    if extra:
        x = ("  port_forwards:\n    - {proto: tcp, port: 8080, to: 10.20.0.150, to_port: 80, wan_ip: 203.0.113.5}\n"
             "  snat:\n    - {from: 10.20.0.150/32, wan_ip: 203.0.113.5}\n")
    lan0 = (f'match: {{mac: "52:54:00:bb:00:0{me}"}}\nname: lan0\naddress: 10.20.0.{me + 1}/24\ndomain: lan.example.net\n'
            'dhcp:\n  enabled: true\n  range: 10.20.0.100 - 10.20.0.149\n  reservations:\n'
            '    - {hostname: web, mac: "52:54:00:aa:00:04", ip: 10.20.0.150}\ndns: {enabled: true}\n')
    if not grow:
        lan_block = "lan:\n" + "".join("  " + ln + "\n" for ln in lan0.splitlines())
    else:   # V14: the pair grows a second zone, where a BGP router sits with nested networks behind it
        core = (f'match: {{mac: "52:54:00:dd:00:0{me}"}}\nname: core\naddress: 10.30.0.{me + 1}/24\nremote_networks: [10.60.0.0/16]\ndhcp: {{enabled: false}}\n')
        lan_block = "lan:\n" + "".join(("  - " if i == 0 else "    ") + ln + "\n" for blk in (lan0, core) for i, ln in enumerate(blk.splitlines()))
        x += ("  zones:\n    - {from: lan0, to: core, action: allow}\n"
              "routing:\n  router_id: 10.30.0.%d\n  bgp:\n    enabled: true\n    asn: 65001\n    neighbors:\n"
              "      - {name: core, address: 10.30.0.4, asn: 65100, source: core, import: bgp-in, redistribute: [connected]}\n"
              "  filters:\n    - name: bgp-in\n      rules:\n        - {match: 10.60.0.0/16, ge: 16, le: 24, action: accept}\n" % (me + 1))
    zones = "    zones:\n      core: [10.30.0.1/24]\n" if grow else ""
    return f"""schema_version: 2
hostname: fw-{node}
wan:
  match: {{mac: "52:54:00:aa:00:0{me}"}}
  name: wan0
  mode: gateway
  address: 203.0.113.{2 if me == 1 else 4}/29
  gateway: 203.0.113.1
  dns: [10.0.2.3]
{lan_block}ha:
  enabled: true
  role: {"primary" if node == "a" else "secondary"}
  interface:
    match: {{mac: "52:54:00:cc:00:0{me}"}}
    name: ha0
    address: 192.168.255.{me}/30
  peer: 192.168.255.{peer}
  vip:
    wan: 203.0.113.3/29
    lan: 10.20.0.1/24
{"    secondary: [203.0.113.5/29]" + chr(10) if extra else ""}{zones}  vrid: 10
  auth_pass_file: /etc/dmz/ha/vrrp.secret
  sync_key_file: /etc/dmz/ha/sync.key
  preempt: true
firewall:
  lan_to_wan: allow
  wan_to_local: [icmp]
  lan_to_local: [ssh, dhcp, dns, icmp]
{x}"""


def v10():
    # the ISP: eth0 the internet (qemu user net), eth1 the WAN segment of the pair
    boot("v10i", idx=5, push=False, lans=(12350,))
    sh("v10i", "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
               "printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-up.network; "
               "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=203.0.113.1/29\\n' > /etc/systemd/network/31-wan.network; "
               "systemctl restart systemd-networkd; sleep 4; nft add table ip nat; "
               "nft add chain ip nat post '{ type nat hook postrouting priority 100; }'; nft add rule ip nat post oifname eth0 masquerade; "
               "mkdir -p /srv && cd /srv && (nohup python3 -m http.server 9000 > /root/isp-http.log 2>&1 &)")
    for n, idx in (("a", 1), ("b", 2)):
        name = "v10" + n
        boot(name, idx=idx, wan=False, lans=(12350, 12345, 12351))
        sh(name, f"rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nAddress=203.0.113.{2 if idx == 1 else 4}/29\\n"
                 "Gateway=203.0.113.1\\nDNS=10.0.2.3\\n' > /etc/systemd/network/20-wan.network; systemctl restart systemd-networkd; sleep 3; "
                 "install -d -m 700 /etc/dmz/ha; printf dmzvm01 > /etc/dmz/ha/vrrp.secret; "
                 "printf 0123456789abcdef0123456789abcdef0123456789abcdef > /etc/dmz/ha/sync.key; chmod 600 /etc/dmz/ha/vrrp.secret /etc/dmz/ha/sync.key")
        sh(name, "cat > /etc/dmz/gateway.yml <<'X'\n" + ha_cfg(n) + "X\nchmod 600 /etc/dmz/gateway.yml")
        rc, out = sh(name, "dmzctl validate 2>&1 && dmzctl host takeover --rename-links --auto-confirm 2>&1 | tail -5", 900)
        _, st = sh(name, "dmzctl host status | sed -n 's/^state *//p'")
        rec(f"V10.{n}-confirmed", st.strip() == "confirmed", f"state={st.strip()!r}" + ("" if st.strip() == "confirmed" else " " + out[-500:]))
    time.sleep(10)
    _, a = sh("v10a", "ip -br addr show wan0; ip -br addr show lan0")
    _, b = sh("v10b", "ip -br addr show wan0; ip -br addr show lan0")
    rec("V10.vips-on-master", "203.0.113.3/29" in a and "10.20.0.1/24" in a and "203.0.113.3" not in b, f"a: {a.split()} b: {b.split()}")
    boot("v10c", idx=4, push=False, wan=False, lans=(12345,))
    sh("v10c", "rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-lan.network; "
               "systemctl restart systemd-networkd; mkdir -p /srv/www && echo dmzvm-web > /srv/www/index.html && (nohup python3 -m http.server 80 --directory /srv/www >/dev/null 2>&1 &)")
    addr = ""
    for _ in range(40):
        _, addr = sh("v10c", "ip -4 -br addr show eth0; ip route show default")
        if "10.20.0.150" in addr and "via 10.20.0.1" in addr:
            break
        time.sleep(3)
    rec("V10.client-lease", "10.20.0.150" in addr and "via 10.20.0.1" in addr, "the reserved lease, the LAN VIP as gateway: " + addr.replace("\n", " | "))
    rec("V10.client-internet", sh("v10c", "curl -s -m 10 -o /dev/null https://archlinux.org/")[0] == 0, "the client reaches the internet through the VIP")
    sh("v10a", "systemctl stop keepalived")
    moved = ""
    for _ in range(15):
        _, moved = sh("v10b", "ip -br addr show wan0; ip -br addr show lan0")
        if "203.0.113.3/29" in moved and "10.20.0.1/24" in moved:
            break
        time.sleep(2)
    rec("V10.failover", "203.0.113.3/29" in moved and "10.20.0.1/24" in moved, "the VIPs moved to fw-b: " + " ".join(moved.split()))
    rec("V10.client-after-failover", sh("v10c", "curl -s -m 10 -o /dev/null https://archlinux.org/")[0] == 0, "the client keeps working through fw-b")
    sh("v10a", "systemctl start keepalived")
    back = ""
    for _ in range(20):
        _, back = sh("v10a", "ip -br addr show wan0")
        if "203.0.113.3/29" in back:
            break
        time.sleep(2)
    rec("V10.preempt", "203.0.113.3/29" in back, "fw-a takes the VIPs back (preempt)")
    # the operations: an extra WAN VIP, a port forward on it, an SNAT through it, on both nodes
    for n in ("a", "b"):
        name = "v10" + n
        sh(name, "cat > /etc/dmz/gateway.yml <<'X'\n" + ha_cfg(n, extra=True) + "X\n")
        rc, out = sh(name, "dmzctl validate 2>&1 && dmzctl apply 2>&1 | tail -3 && dmzctl confirm 2>&1", 600)
        rec(f"V10.{n}-extra-apply", rc == 0, "extra VIP, port forward and SNAT applied and confirmed" if rc == 0 else out[-500:])
    time.sleep(5)
    _, a = sh("v10a", "ip -br addr show wan0")
    rec("V10.extra-vip", "203.0.113.5/29" in a, "the extra VIP is on the master: " + a.strip())
    _, got = sh("v10i", "curl -s -m 10 http://203.0.113.5:8080/")
    rec("V10.vip-port-forward", got.strip() == "dmzvm-web", f"the ISP reaches the client's web server on the extra VIP: {got.strip()!r}")
    sh("v10c", "curl -s -m 10 -o /dev/null http://203.0.113.1:9000/")
    _, log = sh("v10i", "tail -3 /root/isp-http.log")
    rec("V10.vip-snat", "203.0.113.5" in log, "the ISP sees the client's traffic from the extra VIP: " + log.strip().splitlines()[-1][:80] if log.strip() else "no request logged")
    stop_("v10c", "v10b", "v10a", "v10i")


def v33():
    """Q-HA-60, R-HA-59: the persistent hold on V10's VIP pair. fw-a, the master, is held: the VIPs move to fw-b; a reboot keeps fw-a held; with
    fw-b's keepalived stopped fw-a is alone and still takes nothing (maintenance, R-HA-6, would take them: -80 does not matter to a lone node);
    the release needs the host name typed, and then fw-a takes the VIPs back."""
    boot("v33i", idx=5, push=False, lans=(12350,))
    sh("v33i", "rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=203.0.113.1/29\\n' > "
               "/etc/systemd/network/31-wan.network; systemctl restart systemd-networkd")
    for n, idx in (("a", 1), ("b", 2)):
        name = "v33" + n
        boot(name, idx=idx, wan=False, lans=(12350, 12345, 12351))
        vm.put(name, os.path.join(REPO, "packaging/arch/dmzd.tmpfiles"), "/usr/lib/tmpfiles.d/dmzd.conf")  # as the package installs it
        sh(name, "systemd-tmpfiles --create /usr/lib/tmpfiles.d/dmzd.conf; "
                 f"rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nAddress=203.0.113.{2 if idx == 1 else 4}/29\\n"
                 "Gateway=203.0.113.1\\n' > /etc/systemd/network/20-wan.network; systemctl restart systemd-networkd; sleep 3; "
                 "install -d -m 700 /etc/dmz/ha; printf dmzvm01 > /etc/dmz/ha/vrrp.secret; "
                 "printf 0123456789abcdef0123456789abcdef0123456789abcdef > /etc/dmz/ha/sync.key; chmod 600 /etc/dmz/ha/vrrp.secret /etc/dmz/ha/sync.key")
        sh(name, "cat > /etc/dmz/gateway.yml <<'X'\n" + ha_cfg(n) + "X\nchmod 600 /etc/dmz/gateway.yml")
        rc, out = sh(name, "dmzctl validate 2>&1 && dmzctl host takeover --rename-links --auto-confirm 2>&1 | tail -5", 900)
        _, st = sh(name, "dmzctl host status | sed -n 's/^state *//p'")
        rec(f"V33.{n}-confirmed", st.strip() == "confirmed", f"state={st.strip()!r}" + ("" if st.strip() == "confirmed" else " " + out[-500:]))
    _, d = sh("v33a", "stat -c '%a %U' /var/lib/dmz/ha")
    rec("V33.dir", d.strip() == "700 root", f"the tmpfiles line made /var/lib/dmz/ha: {d.strip()!r}")

    def vips(name):
        _, o = sh(name, "ip -br addr show wan0; ip -br addr show lan0; cat /run/dmz/ha.state")
        return ("203.0.113.3/29" in o) + ("10.20.0.1/24" in o), " ".join(o.split())

    def wait(name, want, secs):
        t0, got, o = time.time(), -1, ""
        while time.time() - t0 < secs:
            got, o = vips(name)
            if got == want:
                break
            time.sleep(1)
        return got == want, time.time() - t0, o

    ok, _, o = wait("v33a", 2, 30)
    rec("V33.master", ok, "fw-a holds both VIPs: " + o)
    _, out = sh("v33a", "dmzctl ha hold on 2>&1")
    ok, el, o = wait("v33a", 0, 20)
    okb, _, ob = wait("v33b", 2, 20)
    rec("V33.hold-moves", ok and okb, f"held: fw-a gave the VIPs up after {el:.1f}s ({o}); fw-b: {ob}; {out.strip()[-160:]}")
    _, st = sh("v33a", "cat /run/dmz/ha.state; dmzctl ha status 2>&1 | grep -c 'hold         ON'; dmzctl doctor 2>&1 | grep 'ha.vrrp'")
    rec("V33.status", st.startswith("FAULT") and "\n1\n" in st and "held" in st, " | ".join(st.split("\n")))
    _, motd = sh("v33a", "dmzctl motd")
    rec("V33.motd", "HELD" in motd, motd.strip().splitlines()[-1] if motd.strip() else "no motd")
    rec("V33.reboot", reboot("v33a") in ("running", "degraded"), "fw-a rebooted")
    time.sleep(15)  # keepalived up for a while: a held node must still hold nothing
    got, o = vips("v33a")
    _, f = sh("v33a", "cat /var/lib/dmz/ha/hold")
    rec("V33.after-reboot", got == 0 and o.endswith("FAULT") and f.strip() == "1", "after the reboot fw-a is still held: " + o)
    sh("v33b", "systemctl stop keepalived")
    time.sleep(15)
    got, o = vips("v33a")
    rec("V33.alone", got == 0, "fw-b's keepalived stopped: fw-a, alone and held, takes nothing: " + o)
    sh("v33b", "systemctl start keepalived")
    wait("v33b", 2, 20)
    rc, out = sh("v33a", "echo fw-x | dmzctl ha hold off 2>&1")
    rec("V33.wrong-name", rc != 0 and "not confirmed" in out and sh("v33a", "cat /var/lib/dmz/ha/hold")[1].strip() == "1", out.strip()[-160:])
    _, host = sh("v33a", "uname -n")
    rc, out = sh("v33a", f"echo {host.strip()} | dmzctl ha hold off 2>&1")
    ok, el, o = wait("v33a", 2, 30)
    rec("V33.release", rc == 0 and ok, f"released with the host name {host.strip()!r}: fw-a took the VIPs back after {el:.1f}s: {o}" + ("" if rc == 0 else " " + out.strip()[-200:]))
    if not ok:
        print(sh("v33a", "cat /var/lib/dmz/ha/hold /run/dmz/ha.maint; ls -la /var/lib/dmz/ha; journalctl -b -u keepalived --no-pager | tail -40")[1])
    stop_("v33b", "v33a", "v33i")


def v26(cold=False):
    """Disk loss on a VIP pair (owner, 2026-12-10: "If we lose disk, can we still successfully failover?"; Q-HA-52, Q-HA-53). A pair as V10,
    keepalived as dmzd renders it. The referee is the ISP: every half second it ARPs the WAN VIP and logs the MACs that answer (two MACs: two
    holders), so a guest whose disk hangs cannot hold up the measurement. A: the master's disk throttled to a hang (1 byte a second, $V26_BPS:
    no write completes; 512 in the first run, 2026-12-11, which journald rode out in the page cache) for 60 s, nothing else happening. B: the backup's disk the same, then the master paused (as a power loss): does the backup take over?
    C: the master's disk removed (drive_del: every I/O fails), then 60 s. Recorded, not judged: these are the findings Q-HA-52 and Q-HA-53 are for."""
    boot("v26i", idx=5, push=False, lans=(12396,))
    sh("v26i", "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
               "printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-up.network; "
               "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=203.0.113.1/29\\n' > /etc/systemd/network/31-wan.network; "
               "systemctl restart systemd-networkd; sleep 4")
    for n, idx in (("a", 1), ("b", 2)):
        name = "v26" + n
        boot(name, idx=idx, wan=False, lans=(12396, 12397, 12398))
        sh(name, f"rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nAddress=203.0.113.{2 if idx == 1 else 4}/29\\n"
                 "Gateway=203.0.113.1\\nDNS=10.0.2.3\\n' > /etc/systemd/network/20-wan.network; systemctl restart systemd-networkd; sleep 3; "
                 "install -d -m 700 /etc/dmz/ha; printf dmzvm01 > /etc/dmz/ha/vrrp.secret; "
                 "printf 0123456789abcdef0123456789abcdef0123456789abcdef > /etc/dmz/ha/sync.key; chmod 600 /etc/dmz/ha/vrrp.secret /etc/dmz/ha/sync.key")
        sh(name, "cat > /etc/dmz/gateway.yml <<'X'\n" + ha_cfg(n) + "X\nchmod 600 /etc/dmz/gateway.yml")
        rc, out = sh(name, "dmzctl validate 2>&1 && dmzctl host takeover --rename-links --auto-confirm 2>&1 | tail -5", 900)
        _, st = sh(name, "dmzctl host status | sed -n 's/^state *//p'")
        rec(f"V26.{n}-confirmed", st.strip() == "confirmed", f"state={st.strip()!r}" + ("" if st.strip() == "confirmed" else " " + out[-500:]))
    _, opts = sh("v26a", "systemctl show keepalived -p ExecStart --value | head -c 200; cat /etc/sysconfig/keepalived 2>/dev/null | grep -v '^#'")
    rec("V26.keepalived-options", True, "keepalived as started: " + " ".join(opts.split()))
    time.sleep(10)
    # the referee: MACs answering for the WAN VIP, every half second
    sh("v26i", "nohup sh -c 'while :; do echo \"$(date +%s.%N) $(arping -c 2 -w 1 -I eth1 203.0.113.3 2>/dev/null | grep -o \"\\[[0-9A-Fa-f:]*\\]\" | sort -u | tr -d \"[]\" | tr \"\\n\" \" \")\"; done' > /root/ref.log 2>&1 &")
    time.sleep(5)

    def window(t0, t1):
        _, log = sh("v26i", f"awk '$1 >= {t0} && $1 <= {t1}' /root/ref.log")
        rows = [ln.split() for ln in log.splitlines() if ln.strip()]
        n = len(rows) or 1
        dual = sum(1 for r in rows if len(r) > 2)
        none = sum(1 for r in rows if len(r) == 1)
        macs = sorted({m for r in rows for m in r[1:]})
        return f"{len(rows)} samples: {dual} with two holders, {none} with none, MACs seen {macs}", dual, none, rows

    def guest_now():
        _, t = sh("v26i", "date +%s.%N")
        return float(t.strip() or 0)

    def drive(name):
        for b in vm.qmp(name, "query-block"):
            if b.get("inserted"):
                return b["device"] or b["qdev"]
        return None

    def throttle(name, on):
        d = drive(name)
        v = dict(bps=int(os.environ.get("V26_BPS", "1")), iops=1) if on else dict(bps=0, iops=0)   # 1 byte a second: no write completes
        vm.qmp(name, "block_set_io_throttle", device=d, bps_rd=0, bps_wr=0, iops_rd=0, iops_wr=0, **v)

    r0 = window(guest_now() - 5, guest_now())
    rec(("V27" if cold else "V26") + ".referee", r0[1] == 0 and r0[2] == 0 and "52:54:00:aa:00:01" in r0[0].lower(), "before: " + r0[0])
    if cold:
        v27_cold(window, guest_now, throttle)
        stop_("v26b", "v26a", "v26i")
        return
    # A
    t = guest_now()
    hang = int(os.environ.get("V26_HANG", "60"))   # 360 crosses journald's SyncIntervalSec (5 min), when it fsyncs
    throttle("v26a", True)
    time.sleep(hang)
    throttle("v26a", False)
    time.sleep(10)
    ra = window(t, guest_now())
    rec("V26.A-master-disk-hung", True, f"the master's disk at 1 IO and {os.environ.get('V26_BPS', '1')} bytes a second for {hang} s: " + ra[0])
    time.sleep(20)
    # B
    bhang = int(os.environ.get("V26_BHANG", "5"))   # how long the backup's disk hangs before the master is lost (330: past journald's sync)
    throttle("v26b", True)
    time.sleep(bhang)
    t = guest_now()
    vm.qmp("v26a", "stop")
    time.sleep(40)
    rb = window(t, guest_now())
    took = any("52:54:00:aa:00:02" in " ".join(r).lower() for r in rb[3])
    rec("V26.B-backup-disk-hung-master-lost", True, f"the backup's disk hung {bhang} s, then the master paused 40 s: the backup {'took over' if took else 'did NOT take over'}; " + rb[0])
    throttle("v26b", False)
    time.sleep(15)
    rb2 = window(guest_now() - 10, guest_now())
    rec("V26.B-after-unthrottle", True, "10 s after the backup's disk came back: " + rb2[0])
    vm.qmp("v26a", "cont")
    time.sleep(30)
    # C
    t = guest_now()
    try:
        vm.qmp("v26a", "human-monitor-command", **{"command-line": f"drive_del {drive('v26a')}"})
        gone = "removed"
    except Exception as e:  # noqa: BLE001
        gone = f"not removed: {e}"
    time.sleep(60)
    rc_ = window(t, guest_now())
    rec("V26.C-master-disk-removed", True, f"the master's disk {gone}, 60 s: " + rc_[0])
    _, st = sh("v26b", "cat /run/dmz/ha.state; ip -br addr show wan0")
    rec("V26.C-backup-view", True, "fw-b: " + " ".join(st.split()))
    stop_("v26b", "v26a", "v26i")


# the programs and libraries a transition runs on the backup (notify.sh and what it calls): evicted from the page cache in V27
V27_EVICT = ("sync; echo 3 > /proc/sys/vm/drop_caches; "
             "L=$(for b in dmzctl conntrackd ip awk bash dash systemctl date tail head mv cat mkdir; do x=$(command -v $b) && echo $x && "
             "ldd $x 2>/dev/null | awk '/=> \\//{print $3} /^\\t\\//{print $1}'; done; ls /usr/lib/dmz/ha/*.sh /bin/sh); "
             "for f in $L; do f=$(readlink -f $f); [ -f $f ] && dd if=$f iflag=nocache count=0 status=none; done; "
             "fincore $(for f in $L; do readlink -f $f; done | sort -u) 2>/dev/null | sort -k1 -h | tail -6; grep -E '^Cached' /proc/meminfo")


V27_TRACE = r"""command -v strace >/dev/null || pacman -Sy --noconfirm --needed strace 2>&1 | tail -2
command -v strace >/dev/null || { echo "no strace"; exit 0; }
E=$(tr '\0' ' ' < /proc/$(cat /run/keepalived.pid)/environ)
T=trace=open,openat,execve,stat,newfstatat,lstat,access,faccessat,faccessat2,readlink,readlinkat,statx
env -i $E strace -f -qq -e $T -o /root/t1 /usr/lib/dmz/ha/notify.sh BACKUP >/dev/null 2>&1
env -i $E strace -f -qq -e $T -o /root/t2 /usr/bin/dmzctl conn nat-heal --check >/dev/null 2>&1
env -i $E strace -f -qq -e $T -o /root/t3 /usr/bin/conntrackd -C /etc/conntrackd/conntrackd.conf -s >/dev/null 2>&1
awk '{print $6}' /proc/$(pidof dmz-ha-guard)/maps | grep '^/' | sort -u > /root/held
cat /root/t1 /root/t2 /root/t3 | grep -o '"/[^"]*"' | tr -d '"' | grep -Ev '^/(proc|sys|run|dev|tmp)(/|$)' | sort -u |
while read -r f; do
  if [ -e "$f" ]; then r=$(readlink -f "$f"); if [ -d "$r" ]; then continue; fi; grep -qxF "$r" /root/held && continue; echo "NOT-HELD:$f"
  else echo "MISS:$f"; fi
done
echo "held=$(wc -l < /root/held)"
"""


def v27_ptree(name):
    """keepalived's process tree with what each process waits on, read through the guest agent's file calls only (no process is started)."""
    out = []
    gpid = vm.cat(name, "/run/dmz/ha-guard.pid", 40).strip()   # unused when absent: the guard's pid is found below
    held = set()

    def inodes(pid):
        got = {}
        for ln in vm.cat(name, f"/proc/{pid}/maps", 65536).splitlines():
            f = ln.split()
            if len(f) >= 6 and f[5].startswith("/"):
                got[f[4]] = f[5]
        return got

    def walk(pid, depth):
        if depth > 6:
            return
        cmd = vm.cat(name, f"/proc/{pid}/cmdline", 400).replace("\0", " ").strip()
        wchan = vm.cat(name, f"/proc/{pid}/wchan", 100).strip()
        sysf = vm.cat(name, f"/proc/{pid}/syscall", 200).strip().split(" ")
        sysc = sysf[0]
        if sysc in ("257", "2", "4", "6", "21", "89", "262", "332") and len(sysf) > 2:   # a path argument: openat/statx/newfstatat (2nd), open/stat/lstat/access/readlink (1st)
            addr = int(sysf[2] if sysc in ("257", "262", "332") else sysf[1], 16)
            sysc += "(" + vm.read_at(name, f"/proc/{pid}/mem", addr, 256).split(b"\0")[0].decode(errors="replace") + ")"
        stack = " < ".join(ln.split("]")[-1].strip().split("+")[0] for ln in vm.cat(name, f"/proc/{pid}/stack", 2000).splitlines()[:8])
        unheld = sorted({f"{p}#{i}" for i, p in inodes(pid).items() if i not in held}) if held else []
        out.append(f"[{pid} {cmd[:80]!r} wchan={wchan} sys={sysc} stack={stack} mapped-not-held={unheld}]")
        nthr = 0
        for ln in vm.cat(name, f"/proc/{pid}/status", 4000).splitlines():
            if ln.startswith("Threads:"):
                nthr = int(ln.split()[1])
        if nthr > 1:   # a Go program waits in one thread on another: each thread's own wait (tids follow the pid, mostly)
            for tid in range(int(pid) + 1, int(pid) + 3 * nthr + 10):
                tst = vm.cat(name, f"/proc/{pid}/task/{tid}/stack", 2000)
                if tst.startswith("<"):
                    continue
                tsf = vm.cat(name, f"/proc/{pid}/task/{tid}/syscall", 200).strip().split(" ")
                tsc = tsf[0]
                if tsc in ("257", "2", "4", "6", "21", "89", "262", "332") and len(tsf) > 2:
                    addr = int(tsf[2] if tsc in ("257", "262", "332") else tsf[1], 16)
                    tsc += "(" + vm.read_at(name, f"/proc/{pid}/mem", addr, 256).split(b"\0")[0].decode(errors="replace") + ")"
                if "futex" in tst or "ep_poll" in tst or "do_epoll_wait" in tst:
                    continue
                out.append(f"[thread {tid} sys={tsc} stack=" + " < ".join(x.split("]")[-1].strip().split("+")[0] for x in tst.splitlines()[:8]) + "]")
        for c in vm.cat(name, f"/proc/{pid}/task/{pid}/children", 400).split():
            if c.isdigit():
                walk(c, depth + 1)
    del gpid
    gp = vm.cat(name, "/sys/fs/cgroup/system.slice/dmz-ha-guard.service/cgroup.procs", 100).split()
    if gp and gp[0].isdigit():
        held = set(inodes(gp[0]))
        out.append(f"guard {gp[0]} maps {len(held)} files")
    kpid = vm.cat(name, "/run/keepalived.pid").strip()
    if kpid.isdigit():
        walk(kpid, 0)
    return " ".join(out)


def v27_cold(window, guest_now, throttle):
    """V27: B of V26 with a cold page cache (owner, 2026-12-11: "I was worried about that"). Every disk test before ran with the failover's
    programs cached; on a box under memory pressure they can be evicted, and with the disk hung the first exec of an evicted program blocks.
    The backup's page cache is emptied (drop_caches) and every program and library notify.sh runs is evicted (dd iflag=nocache), then its
    disk hangs and the master is paused. Measured: does keepalived move the VIPs (the referee), and how far does notify.sh get while the disk
    hangs (ha.state and the steps line, read through the guest agent: no process started in the guest), and after it comes back.
    R-HA-58 (Q-HA-55 C): the guard holds the failover's files in memory (mlock), which neither drop_caches nor iflag=nocache evicts, so
    notify.sh's MASTER step must finish while the disk still hangs (V27.cold-notify-finished, judged)."""
    # the backup must be a real BACKUP first: right after the takeover the guard's startup hold keeps it in FAULT (first run, 2026-12-11)
    t0, st0 = time.time(), ""
    while time.time() - t0 < 240:
        st0 = vm.cat("v26b", "/run/dmz/ha.state").strip()
        if st0 == "BACKUP":
            break
        time.sleep(5)
    rec("V27.backup-ready", st0 == "BACKUP", f"the backup is {st0!r} after {time.time() - t0:.0f} s")
    if st0 != "BACKUP":
        return
    # the operations journal (R-LOG-12) is on, as the bed switches it on in every guest: the failover's dmzctl writes its lines to the spool in
    # /run (Q-HA-57 B), never to the hung disk. V27_JOURNAL=0 runs with it off, as shipped.
    if os.environ.get("V27_JOURNAL") == "0":
        sh("v26b", "dmzctl journal off >/dev/null")
    time.sleep(10)
    pin = vm.cat("v26b", "/run/dmz/ha.pin").strip()
    try:
        pj = json.loads(pin)
    except ValueError:
        pj = {}
    rec("V27.pinned", bool(pj.get("files")) and not pj.get("failed"), f"the guard holds {pj.get('files')} files, {int(pj.get('bytes', 0)) >> 20} MiB, "
        f"{pj.get('links')} links, {pj.get('warm')} names kept warm; failed: {pj.get('failed')}" if pj else f"no pin status: {pin[:200]!r}")
    kpid = vm.cat("v26b", "/run/keepalived.pid").strip()
    env = vm.cat("v26b", f"/proc/{kpid}/environ", 4000).replace("\0", " ") if kpid else ""
    rec("V27.keepalived-env", "PATH=/usr/sbin:/usr/bin:/sbin:/bin" in env and "LC_ALL=C" in env and "TZ=" in env, "keepalived's environment (its scripts inherit it): "
        + " ".join(w for w in env.split() if w.startswith(("PATH=", "LC_", "LANG=", "TZ="))))
    # every path the transition's programs touch outside tmpfs and the kernel's file systems, with keepalived's own environment, against the
    # guard's pinned set: a path here and not pinned is a disk read a cold failover can wait on (R-HA-58)
    _, tr = sh("v26b", V27_TRACE, 300)
    rec("V27.trace", True, "paths the transition touches that the guard does not hold: " + " ".join(tr.split())[-1500:])
    _, ev = sh("v26b", V27_EVICT)
    rec("V27.evicted", True, "the backup's cache after the eviction (largest residents of the failover's files, then Cached): " + " | ".join(ev.split("\n")[-7:]))
    # R-HA-58: what cannot be locked (a name a lookup does not find, a link's text on btrfs) the guard looks up again every second; memory
    # pressure evicts, then the disk hangs. A hang within that second of a full cache drop is the residual the spec names.
    time.sleep(float(os.environ.get("V27_GAP", "3")))
    throttle("v26b", True)
    time.sleep(3)
    t = guest_now()
    vm.qmp("v26a", "stop")
    time.sleep(40)
    rb = window(t, guest_now())
    took = any("52:54:00:aa:00:02" in " ".join(r).lower() for r in rb[3])
    st = vm.cat("v26b", "/run/dmz/ha.state").strip()
    lg = vm.cat("v26b", "/run/dmz/keepalived.log", 4000)
    steps = [ln for ln in lg.splitlines() if "notify MASTER steps" in ln]
    rec("V27.stuck", True, "keepalived's processes while the disk hangs (pid, command, wchan, syscall, kernel stack): " + v27_ptree("v26b")[-3000:])
    rec("V27.cold-takeover", took and rb[1] == 0, f"disk hung, cache cold, master paused 40 s: the backup {'took over' if took else 'did NOT take over'}; "
        + rb[0] + f"; ha.state={st!r}; notify MASTER finished: {'yes: ' + steps[-1][-200:] if steps else 'no'}")
    rec("V27.cold-notify-finished", bool(steps) and st == "MASTER", "R-HA-58: notify.sh's MASTER step finished while the disk still hung" if steps and st == "MASTER"
        else f"notify.sh did not finish while the disk hung (ha.state={st!r})")
    rec("V27.cold-log-tail", True, " / ".join(lg.splitlines()[-8:])[-900:])
    throttle("v26b", False)
    time.sleep(20)
    st2 = vm.cat("v26b", "/run/dmz/ha.state").strip()
    lg2 = vm.cat("v26b", "/run/dmz/keepalived.log", 4000)
    steps2 = [ln for ln in lg2.splitlines() if "notify MASTER steps" in ln]
    rec("V27.after-disk-back", True, f"20 s after the disk came back: ha.state={st2!r}; notify MASTER: {steps2[-1][-260:] if steps2 else 'still not finished'}")
    if os.environ.get("V27_JOURNAL") != "0":   # Q-HA-57 B: the failover's journal lines are kept (spool, then the disk), none lost to the hang
        _, jo = sh("v26b", "dmzctl journal show 2>&1 | grep -c 'nat-heal' ; ls -la /run/dmz/journal-spool.jsonl* 2>&1 | tail -2")
        n = int((jo.split() or ["0"])[0]) if (jo.split() or ["x"])[0].isdigit() else 0
        rec("V27.journal-kept", n > 0, f"journal lines of the takeover's nat-heal: {n}; spool: {' '.join(jo.splitlines()[1:])[:200]}")
    vm.qmp("v26a", "cont")
    time.sleep(20)


def v14():
    """The VIP pair of the second field unit: it starts with one LAN (as V10), then grows a second zone with its own VIP (ha.vip.zones) where a BGP
    router sits with nested networks behind it; both nodes peer, the standby announces with a prepend, the master's failure keeps the routes."""
    boot("v14i", idx=5, push=False, lans=(12380,))
    sh("v14i", "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
               "printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-up.network; "
               "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=203.0.113.1/29\\n' > /etc/systemd/network/31-wan.network; "
               "systemctl restart systemd-networkd; sleep 4; nft add table ip nat; "
               "nft add chain ip nat post '{ type nat hook postrouting priority 100; }'; nft add rule ip nat post oifname eth0 masquerade; "
               "mkdir -p /srv && cd /srv && (nohup python3 -m http.server 9000 > /root/isp-http.log 2>&1 &)")
    for n, idx in (("a", 1), ("b", 2)):
        name = "v14" + n
        boot(name, idx=idx, wan=False, lans=(12380, 12381, 12382, 12383))   # wan, lan0, ha0, and the NIC of the zone that comes later
        sh(name, f"rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nAddress=203.0.113.{2 if idx == 1 else 4}/29\\n"
                 "Gateway=203.0.113.1\\nDNS=10.0.2.3\\n' > /etc/systemd/network/20-wan.network; systemctl restart systemd-networkd; sleep 3; "
                 "install -d -m 700 /etc/dmz/ha; printf dmzvm01 > /etc/dmz/ha/vrrp.secret; "
                 "printf 0123456789abcdef0123456789abcdef0123456789abcdef > /etc/dmz/ha/sync.key; chmod 600 /etc/dmz/ha/vrrp.secret /etc/dmz/ha/sync.key")
        sh(name, "cat > /etc/dmz/gateway.yml <<'X'\n" + ha_cfg(n) + "X\nchmod 600 /etc/dmz/gateway.yml")
        rc, out = sh(name, "dmzctl validate 2>&1 && dmzctl host takeover --rename-links --auto-confirm 2>&1 | tail -5", 900)
        _, st = sh(name, "dmzctl host status | sed -n 's/^state *//p'")
        if not rec(f"V14.{n}-confirmed", st.strip() == "confirmed", f"state={st.strip()!r}" + ("" if st.strip() == "confirmed" else " " + out[-500:])):
            return
    boot("v14c", idx=4, push=False, wan=False, lans=(12381,))
    sh("v14c", "rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-lan.network; "
               "systemctl restart systemd-networkd")
    addr = ""
    for _ in range(40):
        _, addr = sh("v14c", "ip -4 -br addr show eth0; ip route show default")
        if "10.20.0.150" in addr and "via 10.20.0.1" in addr:
            break
        time.sleep(3)
    rec("V14.one-subnet", "10.20.0.150" in addr and sh("v14c", "curl -s -m 10 -o /dev/null https://archlinux.org/")[0] == 0,
        "the pair serves its one LAN: " + addr.replace("\n", " | "))
    # the router on the new zone: peers with both nodes' own addresses, announces two nested networks, its default route is the zone's VIP
    boot("v14r", idx=6, push=False, wan=False, lans=(12383,))
    sh("v14r", "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
               "printf '[Match]\\nName=eth0\\n\\n[Network]\\nAddress=10.30.0.4/24\\nGateway=10.30.0.1\\n' > /etc/systemd/network/30-up.network; "
               "systemctl restart systemd-networkd; ip link add dum0 type dummy; ip link add dum1 type dummy; ip addr add 10.60.1.1/24 dev dum0; "
               "ip addr add 10.60.2.1/24 dev dum1; ip link set dum0 up; ip link set dum1 up; sleep 3")
    sh("v14r", "cat > /etc/bird.conf <<'X'\n" + ROUTER14_BIRD + "X\nsystemctl restart bird")
    # grow: the second zone, its VIP, BGP and a zone rule, on both nodes (primary first), through dmzd with the rollback timer
    for n in ("a", "b"):
        name = "v14" + n
        sh(name, "cat > /etc/dmz/gateway.yml <<'X'\n" + ha_cfg(n, grow=True) + "X\n")
        rc, out = sh(name, "dmzctl validate >/dev/null 2>&1 && dmzctl apply 2>&1 | tail -3 && dmzctl confirm 2>&1", 900)
        if not rec(f"V14.{n}-grow-apply", rc == 0, "the second zone, its VIP and BGP applied and confirmed" if rc == 0 else out[-800:]):
            return
    time.sleep(5)
    _, a = sh("v14a", "ip -br addr show core")
    _, b = sh("v14b", "ip -br addr show core")
    rec("V14.zone-vip", "10.30.0.1/24" in a and "10.30.0.1/24" not in b, f"the zone's VIP on the master only: a: {a.split()} b: {b.split()}")
    for n in ("a", "b"):
        est = ""
        for _ in range(30):
            _, est = sh("v14" + n, "birdc show protocols 2>&1 | grep -i core")
            if "Established" in est:
                break
            time.sleep(3)
        rec(f"V14.{n}-bgp", "Established" in est, est.strip())
    _, rt = sh("v14a", "sleep 5; ip route | grep '10.60'")
    rec("V14.nested-routes", "10.60.1.0/24 via 10.30.0.4" in rt and "10.60.2.0/24 via 10.30.0.4" in rt, rt.strip().replace("\n", " | "))
    def paths():   # the router's view of lan0 from each node: BIRD 3 prints bgp_path
        _, out = sh("v14r", "birdc show route all 10.20.0.0/24 2>&1")
        got, cur = {}, None
        for ln in out.splitlines():
            if "[fwa " in ln or "[fwb " in ln:
                cur = "a" if "[fwa " in ln else "b"
            elif "bgp_path:" in ln and cur:
                got[cur] = ln.split("bgp_path:")[1].strip()
        return got
    p = {}
    for _ in range(10):
        p = paths()
        if p.get("a") == "65001" and p.get("b") == "65001 65001 65001":
            break
        time.sleep(3)
    rec("V14.standby-prepend", p.get("a") == "65001" and p.get("b") == "65001 65001 65001", f"the router's AS paths to lan0: {p} (the standby prepends twice)")
    rc, _ = sh("v14r", "curl -s -m 10 --interface 10.60.2.1 -o /dev/null http://203.0.113.1:9000/")
    rec("V14.nested-egress", rc == 0, "a nested network (10.60.2.1) reaches the WAN side through the zone's VIP")
    rc, _ = sh("v14c", "ping -c 2 -W 2 10.60.1.1")
    rec("V14.lan-to-nested", rc == 0, "the LAN client reaches a nested network (zone rule lan0 -> core)")
    # the master stops: the zone VIP moves, the backup's routes carry the traffic, and it stops prepending
    sh("v14a", "systemctl stop keepalived")
    moved = ""
    for _ in range(15):
        _, moved = sh("v14b", "ip -br addr show core")
        if "10.30.0.1/24" in moved:
            break
        time.sleep(2)
    rec("V14.failover", "10.30.0.1/24" in moved, "the zone's VIP moved to fw-b: " + " ".join(moved.split()))
    _, rtb = sh("v14b", "ip route | grep '10.60'")
    rec("V14.backup-routes", "10.60.1.0/24 via 10.30.0.4" in rtb, rtb.strip().replace("\n", " | "))
    for _ in range(10):
        p = paths()
        if p.get("b") == "65001":
            break
        time.sleep(3)
    rec("V14.new-master-no-prepend", p.get("b") == "65001", f"fw-b, now master, announces without the prepend: {p}")
    time.sleep(5)
    rc, _ = sh("v14r", "curl -s -m 10 --interface 10.60.2.1 -o /dev/null http://203.0.113.1:9000/")
    rec("V14.nested-egress-after-failover", rc == 0, "the nested network keeps reaching the WAN side through fw-b")
    rc, _ = sh("v14c", "ping -c 2 -W 2 10.60.1.1")
    rec("V14.lan-to-nested-after-failover", rc == 0, "the LAN client keeps reaching the nested network through fw-b")
    sh("v14a", "systemctl start keepalived")
    stop_("v14r", "v14c", "v14b", "v14a", "v14i")


def v11():
    boot("v11", idx=6, lans=(12360,))
    # a restored unit whose start never ends (the class of the rig 1b run 760 loss: the rollback stalled in the service restore, the address restore
    # behind it never ran): timesyncd is active now, and its next start hangs
    rc, a = sh("v11", "systemctl disable --now chronyd >/dev/null 2>&1; systemctl enable --now systemd-timesyncd >/dev/null 2>&1; "
                      "install -d /etc/systemd/system/systemd-timesyncd.service.d; "
                      "printf '[Service]\\nTimeoutStartSec=infinity\\nExecStartPre=/bin/sleep infinity\\n' > /etc/systemd/system/systemd-timesyncd.service.d/hang.conf; "
                      "systemctl daemon-reload; systemctl is-active systemd-timesyncd", 120)
    if not rec("V11.setup", a.split() == ["active"], "timesyncd active; its next start never finishes: " + " ".join(a.split())):
        return
    sh("v11", "printf '[Match]\\nMACAddress=52:54:00:aa:00:06\\n\\n[Network]\\nAddress=10.0.2.15/24\\nGateway=10.0.2.2\\nDNS=10.0.2.3\\n' "
              "> /etc/systemd/network/20-wan.network && networkctl reload && sleep 3; ip -6 addr add fec0::5054:ff:feaa:6/64 dev eth0 valid_lft 86400 preferred_lft 14400; "
              "systemctl mask --runtime --now sshd.service sshd.socket >/dev/null 2>&1")
    t0 = time.time()
    rc, out = takeover("v11")
    took = int(time.time() - t0)
    _, st = sh("v11", "dmzctl host status | sed -n 's/^state *//p'")
    rec("V11.rolled-back", st.strip() == "rolled-back", f"state={st.strip()!r} after {took} s")
    _, a = sh("v11", "ip -br addr show eth0; ip route show default")
    rec("V11.gateway", "10.0.2.15/24" in a and "default via 10.0.2.2 dev eth0" in a, "the address and default gateway are back: " + " ".join(a.split()))
    _, j = sh("v11", "journalctl -t dmzctl -b --no-pager | grep -E 'addresses and routes|suppressed services are restored|firewall and nftables' | sed 's/^.*dmzctl[^:]*: //'")
    rec("V11.script-finished", "addresses and routes restored" in j and "suppressed services are restored" in j and "firewall and nftables" in j,
        "the rollback script ran to its end: " + " / ".join(j.strip().splitlines()))


def v12():
    boot("v12", idx=7, lans=(12370,))
    sh("v12", "printf '[Match]\\nMACAddress=52:54:00:aa:00:07\\n\\n[Network]\\nAddress=10.0.2.15/24\\nGateway=10.0.2.2\\nDNS=10.0.2.3\\n' "
              "> /etc/systemd/network/20-wan.network; networkctl reload; sleep 3")
    keep = ("import socket,time\ns=socket.create_connection(('10.0.2.2',8799)); f=s.makefile('rwb'); n=0\n"
            "while True:\n    n+=1; f.write(b'ping %d\\n' % n); f.flush(); f.readline(); print(int(time.time()), n, flush=True); time.sleep(2)\n")
    sh("v12", "cat > /root/keep.py <<'X'\n" + keep + "X\n(nohup python3 /root/keep.py > /root/keep.log 2>&1 &)")
    time.sleep(6)
    rc, out = takeover("v12")
    time.sleep(20)
    _, st = sh("v12", "dmzctl host status | sed -n 's/^state *//p'")
    _, last = sh("v12", "tail -1 /root/keep.log | cut -d' ' -f1")
    _, now = sh("v12", "date +%s")
    _, n = sh("v12", "wc -l < /root/keep.log")
    age = int(now.strip() or 0) - int(last.strip() or 0)
    rec("V12.confirmed", st.strip() == "confirmed", f"state={st.strip()!r}")
    rec("V12.long-lived", last.strip() != "" and age < 10, f"the connection opened before the takeover still answers ({n.strip()} replies, the last {age} s ago)")


STANDALONE = """schema_version: 2
hostname: fw
wan:
  match: {mac: "52:54:00:aa:00:01"}
  name: wan0
  mode: gateway
  address: dhcp
  dns: [10.0.2.3]
lan:
  match: {mac: "52:54:00:bb:00:01"}
  name: lan0
  address: 10.20.0.1/24
  domain: lan.example.net
  dhcp: {enabled: true, range: 10.20.0.100 - 10.20.0.149}
  dns: {enabled: true}
firewall:
  lan_to_wan: allow
  wan_to_local: [icmp]
  lan_to_local: [ssh, dhcp, dns, icmp]
"""


def v13():
    boot("v13i", idx=5, push=False, lans=(12352,))
    sh("v13i", "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
               "printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-up.network; "
               "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=198.51.100.1/24\\nDHCPServer=yes\\n\\n[DHCPServer]\\nPoolOffset=100\\nPoolSize=50\\n"
               "EmitRouter=yes\\nEmitDNS=yes\\nDNS=10.0.2.3\\nDefaultLeaseTimeSec=600\\n' > /etc/systemd/network/31-wan.network; "
               "systemctl restart systemd-networkd; sleep 4; nft add table ip nat; "
               "nft add chain ip nat post '{ type nat hook postrouting priority 100; }'; nft add rule ip nat post oifname eth0 masquerade")
    boot("v13a", idx=1, wan=False, lans=(12352, 12345, 12353))
    addr = ""
    for _ in range(20):
        _, addr = sh("v13a", "ip -4 -br addr show eth0; ip route show default")
        if "198.51.100." in addr and "default" in addr:
            break
        time.sleep(3)
    if not rec("V13.wan-dhcp", "198.51.100." in addr, "the standalone box's WAN has a lease from the ISP: " + " ".join(addr.split())):
        return
    rc, out = sh("v13a", "dmzctl takeover --lan eth1 --address 10.20.0.1/24 2>&1 | tail -3", 900)
    sh("v13a", "cat > /root/standalone.yml <<'X'\n" + STANDALONE + "X\n")
    rc, out = sh("v13a", "dmzd-webbs install /root/standalone.yml --replace >/dev/null 2>&1 && dmzctl apply 2>&1 | tail -2 && dmzctl confirm 2>&1", 900)
    rec("V13.standalone", rc == 0, "the standalone box runs its full config" if rc == 0 else out[-400:])
    boot("v13c", idx=4, push=False, wan=False, lans=(12345,))
    sh("v13c", "rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-lan.network; "
               "systemctl restart systemd-networkd; sleep 8")
    rec("V13.client-before", sh("v13c", "curl -s -m 10 -o /dev/null https://archlinux.org/")[0] == 0, "the LAN client works through the standalone box")
    # the conversion
    rc, out = sh("v13a", "mkdir -p /root/conv && dmzctl ha convert --shape shared --ha-nic 52:54:00:cc:00:01 --secondary-wan-mac 52:54:00:aa:00:02 "
                         "--secondary-lan-mac 52:54:00:bb:00:02 --secondary-ha-mac 52:54:00:cc:00:02 --out-dir /root/conv 2>&1 | tail -5")
    _, prim = sh("v13a", "cat /root/conv/gateway.primary.yml")
    _, sec = sh("v13a", "cat /root/conv/gateway.secondary.yml")
    rec("V13.convert", "shared: true" in prim and "role: secondary" in sec, out[-300:])
    secrets = ("install -d -m 700 /etc/dmz/ha; printf dmzvm01 > /etc/dmz/ha/vrrp.secret; printf 0123456789abcdef0123456789abcdef0123456789abcdef > /etc/dmz/ha/sync.key; "
               "chmod 600 /etc/dmz/ha/vrrp.secret /etc/dmz/ha/sync.key")
    sh("v13a", secrets)
    rc, out = sh("v13a", "mkdir -p /root/standalone-pair && cp /etc/dmz/node.yml /etc/dmz/dmzd.yml /root/standalone-pair/ && rm -f /etc/dmz/node.yml /etc/dmz/dmzd.yml && cp /root/conv/gateway.primary.yml /etc/dmz/gateway.yml && "
                         "dmzctl validate 2>&1 | tail -1 && dmzctl apply -e dmz_rename_links=true > /root/apply.log 2>&1 || "
                         "{ grep -vE '^(installed|enabled|removed|handler|warning)' /root/apply.log | tail -8; false; }", 900)
    rec("V13.primary-apply", rc == 0, "the primary applied its pair file (NICs renamed, HA-CONVERT.md step 8)" if rc == 0 else out[-500:])
    boot("v13b", idx=2, wan=False, lans=(12352, 12345, 12353))
    sh("v13b", secrets + "; cat > /etc/dmz/gateway.yml <<'X'\n" + sec + "X\nchmod 600 /etc/dmz/gateway.yml")
    rc, out = sh("v13b", "dmzctl validate 2>&1 | tail -1 && dmzctl host takeover --rename-links --window 15 2>&1 | tail -3", 900)
    _, st = sh("v13b", "dmzctl host status | sed -n 's/^state *//p'")
    if st.strip() == "done":
        sh("v13b", "dmzctl host confirm 2>&1 | tail -2")
        _, st = sh("v13b", "dmzctl host status | sed -n 's/^state *//p'")
    rec("V13.secondary-takeover", st.strip() == "confirmed", f"state={st.strip()!r} " + ("" if st.strip() == "confirmed" else out[-400:]))
    # pairing: both at about the same time (--yes: tests only)
    import threading
    res = {}
    def pair(n):
        res[n] = sh(n, "systemctl stop dmz-ha-guard; dmzctl ha pair --yes --timeout 90 2>&1 | tail -3; systemctl start dmz-ha-guard", 200)
    th = [threading.Thread(target=pair, args=(n,)) for n in ("v13a", "v13b")]
    for t in th:
        t.start()
    for t in th:
        t.join()
    rec("V13.pair", all(res[n][0] == 0 for n in res), " | ".join(f"{n}: {res[n][1].strip()[-120:]}" for n in res))
    st = {}
    for _ in range(40):
        for n in ("v13a", "v13b"):
            _, st[n] = sh(n, "ip -4 -br addr show wan0 2>/dev/null")
        if sum("198.51.100." in v for v in st.values()) == 1:
            break
        time.sleep(3)
    active = [n for n in st if "198.51.100." in st[n]]
    rec("V13.one-active", len(active) == 1, "exactly one node holds the WAN lease: " + " | ".join(f"{n}: {' '.join(st[n].split())}" for n in st))
    ok = False
    for _ in range(10):
        if sh("v13c", "curl -s -m 10 -o /dev/null https://archlinux.org/")[0] == 0:
            ok = True
            break
        time.sleep(3)
    rec("V13.client-pair", ok, "the LAN client works through the pair")
    _, hs = sh("v13a", "dmzctl ha status 2>&1 | head -12")
    rec("V13.ha-status", "failover" in hs, " ".join(hs.split())[:300])
    if len(active) == 1:
        other = "v13b" if active[0] == "v13a" else "v13a"
        sh(active[0], "systemctl stop dmz-ha-guard keepalived")
        moved = ""
        for _ in range(40):
            _, moved = sh(other, "ip -4 -br addr show wan0")
            if "198.51.100." in moved:
                break
            time.sleep(3)
        rec("V13.failover", "198.51.100." in moved, f"{other} took the WAN lease: " + " ".join(moved.split()))
        ok = False
        for _ in range(15):
            if sh("v13c", "curl -s -m 10 -o /dev/null https://archlinux.org/")[0] == 0:
                ok = True
                break
            time.sleep(3)
        rec("V13.client-after-failover", ok, "the LAN client keeps working through the other node")
    stop_("v13c", "v13b", "v13a", "v13i")


def ha_add_bed(p):
    """V15/V16: V13's ISP, standalone box and LAN client, plus a second box with nothing configured, sshd and a sudo login the primary's root key opens."""
    a, b, i, cl = p + "a", p + "b", p + "i", p + "c"
    boot(i, idx=5, push=False, lans=(12352,))
    sh(i, "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
          "printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-up.network; "
          "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=198.51.100.1/24\\nDHCPServer=yes\\n\\n[DHCPServer]\\nPoolOffset=100\\nPoolSize=50\\n"
          "EmitRouter=yes\\nEmitDNS=yes\\nDNS=10.0.2.3\\nDefaultLeaseTimeSec=600\\n' > /etc/systemd/network/31-wan.network; "
          "systemctl restart systemd-networkd; sleep 4; nft add table ip nat; "
          "nft add chain ip nat post '{ type nat hook postrouting priority 100; }'; nft add rule ip nat post oifname eth0 masquerade")
    boot(a, idx=1, wan=False, lans=(12352, 12345, 12353))
    addr = ""
    for _ in range(20):
        _, addr = sh(a, "ip -4 -br addr show eth0; ip route show default")
        if "198.51.100." in addr and "default" in addr:
            break
        time.sleep(3)
    if not rec(p.upper() + ".wan-dhcp", "198.51.100." in addr, " ".join(addr.split())):
        return None
    rc, out = sh(a, "dmzctl takeover --lan eth1 --address 10.20.0.1/24 > /root/takeover.log 2>&1; echo rc=$?; tail -4 /root/takeover.log; dmzctl host status | head -3", 900)
    if not rec(p.upper() + ".takeover", "rc=0" in out, " ".join(out.split())[-400:]):
        return None
    sh(a, "cat > /root/standalone.yml <<'X'\n" + STANDALONE + "X\n")
    rc, out = sh(a, "dmzd-webbs install /root/standalone.yml --replace >/dev/null 2>&1 && dmzctl apply 2>&1 | tail -2 && dmzctl confirm 2>&1 && sha256sum /etc/dmz/node.yml /etc/dmz/dmzd.yml > /root/standalone.sum", 900)
    if not rec(p.upper() + ".standalone", rc == 0, "the standalone box runs its full config" if rc == 0 else out[-400:]):
        return None
    boot(cl, idx=4, push=False, wan=False, lans=(12345,))
    sh(cl, "rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-lan.network; "
           "systemctl restart systemd-networkd; sleep 8")
    rec(p.upper() + ".client-before", sh(cl, "curl -s -m 10 -o /dev/null https://archlinux.org/")[0] == 0, "the LAN client works through the standalone box")
    boot(b, idx=2, wan=False, lans=(12352, 12345, 12353))
    # a fresh Arch box: DHCP on its first NIC (the base image's file matches guest 1's MAC only), sshd, a sudo login
    sh(b, "rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n\\n[DHCPv4]\\nClientIdentifier=mac\\n' > /etc/systemd/network/30-up.network; "
          "systemctl restart systemd-networkd; useradd -m admin 2>/dev/null; printf 'admin ALL=(ALL) NOPASSWD: ALL\\n' > /etc/sudoers.d/admin; "
          "chmod 440 /etc/sudoers.d/admin; systemctl enable sshd; systemctl start --no-block sshd; rm -f /etc/dmz/gateway.yml /etc/dmz/node.yml /etc/dmz/dmzd.yml")
    _, pub = sh(a, "test -f /root/.ssh/id_ed25519 || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519; cat /root/.ssh/id_ed25519.pub")
    sh(b, "install -d -m 700 -o admin -g admin /home/admin/.ssh; printf '%s\\n' '" + pub.strip() + "' > /home/admin/.ssh/authorized_keys; "
          "chown admin:admin /home/admin/.ssh/authorized_keys; chmod 600 /home/admin/.ssh/authorized_keys")
    baddr = ""
    for _ in range(20):
        _, baddr = sh(b, "ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1")
        if baddr.strip().startswith("198.51.100.") and sh(b, "systemctl is-active sshd")[1].strip() == "active":
            break
        time.sleep(3)
    if not rec(p.upper() + ".second-box", baddr.strip().startswith("198.51.100."), "the second box has a WAN-segment address: " + baddr.strip()):
        return None
    return a, b, i, cl, baddr.strip()


def client_ok(cl, tries=10):
    for _ in range(tries):
        if sh(cl, "curl -s -m 10 -o /dev/null https://archlinux.org/")[0] == 0:
            return True
        time.sleep(3)
    return False


def v15():
    """`dmzctl ha add` end to end (R-CLI-76 to R-CLI-80): one command on the standalone box makes the pair; one node active, the client works, failover."""
    bed = ha_add_bed("v15")
    if not bed:
        return
    a, b, i, cl, baddr = bed
    rc, out = sh(a, f"dmzctl ha add --yes admin@{baddr} > /root/ha-add.log 2>&1; echo rc=$?; tail -25 /root/ha-add.log", 2400)
    if not rec("V15.ha-add", "rc=0" in out, " ".join(out.split())[-900:]):
        stop_(cl, b, a, i)
        return
    _, match = sh(a, "grep -E '^  pass (WAN|LAN|HA link) ' /root/ha-add.log")
    rec("V15.wire-match", match.count("pass") == 3, " | ".join(l.strip() for l in match.splitlines()))
    st = {}
    for _ in range(40):
        for n in (a, b):
            _, st[n] = sh(n, "ip -4 -br addr show wan0 2>/dev/null")
        if sum("198.51.100." in v for v in st.values()) == 1:
            break
        time.sleep(3)
    active = [n for n in st if "198.51.100." in st[n]]
    rec("V15.one-active", len(active) == 1 and active[0] == a, "exactly one node, the primary, holds the WAN lease: " + " | ".join(f"{n}: {' '.join(st[n].split())}" for n in st))
    rec("V15.client-pair", client_ok(cl), "the LAN client works through the pair")
    _, hs = sh(b, "dmzctl host status | sed -n 's/^state *//p'; dmzctl ha status 2>&1 | head -6")
    rec("V15.secondary-confirmed", hs.startswith("confirmed"), " ".join(hs.split())[:300])
    _, dm = sh(a, "systemctl is-active dmz-ha-add-revert.timer")
    rec("V15.dead-man-cancelled", dm.strip() != "active", dm.strip())
    # Q-HA-37: held until the confirm, then released to stand by; Q-HA-36: both journals on, the second box's from before its takeover
    _, held = sh(a, "grep -E '^  pass .*(held|released)' /root/ha-add.log")
    _, rel = sh(b, "cat /run/dmz/ha.maint /run/dmz/ha.state")
    rec("V15.held-then-released", "second box held" in held and "released" in held and rel.split()[:2] == ["0", "BACKUP"],
        " | ".join(l.strip() for l in held.splitlines()) + f" | {b}: {' '.join(rel.split())}")
    _, ja = sh(a, "dmzctl journal status")
    _, jb = sh(b, "dmzctl journal status; dmzctl journal show 2>/dev/null | grep -c takeover")
    rec("V15.journal-both", "(ha add)" in ja and "(ha add --receive)" in jb and jb.strip().split("\n")[-1] not in ("", "0"),
        f"{a}: {' '.join(ja.split())[:120]} | {b}: {' '.join(jb.split())[:160]}")
    if len(active) == 1:
        sh(active[0], "systemctl stop dmz-ha-guard keepalived")
        moved = ""
        for _ in range(40):
            _, moved = sh(b, "ip -4 -br addr show wan0")
            if "198.51.100." in moved:
                break
            time.sleep(3)
        rec("V15.failover", "198.51.100." in moved, f"{b} took the WAN lease: " + " ".join(moved.split()))
        rec("V15.client-after-failover", client_ok(cl, 15), "the LAN client keeps working through the second node")
    stop_(cl, b, a, i)


def v28():
    """R-CLI-115 (Q-CLI-26): `dmzctl bootstrap --for-pair` makes a new box what `dmzctl ha add` wants as its second node. The second box of V15's bed
    is spoiled first (sshd off, NTP off, a single-box bootstrap's draft left in /etc/dmz); --for-pair --force must put each right, leave no
    configuration, and print the ha add line with the box's address; then that line, run on the primary, makes the pair as in V15."""
    bed = ha_add_bed("v28")
    if not bed:
        return
    a, b, i, cl, baddr = bed
    sh(b, "systemctl disable --now sshd >/dev/null 2>&1; timedatectl set-ntp false; install -d /etc/dmz; "
          "printf 'hostname: draft\\n' > /etc/dmz/node.yml; printf 'schema_version: 2\\n' > /etc/dmz/dmzd.yml")
    rc, out = sh(b, "sudo -u admin sudo -n dmzctl bootstrap --for-pair --force --yes 2>&1; echo rc=$?", 300)
    line = next((l.strip() for l in out.splitlines() if l.strip().startswith("sudo dmzctl ha add admin@")), "")
    rec("V28.for-pair", "rc=0" in out and line == f"sudo dmzctl ha add admin@{baddr.strip()}", " ".join(out.split())[-700:])
    _, st = sh(b, "systemctl is-active sshd; timedatectl show -p NTP --value; ls /etc/dmz/node.yml /etc/dmz/dmzd.yml 2>&1 | grep -c 'No such'; "
                  "ls /var/lib/dmz/backup 2>/dev/null | grep -c '^dmz-'")
    rec("V28.box-ready", st.split() == ["active", "yes", "2", "2"], "sshd, NTP, no configuration left, two backups: " + " ".join(st.split()))
    _, again = sh(b, "sudo -u admin sudo -n dmzctl bootstrap --for-pair --yes 2>&1 | grep -c 'nothing to do'")
    rec("V28.second-run", again.strip() == "1", "a second run changes nothing")
    if not line:
        stop_(cl, b, a, i)
        return
    rc, out = sh(a, line.replace("sudo dmzctl ha add", "dmzctl ha add --yes") + " > /root/ha-add.log 2>&1; echo rc=$?; tail -25 /root/ha-add.log", 2400)
    if not rec("V28.ha-add", "rc=0" in out, " ".join(out.split())[-900:]):
        stop_(cl, b, a, i)
        return
    st = {}
    for _ in range(40):
        for n in (a, b):
            _, st[n] = sh(n, "ip -4 -br addr show wan0 2>/dev/null")
        if sum("198.51.100." in v for v in st.values()) == 1:
            break
        time.sleep(3)
    active = [n for n in st if "198.51.100." in st[n]]
    rec("V28.one-active", len(active) == 1 and active[0] == a, " | ".join(f"{n}: {' '.join(st[n].split())}" for n in st))
    _, hs = sh(b, "dmzctl host status | sed -n 's/^state *//p'")
    rec("V28.secondary-confirmed", hs.startswith("confirmed"), " ".join(hs.split())[:200])
    rec("V28.client-pair", client_ok(cl), "the LAN client works through the pair")
    stop_(cl, b, a, i)


LOKI_LISTENER = r"""
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        with open("/root/pushes.log", "a") as f:
            f.write(f"{self.path} {n} {self.headers.get('Content-Type')}\n")
        self.send_response(204); self.end_headers()
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"ready")
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", 3100), H).serve_forever()
"""


def v29():
    """R-LOG-15 (owner, 2026-12-11: the rigs move from Alloy to dmzd's own Vector): `logging.ship.loki` in a standalone box's document makes the
    apply install Arch's vector package, write /etc/vector/dmz.toml and its unit drop-in, and run vector.service, which pushes the box's dmz lines
    to a Loki stand-in on the ISP; Vector itself validates the rendered file (Q-HA-53's open check). Removing the key removes both files and
    stops and disables Vector."""
    a, i = "v29a", "v29i"
    boot(i, idx=5, push=False, lans=(12352,))
    sh(i, "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
          "printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-up.network; "
          "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=198.51.100.1/24\\nDHCPServer=yes\\n\\n[DHCPServer]\\nPoolOffset=100\\nPoolSize=50\\n"
          "EmitRouter=yes\\nEmitDNS=yes\\nDNS=10.0.2.3\\nDefaultLeaseTimeSec=600\\n' > /etc/systemd/network/31-wan.network; "
          "systemctl restart systemd-networkd; sleep 4; nft add table ip nat; "
          "nft add chain ip nat post '{ type nat hook postrouting priority 100; }'; nft add rule ip nat post oifname eth0 masquerade")
    sh(i, "cat > /root/loki.py <<'X'\n" + LOKI_LISTENER + "X\nsystemd-run --unit=fake-loki python3 /root/loki.py")
    boot(a, idx=1, wan=False, lans=(12352, 12345, 12353))
    addr = ""
    for _ in range(20):
        _, addr = sh(a, "ip -4 -br addr show eth0; ip route show default")
        if "198.51.100." in addr and "default" in addr:
            break
        time.sleep(3)
    if not rec("V29.wan-dhcp", "198.51.100." in addr, " ".join(addr.split())):
        stop_(a, i)
        return
    rc, out = sh(a, "dmzctl takeover --lan eth1 --address 10.20.0.1/24 > /root/takeover.log 2>&1; echo rc=$?; tail -3 /root/takeover.log", 900)
    if not rec("V29.takeover", "rc=0" in out, " ".join(out.split())[-300:]):
        stop_(a, i)
        return
    ship = STANDALONE + "logging:\n  ship:\n    loki:\n      url: http://198.51.100.1:3100\n      labels: {rig: bed, host: v29a}\n"
    sh(a, "cat > /root/ship.yml <<'X'\n" + ship + "X\ncat > /root/plain.yml <<'X'\n" + STANDALONE + "X\n")
    rc, out = sh(a, "dmzd-webbs install /root/ship.yml --replace >/dev/null 2>&1 && dmzctl apply > /root/apply1.log 2>&1; echo rc=$?; dmzctl confirm >/dev/null 2>&1; "
                    "grep -iE 'vector|warning' /root/apply1.log | head -5", 1500)
    rec("V29.apply", "rc=0" in out, " ".join(out.split())[-500:])
    _, st = sh(a, "pacman -Q vector; systemctl is-active vector; systemctl is-enabled vector; stat -c %a /etc/vector/dmz.toml; "
                  "test -f /etc/systemd/system/vector.service.d/dmz.conf && echo dropin")
    w = st.split()
    ok = len(w) >= 6 and w[0] == "vector" and w[2:6] == ["active", "enabled", "644", "dropin"]
    why = "" if ok else " | " + " ".join(sh(a, "journalctl -u vector -n 4 --no-pager -o cat | grep -E 'ERROR|error' | tail -2")[1].split())[:500]
    rec("V29.running", ok, " ".join(w) + why)
    rc, val = sh(a, "set -o pipefail; vector validate --no-environment --config-toml /etc/vector/dmz.toml 2>&1 | tail -25")
    rec("V29.vector-validate", rc == 0, " ".join(val.split())[-300:])
    sh(a, "for n in 1 2 3; do logger -t dmz-bed-ship hello-$n; done")
    pushes = ""
    for _ in range(20):
        _, pushes = sh(i, "grep -c '^/loki/api/v1/push ' /root/pushes.log 2>/dev/null")
        if pushes.strip() not in ("", "0"):
            break
        time.sleep(3)
    _, head = sh(i, "head -2 /root/pushes.log")
    rec("V29.shipped", pushes.strip() not in ("", "0"), f"{pushes.strip()} push(es) to the Loki stand-in: " + " | ".join(head.splitlines()))
    rc, out = sh(a, "dmzd-webbs install /root/plain.yml --replace >/dev/null 2>&1 && dmzctl apply > /root/apply2.log 2>&1; echo rc=$?; dmzctl confirm >/dev/null 2>&1; "
                    "systemctl is-active vector; systemctl is-enabled vector; ls /etc/vector/dmz.toml /etc/systemd/system/vector.service.d/dmz.conf 2>&1 | grep -c 'No such'", 1500)
    w = out.split()
    rec("V29.removed", w[:1] == ["rc=0"] and w[1:2] != ["active"] and w[2:3] != ["enabled"] and w[-1:] == ["2"], " ".join(w)[-300:])
    stop_(a, i)


def v25():
    """report-115, R-APPLY-10: a second node without its HA secrets and with its HA NIC's networkd file gone (the state a failed join leaves) is taken
    forward by a plain apply: HA held, the rest applied (ha0 gets its file and address back), keepalived not started, the primary keeps the role and the
    client works. With the secrets back, the next apply starts HA and the node stands by."""
    bed = ha_add_bed("v25")
    if not bed:
        return
    a, b, i, cl, baddr = bed
    rc, out = sh(a, f"dmzctl ha add --yes admin@{baddr} > /root/ha-add.log 2>&1; echo rc=$?; tail -5 /root/ha-add.log", 2400)
    if not rec("V25.ha-add", "rc=0" in out, " ".join(out.split())[-600:]):
        stop_(cl, b, a, i)
        return
    _, before = sh(b, "ip -4 -br addr show ha0 | awk '{print $3}'")
    # report-115's state on b: no secrets, no networkd file for ha0, the NIC down, keepalived stopped
    sh(b, "systemctl stop dmz-ha-guard keepalived conntrackd; install -d -m 700 /root/ha-saved; mv /etc/dmz/ha/vrrp.secret /etc/dmz/ha/sync.key /root/ha-saved/; "
          "mv /etc/systemd/network/10-dmz-ha.network /etc/systemd/network/10-dmz-ha.link /root/ha-saved/; networkctl reload; ip addr flush dev ha0; ip link set ha0 down")
    rc, out = sh(b, "dmzctl apply > /root/held.log 2>&1; echo rc=$?; dmzctl confirm >/dev/null 2>&1; grep -E 'HA held|error' /root/held.log | head -3", 900)
    rec("V25.held-apply", "rc=0" in out and "HA held: /etc/dmz/ha/vrrp.secret and /etc/dmz/ha/sync.key missing" in out and "--primary ADDR" in out,
        " ".join(out.split())[:600])
    addr = ""
    for _ in range(20):
        _, addr = sh(b, "ip -4 -br addr show ha0 | awk '{print $2, $3}'")
        if before.strip() and before.strip() in addr and addr.startswith("UP"):
            break
        time.sleep(3)
    _, files = sh(b, "ls /etc/systemd/network/ | grep -c '^10-dmz-ha[.]'")
    rec("V25.held-ha0-configured", before.strip() != "" and before.strip() in addr and files.strip() not in ("", "0"),
        f"ha0 before {before.strip()}, after the held apply: {' '.join(addr.split())}, network files {files.strip()}")
    _, ka = sh(b, "systemctl is-active keepalived; ip -4 -br addr show wan0")
    rec("V25.held-no-keepalived", ka.split()[0] != "active" and "198.51.100." not in ka, " ".join(ka.split()))
    _, wa = sh(a, "ip -4 -br addr show wan0")
    rec("V25.held-primary-keeps", "198.51.100." in wa, " ".join(wa.split()))
    rec("V25.held-client", client_ok(cl), "the LAN client works while b is held")
    # the secrets come back (the join's result); the next apply starts HA and b stands by
    sh(b, "mv /root/ha-saved/vrrp.secret /root/ha-saved/sync.key /etc/dmz/ha/")
    rc, out = sh(b, "dmzctl apply > /root/unheld.log 2>&1; echo rc=$?; dmzctl confirm >/dev/null 2>&1; grep -c 'HA held' /root/unheld.log", 900)
    st = ""
    for _ in range(30):
        _, st = sh(b, "systemctl is-active keepalived; cat /run/dmz/ha.state 2>/dev/null")
        if st.split()[:2] == ["active", "BACKUP"]:
            break
        time.sleep(3)
    rec("V25.unheld", "rc=0" in out and out.strip().endswith("0") and st.split()[:2] == ["active", "BACKUP"], f"{' '.join(out.split())} | {' '.join(st.split())}")
    rec("V25.client-after", client_ok(cl), "the LAN client works through the pair")
    stop_(cl, b, a, i)


def peer_state(n):
    """One line per fact of the pair's API link on node n (R-CLI-84 to R-CLI-86)."""
    _, out = sh(n, "echo admin=$(grep -c '^admin:' /etc/dmz/dmzd.yml); echo peer=$(grep -c '^  peer:$' /etc/dmz/dmzd.yml); "
                   "echo hs=$(wg show wgadm-lan latest-handshakes 2>/dev/null | awk '{print $2}'); echo dev=$(ip -br link show wgadm-lan 2>/dev/null | wc -l); "
                   "echo tok=$(stat -c %a /etc/dmz/peer/api.token 2>/dev/null); echo peertokens=$(dmzd token list 2>/dev/null | grep -c ' peer-'); "
                   "echo sum=$(sha256sum /etc/dmz/dmzd.yml | cut -c1-12); echo state=$(cat /run/dmz/ha.state)")
    return dict(l.split("=", 1) for l in out.split() if "=" in l)


def linked(st):
    return st.get("admin") == "1" and st.get("peer") == "1" and st.get("hs", "0") not in ("", "0") and st.get("tok") == "600" and st.get("peertokens") == "1"


def unlinked(st):
    return st.get("admin") == "0" and st.get("dev") == "0" and st.get("tok") == "" and st.get("peertokens") == "0"


def v20():
    """`dmzctl ha peer setup` (R-OVL-5, R-CLI-84 to R-CLI-86): ha add links the pair's API; --undo removes it; on an overlay device that exists without a
    peer, setup links it again; a second run changes nothing; --undo again. The pair, the WAN lease and the client stay as they are throughout."""
    bed = ha_add_bed("v20")
    if not bed:
        return
    a, b, i, cl, baddr = bed
    rc, out = sh(a, f"dmzctl ha add --yes admin@{baddr} > /root/ha-add.log 2>&1; echo rc=$?; tail -25 /root/ha-add.log", 2400)
    if not rec("V20.ha-add", "rc=0" in out, " ".join(out.split())[-900:]):
        stop_(cl, b, a, i)
        return
    st = {n: peer_state(n) for n in (a, b)}
    rec("V20.linked-by-ha-add", all(linked(s) for s in st.values()), f"{st}")
    rec("V20.sync-status", "in_sync=true" in sh(a, "dmzctl ha peer status")[1] and "in_sync=true" in sh(b, "dmzctl ha peer status")[1],
        " | ".join(" ".join(sh(n, "dmzctl ha peer status")[1].split())[-200:] for n in (a, b)))
    _, ks = sh(b, "cat /var/lib/dmz/ha-sync.json 2>/dev/null")
    rec("V20.keys-pulled", '"ok": true' in ks and '"keys"' in ks, " ".join(ks.split())[:300])
    # R-API-18 to R-API-21 (Q-SEC-6): one pair CA on both nodes, each node's certificate issued by it, and the peer reached through it
    cas = {n: sh(n, "dmzctl ha ca status; sha256sum /etc/dmz/ha/api-ca.crt | cut -c1-16; stat -c %a /etc/dmz/ha/api-ca.key")[1] for n in (a, b)}
    rec("V20.pair-ca", all("issued by the pair CA" in s and s.split()[-1] == "600" for s in cas.values())
        and len({s.split()[-2] for s in cas.values()}) == 1, " | ".join(" ".join(s.split())[-260:] for s in cas.values()))
    # --undo: both documents without admin, the devices and the peer tokens gone
    rc, out = sh(a, "dmzctl ha peer setup --undo --yes admin@ > /root/peer-undo.log 2>&1; echo rc=$?; tail -8 /root/peer-undo.log", 1800)
    st = {n: peer_state(n) for n in (a, b)}
    rec("V20.undo", "rc=0" in out and all(unlinked(s) for s in st.values()), " ".join(out.split())[-400:] + f" {st}")
    # R-OVL-3 then R-OVL-5: an overlay without a peer on both nodes (the device exists), then setup must put the peer on the live device (networkd must update an existing wireguard netdev)
    for n in (a, b):
        sh(n, "printf 'admin:\\n  enabled: true\\n  prefix: fd5a:1c2d:3e4f::/64\\n' >> /etc/dmz/dmzd.yml && dmzctl apply >/root/nopeer.log 2>&1 && dmzctl confirm >>/root/nopeer.log 2>&1", 900)
    st = {n: peer_state(n) for n in (a, b)}
    rec("V20.no-peer-device", all(s.get("dev") == "1" and s.get("peer") == "0" for s in st.values()), f"{st}")
    rc, out = sh(a, "dmzctl ha peer setup --yes admin@ > /root/peer-setup.log 2>&1; echo rc=$?; tail -30 /root/peer-setup.log", 1800)
    st = {n: peer_state(n) for n in (a, b)}
    if not rec("V20.setup", "rc=0" in out and all(linked(s) for s in st.values()), " ".join(out.split())[-900:] + f" {st}"):
        _, diag = sh(a, "wg show wgadm-lan; networkctl status wgadm-lan --no-pager 2>&1 | head -20; tail -60 /root/peer-setup.log")
        print("::group::V20 setup diag\n" + diag + "\n::endgroup::", flush=True)
    _, order = sh(a, "grep -E '^applying on|^  confirmed on' /root/peer-setup.log")
    applies = [l.split()[2:4] for l in order.splitlines() if l.startswith("applying on")]
    confirms = [l.split()[2] for l in order.splitlines() if "confirmed on" in l]
    rec("V20.standby-first", len(applies) == 2 and applies[0][1].startswith("(BACKUP") and applies[1][1].startswith("(MASTER")
        and confirms == [x[0] for x in applies], " | ".join(order.splitlines()))
    sums = {n: st[n].get("sum") for n in (a, b)}
    rc, out = sh(a, "dmzctl ha peer setup --yes admin@ > /root/peer-again.log 2>&1; echo rc=$?; tail -4 /root/peer-again.log; grep -c '^applying on' /root/peer-again.log", 1800)
    st2 = {n: peer_state(n) for n in (a, b)}
    rec("V20.second-run", "rc=0" in out and "nothing to do" in out and out.strip().endswith("0") and all(st2[n].get("sum") == sums[n] for n in (a, b))
        and all(linked(s) for s in st2.values()), " ".join(out.split())[-300:] + f" {st2}")
    rc, out = sh(a, "dmzctl ha peer setup --undo --yes admin@ > /root/peer-undo2.log 2>&1; echo rc=$?; tail -4 /root/peer-undo2.log", 1800)
    st = {n: peer_state(n) for n in (a, b)}
    rec("V20.undo-again", "rc=0" in out and all(unlinked(s) for s in st.values()), " ".join(out.split())[-300:] + f" {st}")
    states = sorted(st[n].get("state", "") for n in (a, b))
    _, wan = sh(a, "ip -4 -br addr show wan0")
    rec("V20.pair-intact", states == ["BACKUP", "MASTER"] and st[a].get("state") == "MASTER" and "198.51.100." in wan and client_ok(cl),
        f"states {states}, primary WAN {' '.join(wan.split())}")
    stop_(cl, b, a, i)


IDLE_SERVER = """import os, socket, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', 9100)); s.listen(4)
while True:
    c, a = s.accept(); f = c.makefile('rwb'); print('accepted', a, flush=True)
    f.readline(); f.write(b'hi\\n'); f.flush()
    while not os.path.exists('/root/push'):
        time.sleep(0.5)
    try:
        f.write(b'pushed\\n'); f.flush(); print('pushed to', a, flush=True)
    except OSError as e:
        print('push failed', a, e, flush=True)
    c.close()
"""

IDLE_CLIENT = """import socket, sys, time
log = open(sys.argv[1], 'a', buffering=1)
s = socket.create_connection(('203.0.113.1', 9100), timeout=5); f = s.makefile('rwb')
f.write(b'hello\\n'); f.flush(); log.write('got %s\\n' % f.readline().decode().strip())
s.settimeout(None)
line = f.readline().decode().strip()
log.write('got %s\\n' % (line or 'closed'))
"""


def v21():
    """report-81, R-HA-35: an idle TCP flow survives a failover after a conntrackd restart on the standby. V10's VIP pair; the client opens a flow to
    the ISP that then stays idle (no keepalive), the server speaks first after the failover (a packet from the WAN side that the new master can only
    pass if it holds the flow). Part A, the step disabled (chmod -x, as a release before R-HA-35): conntrackd restarted on the standby holds no copy
    of the flow and the flow dies at the failover. Part B, with the step: the restart asks for a resync, the copy is there, the flow survives.
    Q-HA-59 A (2.1.91) brought the external cache back (under Q-HA-47 1B, 2.1.43 to 2.1.90, the copy lived in the kernel and survived either way),
    so part A again shows report-81's loss and part B the step's cure."""
    boot("v21i", idx=5, push=False, lans=(12390,))
    sh("v21i", "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
               "printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-up.network; "
               "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=203.0.113.1/29\\n' > /etc/systemd/network/31-wan.network; "
               "systemctl restart systemd-networkd; sleep 4")
    sh("v21i", "cat > /root/idle-server.py <<'X'\n" + IDLE_SERVER + "X\n(nohup python3 /root/idle-server.py > /root/idle-server.log 2>&1 &)")
    for n, idx in (("a", 1), ("b", 2)):
        name = "v21" + n
        boot(name, idx=idx, wan=False, lans=(12390, 12391, 12392))
        sh(name, f"rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nAddress=203.0.113.{2 if idx == 1 else 4}/29\\n"
                 "Gateway=203.0.113.1\\nDNS=10.0.2.3\\n' > /etc/systemd/network/20-wan.network; systemctl restart systemd-networkd; sleep 3; "
                 "install -d -m 700 /etc/dmz/ha; printf dmzvm01 > /etc/dmz/ha/vrrp.secret; "
                 "printf 0123456789abcdef0123456789abcdef0123456789abcdef > /etc/dmz/ha/sync.key; chmod 600 /etc/dmz/ha/vrrp.secret /etc/dmz/ha/sync.key")
        sh(name, "cat > /etc/dmz/gateway.yml <<'X'\n" + ha_cfg(n) + "X\nchmod 600 /etc/dmz/gateway.yml")
        rc, out = sh(name, "dmzctl validate 2>&1 && dmzctl host takeover --rename-links --auto-confirm 2>&1 | tail -5", 900)
        _, st = sh(name, "dmzctl host status | sed -n 's/^state *//p'")
        if not rec(f"V21.{n}-confirmed", st.strip() == "confirmed", f"state={st.strip()!r}" + ("" if st.strip() == "confirmed" else " " + out[-500:])):
            stop_("v21b", "v21a", "v21i")
            return
    _, dropin = sh("v21b", "systemctl cat conntrackd | grep ExecStartPost")
    rec("V21.dropin", "conntrackd-role.sh" in dropin, dropin.strip())
    boot("v21c", idx=4, push=False, wan=False, lans=(12391,))
    sh("v21c", "rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-lan.network; "
               "systemctl restart systemd-networkd")
    for _ in range(40):
        if "via 10.20.0.1" in sh("v21c", "ip route show default")[1]:
            break
        time.sleep(3)
    sh("v21c", "cat > /root/idle-client.py <<'X'\n" + IDLE_CLIENT + "X\n")

    def state(n):
        return sh(n, "cat /run/dmz/ha.state")[1].strip()

    def wait_state(n, want, tries=20):
        for _ in range(tries):
            if state(n) == want:
                return True
            time.sleep(1)
        return False

    def ext_has_flow(n):   # the standby's external cache holds a copy of the client's flow to the ISP's port 9100 (Q-HA-59 A)
        return sh(n, "conntrackd -C /etc/conntrackd/conntrackd.conf -e 2>/dev/null | grep -c 'dport=9100'")[1].strip() not in ("", "0")

    def part(tag, step_on):
        sh("v21i", "rm -f /root/push")
        log = f"/root/idle-{tag}.log"
        sh("v21c", f"rm -f {log}; (nohup python3 /root/idle-client.py {log} > /dev/null 2>&1 &)")
        time.sleep(3)
        _, first = sh("v21c", f"cat {log}")
        rec(f"V21.{tag}-open", "got hi" in first, "the idle flow is open through fw-a: " + " ".join(first.split()))
        time.sleep(5)   # the flow is idle from here on: no event reaches the standby again
        role = "/usr/lib/dmz/ha/conntrackd-role.sh"   # disabled: the step replaced by one that does nothing (as a release before R-HA-35)
        sh("v21b", (f"cp /root/role.sh {role}" if step_on else f"cp -n {role} /root/role.sh; printf '#!/bin/sh\\nexit 0\\n' > {role}") + "; systemctl restart conntrackd")
        time.sleep(8)
        has = ext_has_flow("v21b")
        rec(f"V21.{tag}-standby-copy", has == step_on, ("after the restart the standby holds a copy of the idle flow" if has else
            "after the restart the standby holds no copy of the idle flow") + (" (the step ran)" if step_on else " (the step disabled)"))
        if step_on:
            _, j = sh("v21b", "journalctl -t dmz-ha --no-pager -n 20 | grep 'conntrackd role step'")
            rec(f"V21.{tag}-logged", "BACKUP, conntrackd -n (request resync)" in j, " ".join(j.split())[-200:])
        _, st = sh("v21a", "dmzctl ha status | grep -A3 '^failover'")
        print(f"V21.{tag} fw-a ha status: " + " | ".join(st.splitlines()), flush=True)
        rc, out = sh("v21a", "dmzctl ha failover 2>&1")
        rec(f"V21.{tag}-failover", rc == 0 and wait_state("v21b", "MASTER"), " ".join(out.split()))
        time.sleep(3)
        sh("v21i", "touch /root/push")
        time.sleep(6)
        _, got = sh("v21c", f"cat {log}")
        survived = "got pushed" in got
        rec(f"V21.{tag}-flow", survived == step_on, ("the idle flow survived the failover" if survived else "the idle flow was lost at the failover") +
            (" (the step ran: it must survive)" if step_on else " (the step disabled: report-81, it is lost)") + ": " + " ".join(got.split()))
        sh("v21a", "dmzctl ha maintenance off")   # preempt: fw-a takes the VIPs back
        wait_state("v21a", "MASTER", 30)
        wait_state("v21b", "BACKUP", 30)
        time.sleep(5)
        sh("v21c", "pkill -f '[i]dle-client.py'")

    part("without", False)
    part("with", True)
    stop_("v21c", "v21b", "v21a", "v21i")


UDP_SERVER = """import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('0.0.0.0', 9200))
log = open('/root/udp-server.log', 'a', buffering=1)
while True:
    b, a = s.recvfrom(64); log.write('%s:%d\\n' % a)
"""

UDP_KEEPALIVE = """import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('0.0.0.0', 51820))
while True:
    s.sendto(b'keepalive', ('203.0.113.1', 9200)); time.sleep(1)
"""


def v22():
    """report-84, R-NAT-8, R-NAT-9: a UDP keepalive (as WireGuard's: fixed source port, a packet a second) from a LAN client through V21's VIP pair
    (own hubs 12396 to 12398) to the ISP. An entry without NAT is put into the active node's kernel as conntrackd's commit does (`conntrack -I`, no NAT):
    part 1, the guard drops its packets (nat_leak counts, the ISP never sees the private source) and the daemon deletes it, after which the flow is NATed
    again; part 2, with dmzd stopped on the active node so only the pivot can heal, the entry is replicated to the standby's external cache, a failover
    commits it there and the MASTER step deletes it; part 3, the same at the takeback. After every move the ISP sees only the WAN VIP."""
    hubs = (12396, 12397, 12398)
    boot("v22i", idx=5, push=False, lans=(hubs[0],))
    sh("v22i", "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
               "printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-up.network; "
               "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=203.0.113.1/29\\n' > /etc/systemd/network/31-wan.network; "
               "systemctl restart systemd-networkd; sleep 4")
    sh("v22i", "cat > /root/udp-server.py <<'X'\n" + UDP_SERVER + "X\n(nohup python3 /root/udp-server.py > /dev/null 2>&1 &)")
    for n, idx in (("a", 1), ("b", 2)):
        name = "v22" + n
        boot(name, idx=idx, wan=False, lans=hubs)
        sh(name, f"rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nAddress=203.0.113.{2 if idx == 1 else 4}/29\\n"
                 "Gateway=203.0.113.1\\nDNS=10.0.2.3\\n' > /etc/systemd/network/20-wan.network; systemctl restart systemd-networkd; sleep 3; "
                 "install -d -m 700 /etc/dmz/ha; printf dmzvm01 > /etc/dmz/ha/vrrp.secret; "
                 "printf 0123456789abcdef0123456789abcdef0123456789abcdef > /etc/dmz/ha/sync.key; chmod 600 /etc/dmz/ha/vrrp.secret /etc/dmz/ha/sync.key")
        sh(name, "cat > /etc/dmz/gateway.yml <<'X'\n" + ha_cfg(n) + "X\nchmod 600 /etc/dmz/gateway.yml")
        rc, out = sh(name, "dmzctl validate 2>&1 && dmzctl host takeover --rename-links --auto-confirm 2>&1 | tail -5", 900)
        _, st = sh(name, "dmzctl host status | sed -n 's/^state *//p'")
        if not rec(f"V22.{n}-confirmed", st.strip() == "confirmed", f"state={st.strip()!r}" + ("" if st.strip() == "confirmed" else " " + out[-500:])):
            stop_("v22b", "v22a", "v22i")
            return
    _, g = sh("v22a", "nft list chain inet dmz nat_guard")
    rec("V22.guard-loaded", "counter name \"nat_leak\" drop" in g or "counter name nat_leak drop" in g, " ".join(g.split())[-160:])
    boot("v22c", idx=4, push=False, wan=False, lans=(hubs[1],))
    sh("v22c", "rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-lan.network; "
               "systemctl restart systemd-networkd")
    for _ in range(40):
        if "via 10.20.0.1" in sh("v22c", "ip route show default")[1]:
            break
        time.sleep(3)
    _, cip = sh("v22c", "ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1")
    cip = cip.strip()
    sh("v22c", "cat > /root/keepalive.py <<'X'\n" + UDP_KEEPALIVE + "X\n(nohup python3 /root/keepalive.py > /dev/null 2>&1 &)")
    time.sleep(5)

    def isp_since(mark):   # the sources the ISP saw after line `mark` of its log
        _, out = sh("v22i", f"tail -n +{mark + 1} /root/udp-server.log")
        return [ln.split(":")[0] for ln in out.split()]

    def isp_mark():
        _, n = sh("v22i", "wc -l < /root/udp-server.log")
        return int(n.strip() or 0)

    def state(n):
        return sh(n, "cat /run/dmz/ha.state")[1].strip()

    def wait_state(n, want, tries=30):
        for _ in range(tries):
            if state(n) == want:
                return True
            time.sleep(1)
        return False

    def inject(n):
        sh(n, f"conntrack -D -p udp -s {cip} --dport 9200 >/dev/null 2>&1; "
              f"conntrack -I -p udp -s {cip} -d 203.0.113.1 --sport 51820 --dport 9200 -t 120 2>&1")

    def unnated(n):   # the kernel holds the flow without NAT: its reply goes to the client's private address
        return sh(n, f"conntrack -L -p udp --dport 9200 -o extended 2>/dev/null | grep -c 'dst={cip} sport=9200'")[1].strip() not in ("", "0")

    m = isp_mark()
    time.sleep(3)
    first = isp_since(m)
    rec("V22.natted", first and set(first) == {"203.0.113.3"}, f"the ISP sees {sorted(set(first))} (the WAN VIP)")

    # part 1: the daemon on the active node
    m = isp_mark()
    inject("v22a")
    healed = False
    for _ in range(40):
        _, j = sh("v22a", "journalctl -t dmz-nat --no-pager -n 5")
        if "nat_leak counter" in j and "deleted 1" in j:
            healed = True
            break
        time.sleep(1)
    _, c = sh("v22a", "nft list counter inet dmz nat_leak | sed -n 's/.*packets \\([0-9]*\\).*/\\1/p'")
    rec("V22.counted", c.strip() not in ("", "0"), f"nat_leak packets {c.strip()}")
    rec("V22.daemon-healed", healed, " ".join(j.split())[-240:])
    time.sleep(4)
    seen = isp_since(m)
    rec("V22.never-private", cip not in seen, f"the ISP saw {sorted(set(seen))} while the entry existed and after it")
    rec("V22.natted-again", seen[-2:] == ["203.0.113.3"] * 2 if len(seen) >= 2 else False, f"last sources {seen[-3:]}")

    # parts 2 and 3: the pivots (dmzd stopped on the node that holds the entry, so only the MASTER step can heal on the other)
    for tag, frm, to in (("failover", "v22a", "v22b"), ("takeback", "v22b", "v22a")):
        sh(frm, "systemctl stop dmzd")
        m = isp_mark()
        inject(frm)
        time.sleep(4)
        _, ext = sh(to, "conntrackd -C /etc/conntrackd/conntrackd.conf -e 2>/dev/null | grep 'dport=9200'")
        rec(f"V22.{tag}-replicated", cip in ext, "the standby's external cache holds the flow (Q-HA-59 A): " + " ".join(ext.split())[-200:])
        if tag == "failover":
            rc, out = sh(frm, "dmzctl ha failover 2>&1")
        else:
            rc, out = sh(to, "dmzctl ha maintenance off 2>&1")   # preempt: fw-a takes the VIPs back
        rec(f"V22.{tag}", wait_state(to, "MASTER"), " ".join(out.split())[-200:])
        time.sleep(6)
        _, j = sh(to, "journalctl -t dmz-nat -t dmz-ha --no-pager -n 30 | grep -E 'nat-heal|conntrackd -c'")
        rec(f"V22.{tag}-master-step", "VRRP MASTER" in j and "nat-heal" in j or not unnated(to),
            "the MASTER step healed after the commit: " + " ".join(j.split())[-260:])
        rec(f"V22.{tag}-no-entry", not unnated(to), "no entry without NAT is left on the new active node")
        seen = isp_since(m)
        rec(f"V22.{tag}-never-private", cip not in seen and bool(seen) and seen[-1] == "203.0.113.3", f"the ISP saw {sorted(set(seen))}, last {seen[-1:]}")
        sh(frm, "systemctl start dmzd")

    # part 4: no injected entry. A flow that was NATed before a pivot keeps its source port through the failover and the takeback (R-NAT-3, R-NAT-9): the
    # ISP sees the WAN VIP with port 51820 only, and the flow's packets do not stop for long (the keepalive sends one a second).
    def isp_ports(mark):
        _, out = sh("v22i", f"tail -n +{mark + 1} /root/udp-server.log")
        return out.split()

    for tag, frm, to in (("failover", "v22a", "v22b"), ("takeback", "v22b", "v22a")):
        m = isp_mark()
        if tag == "failover":
            rc, out = sh(frm, "dmzctl ha failover 2>&1")
        else:
            rc, out = sh(to, "dmzctl ha maintenance off 2>&1")   # preempt, as part 3
        ok = wait_state(to, "MASTER")
        time.sleep(8)
        seen = isp_ports(m)
        rec(f"V22.{tag}-port-kept", ok and bool(seen) and set(seen) == {"203.0.113.3:51820"},
            f"the ISP saw {sorted(set(seen))} in {len(seen)} packets through the {tag} (want only 203.0.113.3:51820)")
        # about 1 packet a second over ~8 s plus the move: a long stall shows as too few packets
        rec(f"V22.{tag}-flow-continues", len(seen) >= 8, f"{len(seen)} packets in the window")
    sh("v22c", "pkill -f '[k]eepalive.py'")
    stop_("v22c", "v22b", "v22a", "v22i")


S1_HUBS = (12420, 12421, 12422)   # the WAN segment, the LAN, the HA link: own hubs
TCP_ECHO = """import socketserver
class H(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            self.wfile.write(line)
            self.wfile.flush()
            with open('/root/tcp-flow.log', 'a') as f:
                f.write('%s:%s %s\\n' % (self.client_address[0], self.client_address[1], line.decode().strip()))
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(('0.0.0.0', 9100), H).serve_forever()
"""
TCP_FLOW = """import socket, time
s = socket.create_connection(('203.0.113.1', 9100), 5)
s.settimeout(4)
i = 0
f = open('/root/flow.log', 'a', buffering=1)
while True:
    i += 1
    try:
        s.sendall(('%d\\n' % i).encode())
        if not s.recv(64):
            raise OSError('closed')
        f.write('%d ok %s\\n' % (i, time.time()))
    except OSError as e:
        f.write('%d fail %s %s\\n' % (i, time.time(), e))
        if 'timed out' not in str(e):
            break
    time.sleep(1)
"""


def split_cfg(node):
    """S1: the split-ha document of one node: no node IPv4 on the WAN or the LAN (R-SPLIT-12, networks 203.0.113.0/29 and 10.20.0.0/24), slices a (VIPs 10.20.0.11, WAN .3, owner fw-a) and b (10.20.0.12, WAN .5, owner fw-b)."""
    me, peer = (1, 2) if node == "a" else (2, 1)
    return f"""schema_version: 2
hostname: fw-{node}
wan:
  match: {{mac: "52:54:00:aa:00:0{me}"}}
  name: wan0
  mode: gateway
  network: 203.0.113.0/29
  gateway: 203.0.113.1
  dns: [10.0.2.3]
lan:
  match: {{mac: "52:54:00:bb:00:0{me}"}}
  name: lan0
  network: 10.20.0.0/24
  dhcp:
    enabled: true
    range: 10.20.0.100 - 10.20.0.149
    reservations:
      - {{hostname: ca, mac: "52:54:00:aa:00:04", ip: 10.20.0.150}}
      - {{hostname: cb, mac: "52:54:00:aa:00:06", ip: 10.20.0.151}}
  dns: {{enabled: true}}
ha:
  enabled: true
  mode: split
  role: {"primary" if node == "a" else "secondary"}
  interface:
    match: {{mac: "52:54:00:cc:00:0{me}"}}
    name: ha0
    address: 192.168.255.{me}/30
  peer: 192.168.255.{peer}
  vrid: 30
  auth_pass_file: /etc/dmz/ha/vrrp.secret
  sync_key_file: /etc/dmz/ha/sync.key
  slices:
    - name: a
      owner: primary
      lan: {{lan0: 10.20.0.11/24}}
      wan: 203.0.113.3/29
      ranges: {{lan0: 10.20.0.100 - 10.20.0.124}}
      reservations: [10.20.0.150]
    - name: b
      owner: secondary
      lan: {{lan0: 10.20.0.12/24}}
      wan: 203.0.113.5/29
      ranges: {{lan0: 10.20.0.125 - 10.20.0.149}}
      reservations: [10.20.0.151]
firewall:
  lan_to_wan: allow
  wan_to_local: [icmp]
  lan_to_local: [ssh, dhcp, dns, icmp]
"""


def s1(publish=False):
    hubs = S1_HUBS
    boot("s1i", idx=5, push=False, lans=(hubs[0],))
    sh("s1i", "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
              "printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-up.network; "
              "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=203.0.113.1/29\\n' > /etc/systemd/network/31-wan.network; "
              "systemctl restart systemd-networkd; sleep 4; nft add table ip nat; "
              "nft add chain ip nat post '{ type nat hook postrouting priority 100; }'; nft add rule ip nat post oifname eth0 masquerade; "
              "mkdir -p /srv && cd /srv && (nohup python3 -m http.server 9000 > /root/isp-http.log 2>&1 &)")
    sh("s1i", "cat > /root/tcp-echo.py <<'X'\n" + TCP_ECHO + "X\n(nohup python3 /root/tcp-echo.py > /dev/null 2>&1 &)")
    for n, idx in (("a", 1), ("b", 2)):
        name = "s1" + n
        boot(name, idx=idx, wan=False, lans=hubs)
        sh(name, f"rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nAddress=203.0.113.{2 if idx == 1 else 4}/29\\n"
                 "Gateway=203.0.113.1\\nDNS=10.0.2.3\\n' > /etc/systemd/network/20-wan.network; systemctl restart systemd-networkd; sleep 3; "
                 "install -d -m 700 /etc/dmz/ha; printf dmzvm01 > /etc/dmz/ha/vrrp.secret; "
                 "printf 0123456789abcdef0123456789abcdef0123456789abcdef > /etc/dmz/ha/sync.key; chmod 600 /etc/dmz/ha/vrrp.secret /etc/dmz/ha/sync.key")
        sh(name, "cat > /etc/dmz/gateway.yml <<'X'\n" + split_cfg(n) + "X\nchmod 600 /etc/dmz/gateway.yml")
        rc, out = sh(name, "dmzctl validate 2>&1 && dmzctl host takeover --rename-links --auto-confirm 2>&1 | tail -5", 900)
        _, st = sh(name, "dmzctl host status | sed -n 's/^state *//p'")
        if not rec(f"S1.{n}-confirmed", st.strip() == "confirmed", f"state={st.strip()!r}" + ("" if st.strip() == "confirmed" else " " + out[-500:])):
            stop_("s1b", "s1a", "s1i")
            return
    # fw-a was alone when it came up and took both slices; fw-b would take its own back only after the 300 s hold-down (R-SPLIT-5). Placing the slices is an
    # election of both nodes at once: both guards (the elector, R-SPLIT-11) restart together and each wins its own slice by priority after the
    # startup grace (three dead intervals, R-ELECT-5).
    import threading
    ts = [threading.Thread(target=sh, args=(n, "systemctl restart dmz-ha-guard")) for n in ("s1a", "s1b")]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    time.sleep(25)
    for n in ("s1a", "s1b"):
        _, ka = sh(n, "systemctl is-active keepalived; test -e /etc/keepalived/keepalived.conf && echo conf-present")
        rec(f"S1.{n}-no-keepalived", "conf-present" not in ka and ka.split()[0] != "active", "keepalived does not run in split-ha (R-SPLIT-11): " + " ".join(ka.split()))

    def addrs(n):
        return " ".join(sh(n, "ip -br addr show wan0; ip -br addr show lan0")[1].split())

    a, b = addrs("s1a"), addrs("s1b")
    rec("S1.own-slices", "10.20.0.11/24" in a and "203.0.113.3/29" in a and "10.20.0.12/24" not in a and "203.0.113.5/29" not in a
        and "10.20.0.12/24" in b and "203.0.113.5/29" in b and "10.20.0.11/24" not in b and "203.0.113.3/29" not in b,
        f"each node holds only its own slice's VIPs; a: {a} b: {b}")
    _, sa = sh("s1a", "dmzctl ha status 2>&1")
    _, sb = sh("s1b", "dmzctl ha status 2>&1")
    rec("S1.status-owners", "a        owner primary   carried here" in sa and "b        owner secondary carried by the peer" in sa
        and "b        owner secondary carried here" in sb and "a        owner primary   carried by the peer" in sb,
        "a: " + " ".join(sa[sa.find("slices"):].split())[:300] + " b: " + " ".join(sb[sb.find("slices"):].split())[:300])
    # the clients: ca (reservation in slice a), cb (reservation in slice b)
    for cn, idx, hub_idx in (("s1ca", 4, 0), ("s1cb", 6, 0)):
        boot(cn, idx=idx, push=False, wan=False, lans=(hubs[1],))
        sh(cn, "rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-lan.network; "
               "systemctl restart systemd-networkd")
    got = {}
    for cn, ip, gw in (("s1ca", "10.20.0.150", "10.20.0.11"), ("s1cb", "10.20.0.151", "10.20.0.12")):
        r = ""
        for _ in range(40):
            _, r = sh(cn, "ip -4 -br addr show eth0; ip route show default")
            if ip in r and f"via {gw}" in r:
                break
            time.sleep(3)
        got[cn] = r
        rec(f"S1.{cn}-lease", ip in r and f"via {gw}" in r, f"the reserved lease {ip} with its slice's VIP {gw} as gateway: " + r.replace("\n", " | "))
    # report-148: a Kea that started while its node held only its own slice still answers the other slice's clients
    for n in ("s1a", "s1b"):
        sh(n, "systemctl reset-failed kea-dhcp4; systemctl restart kea-dhcp4")
    time.sleep(20)
    vm.put("s1cb", os.path.join(REPO, "tests/rig/dhcpc.py"), "/root/dhcpc.py")
    rc, r = sh("s1cb", "cd /root && python3 -c \"import dhcpc; print(dhcpc.discover_request('eth0', '52:54:00:aa:00:06'))\" 2>&1 | tail -1")
    rec("S1.slice-b-lease-after-restart", "10.20.0.151" in r and "server=10.20.0.12" in r, r.strip())
    sh("s1ca", "curl -s -m 10 -o /dev/null http://203.0.113.1:9000/")
    sh("s1cb", "curl -s -m 10 -o /dev/null http://203.0.113.1:9000/")
    _, log = sh("s1i", "cat /root/isp-http.log")
    rec("S1.snat-per-slice", "203.0.113.3" in log and "203.0.113.5" in log, "the ISP sees ca from 203.0.113.3 and cb from 203.0.113.5 (R-SPLIT-6): " + " ".join(log.split())[-200:])
    if publish:
        s2_publish(addrs)
        stop_("s1ca", "s1cb", "s1b", "s1a", "s1i")
        return
    s1_echo()
    sh("s1ca", "cat > /root/tcp-flow.py <<'X'\n" + TCP_FLOW + "X\n(nohup python3 /root/tcp-flow.py > /dev/null 2>&1 &)")
    time.sleep(6)
    _, n0 = sh("s1ca", "grep -c ' ok ' /root/flow.log")
    rec("S1.flow-before", int(n0.strip() or 0) >= 3, f"{n0.strip()} round trips of the open connection before the failover")

    # the failover of slice a: fw-a's guard stops (the clean stop of R-ELECT-11: a STOP advert, then its VIPs go)
    sh("s1a", "systemctl stop dmz-ha-guard")
    moved = ""
    for _ in range(20):
        moved = addrs("s1b")
        if "10.20.0.11/24" in moved and "203.0.113.3/29" in moved:
            break
        time.sleep(2)
    rec("S1.slice-moved", "10.20.0.11/24" in moved and "203.0.113.3/29" in moved and "10.20.0.12/24" in moved and "203.0.113.5/29" in moved,
        "fw-b carries both slices: " + moved)
    _, sb = sh("s1b", "dmzctl ha status 2>&1")
    rec("S1.status-after", "a        owner primary   carried here" in sb and "the peer's slice, carried here: the owner takes it back" in sb, " ".join(sb.split())[-300:])
    time.sleep(10)
    _, r = sh("s1ca", "ip route show default")
    rec("S1.client-gateway-kept", "via 10.20.0.11" in r, "ca keeps the gateway address of its slice: " + r.strip())
    rc, _ = sh("s1ca", "curl -s -m 10 -o /dev/null http://203.0.113.1:9000/")
    rec("S1.client-internet", rc == 0, "ca reaches the ISP through fw-b")
    _, log = sh("s1i", "tail -2 /root/isp-http.log")
    rec("S1.snat-kept", "203.0.113.3" in log, "the ISP still sees ca from the slice's WAN VIP 203.0.113.3, now sent by fw-b: " + " ".join(log.split())[-120:])
    _, fl = sh("s1ca", "tail -4 /root/flow.log")
    _, n1 = sh("s1ca", "grep -c ' ok ' /root/flow.log")
    alive = sh("s1ca", "pgrep -f '[t]cp-flow.py'")[0] == 0
    rec("S1.connection-survives", alive and int(n1.strip() or 0) > int(n0.strip() or 0) + 5 and "fail" not in fl.split("\n")[-2],
        f"the same TCP connection to the ISP is alive ({n0.strip()} -> {n1.strip()} round trips): " + " ".join(fl.split())[-160:])
    _, fm = sh("s1i", "awk '{print $1}' /root/tcp-flow.log | sort -u")
    rec("S1.one-source-port", len(fm.split()) == 1 and fm.split()[0].startswith("203.0.113.3:"), "the ISP saw one source, the slice's WAN VIP and one port: " + " ".join(fm.split()))

    # fw-a comes back: preemption is the default (Q-HA-48), but only after the 300 s hold-down (R-SPLIT-5)
    sh("s1a", "systemctl start dmz-ha-guard")
    back_at = time.time()
    time.sleep(25)
    a, b = addrs("s1a"), addrs("s1b")
    rec("S1.hold-down", "10.20.0.11/24" in b and "10.20.0.11/24" not in a and "10.20.0.12/24" not in a, f"fw-a back, fw-b keeps both slices during the hold-down; a: {a} b: {b}")
    _, sa = sh("s1a", "dmzctl ha status 2>&1")
    rec("S1.status-owner-away", "this node's own slice, carried by the peer: the owner takes it back" in sa, " ".join(sa.split())[-300:])
    early = ""
    while time.time() - back_at < 280:
        a = addrs("s1a")
        if "10.20.0.11/24" in a and not early:
            early = f"at {time.time() - back_at:.0f} s: {a}"
        time.sleep(10)
    got = ""
    while time.time() - back_at < 360 and not got:
        a, b = addrs("s1a"), addrs("s1b")
        if "10.20.0.11/24" in a and "203.0.113.3/29" in a and "10.20.0.11/24" not in b:
            got = f"{time.time() - back_at:.0f} s"
        else:
            time.sleep(5)
    rec("S1.failback-after-hold-down", got != "" and not early, f"fw-a took slice a back after {got or 'never (360 s)'}" + (f"; too early, {early}" if early else "") + f"; a: {a} b: {b}")
    rc, _ = sh("s1ca", "curl -s -m 10 -o /dev/null http://203.0.113.1:9000/")
    rec("S1.failback-client-internet", rc == 0, "ca reaches the ISP after its slice went back to fw-a")
    # forged frames (R-ELECT-21): a LAN client sends unsigned and garbage UDP to both nodes' elector port; nothing moves
    before = (addrs("s1a"), addrs("s1b"))
    sh("s1ca", "python3 - <<'X'\nimport os, socket\ns = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)\n"
               "for i in range(300):\n    for a in ('fe80::1', 'fe80::2'):\n        try:\n            s.sendto(os.urandom(64 + i % 400), (a + '%eth0', 7946))\n"
               "        except OSError:\n            pass\nX")
    time.sleep(10)
    after = (addrs("s1a"), addrs("s1b"))
    rec("S1.forged-frames", after == before, f"300 forged frames to each node's elector port moved nothing; before {before} after {after}")
    # kill -9 of the holder's guard (R-ELECT-13): its VIPs expire by themselves (the address lifetime is not refreshed), systemd restarts the guard,
    # and after the restart every slice has exactly one holder
    vips = ("10.20.0.11/24", "10.20.0.12/24", "203.0.113.3/29", "203.0.113.5/29")
    sh("s1b", "systemctl kill -s KILL dmz-ha-guard")
    time.sleep(4)
    b = addrs("s1b")
    rec("S1.kill9-vips-expire", not any(v in b for v in vips), f"4 s after kill -9 fw-b holds no VIP: {b}")
    time.sleep(26)
    a, b = addrs("s1a"), addrs("s1b")
    one = all((v in a) != (v in b) for v in vips)
    rec("S1.kill9-one-holder", one, f"30 s after kill -9 every VIP is on exactly one node; a: {a} b: {b}")
    rc, _ = sh("s1ca", "curl -s -m 10 -o /dev/null http://203.0.113.1:9000/")
    rec("S1.kill9-client-internet", rc == 0, "ca reaches the ISP after the kill -9")
    sh("s1ca", "pkill -f '[t]cp-flow.py'")
    stop_("s1cb", "s1ca", "s1b", "s1a", "s1i")


S2_SERVER = """import socket, ssl, subprocess, sys, threading
ME = sys.argv[1]
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '9', '-subj', '/CN=' + ME,
                '-keyout', '/root/k.pem', '-out', '/root/c.pem'], check=True, capture_output=True)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/root/c.pem', '/root/k.pem')
def one(c, tls, peer):
    try:
        if tls:
            c = ctx.wrap_socket(c, server_side=True)
        while True:
            d = c.recv(4096)
            if not d:
                return
            if d.startswith(b'GET '):
                body = (ME + (' tls ' if tls else ' plain ') + d.split()[1].decode() + ' from ' + peer).encode()
                c.sendall(b'HTTP/1.1 200 OK\\r\\nConnection: close\\r\\nContent-Length: %d\\r\\n\\r\\n' % len(body) + body)
                return
            c.sendall(d)
    except Exception:
        pass
    finally:
        c.close()
def serve(port, tls):
    s = socket.create_server(('0.0.0.0', port))
    while True:
        c, a = s.accept()
        threading.Thread(target=one, args=(c, tls, a[0]), daemon=True).start()
for port, tls in ((443, True), (80, False), (8080, False)):
    threading.Thread(target=serve, args=(port, tls)).start()
"""

S2_HOLD = """import socket, ssl, sys, time
ctx = ssl._create_unverified_context()
c = ctx.wrap_socket(socket.create_connection((sys.argv[1], 443), 5), server_hostname=sys.argv[2])
c.settimeout(5)
t0 = time.time()
n = 0
try:
    while time.time() - t0 < float(sys.argv[3]):
        c.sendall(b'ping')
        assert c.recv(99) == b'ping'
        n += 1
        time.sleep(0.5)
    print('held', n)
except Exception as e:
    print('lost after', n, repr(e))
"""

S2_CONF = "f=/etc/dmz/gateway.yml; [ -e /etc/dmz/node.yml ] && f=/etc/dmz/dmzd.yml; [ -s $f ] || f=/etc/dmz/gateway.yml; "

S2_PUBLISH = """  publish:
    - wan_ip: 203.0.113.3
      hosts:
        - {name: app.example.org, to: 10.20.0.150}
        - {name: "*.media.example.org", to: 10.20.0.151}
    - wan_ip: 203.0.113.5
      hosts:
        - {name: shop.example.org, to: 10.20.0.151, acme_port: 80}
"""


def s2_haproxy(n):
    """Install haproxy before the apply asks for it: the image's package list is older than what the mirrors still hold, so pacman -S cannot. The host fetches that
    day's packages from the Arch archive (signed, checked by pacman -U in the guest) and keeps them."""
    _, day = sh(n, "date -r /var/lib/pacman/sync/extra.db +%Y/%m/%d")
    _, names = sh(n, "pacman -Sp --print-format '%f' haproxy")
    d = os.path.join(vm.HERE, "pkg")
    os.makedirs(d, exist_ok=True)
    sh(n, "mkdir -p /root/pkg")
    for f in [x for x in names.split() if x.endswith(".pkg.tar.zst")]:
        for g in (f, f + ".sig"):
            if not os.path.exists(os.path.join(d, g)):
                subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", os.path.join(d, g), f"https://archive.archlinux.org/repos/{day.strip()}/extra/os/x86_64/{g}"], check=True)
            vm.put(n, os.path.join(d, g), "/root/pkg/" + g)
    rc, out = sh(n, "pacman -U --noconfirm --needed /root/pkg/*.pkg.tar.zst 2>&1 | tail -3; haproxy -v | head -1")
    print(f"{n}: {' '.join(out.split())[-160:]}", flush=True)


def s2_publish(addrs):
    for cn in ("s1ca", "s1cb"):
        sh(cn, "cat > /root/srv.py <<'X'\n" + S2_SERVER + "X\n(nohup python3 /root/srv.py " + cn + " > /root/srv.log 2>&1 &)")
    sh("s1i", "cat > /root/hold.py <<'X'\n" + S2_HOLD + "X")
    for n in ("s1a", "s1b"):
        s2_haproxy(n)
        rc, out = sh(n, S2_CONF + "cat > /root/publish.yml <<'X'\n" + S2_PUBLISH + "X\nsed -i '/^firewall:/r /root/publish.yml' $f; "
                        "dmzctl validate 2>&1 | tail -2; (dmzctl apply; echo rc=$?) 2>&1 | tail -8; dmzctl confirm 2>&1", 900)
        rec(f"S2.{n}-applied", "rc=0" in out and "did not start" not in out, " ".join(out.split())[-400:])
        _, u = sh(n, "systemctl is-active dmz-publish.socket dmz-publish.service; ss -Hltn | awk '{print $4}' | grep '^203' | sort | tr '\\n' ' '")
        rec(f"S2.{n}-listens", u.split() == ["active", "active", "203.0.113.3:443", "203.0.113.5:443", "203.0.113.5:80"],
            "both slices' addresses, held or not (R-FW-47): " + " ".join(u.split()))
        _, c = sh(n, "for p in $(pgrep -x haproxy); do grep -E '^(Uid|CapEff|CapBnd|NoNewPrivs)' /proc/$p/status; done; sysctl -n net.ipv4.ip_nonlocal_bind")
        w = c.split()
        rec(f"S2.{n}-no-privilege", w.count("61100") == 8 and w.count("0000000000000000") == 4 and w[-1] == "0", "user 61100, no capability, ip_nonlocal_bind 0 (R-FW-48): " + " ".join(w))

    def get(host, vip, path="/", scheme="https", opt=""):
        port = 443 if scheme == "https" else 80
        rc, out = sh("s1i", f"curl -sk -m 8 {opt} --resolve {host}:{port}:{vip} -w ' [%{{http_code}} %{{redirect_url}}]' {scheme}://{host}{path}")
        return rc, out.strip()

    for tid, host, vip, want in (("name-a", "app.example.org", "203.0.113.3", "s1ca tls"), ("wildcard", "x.y.media.example.org", "203.0.113.3", "s1cb tls"),
                                 ("name-b", "shop.example.org", "203.0.113.5", "s1cb tls")):
        rc, out = get(host, vip)
        rec(f"S2.{tid}", rc == 0 and out.startswith(want), f"{host} on {vip}: {out}")
    for tid, host, vip in (("unknown-name", "nope.example.org", "203.0.113.3"), ("other-address", "shop.example.org", "203.0.113.3")):
        rc, out = get(host, vip)
        rec(f"S2.{tid}", rc != 0 and "s1c" not in out, f"{host} on {vip} is closed: curl rc {rc} {out}")
    _, out = sh("s1i", "curl -sk -m 8 https://203.0.113.3/; echo rc=$?")
    rec("S2.no-name", "rc=0" not in out and "s1c" not in out, "no server name is closed: " + out.strip())
    acme = "/.well-known/acme-challenge/tok"
    _, out = get("shop.example.org", "203.0.113.5", acme, "http")
    rec("S2.acme", out.startswith("s1cb plain " + acme) and "[200" in out, out)
    _, out = get("shop.example.org", "203.0.113.5", "/login", "http")
    rec("S2.http-redirects", "[301 https://shop.example.org/login]" in out and "s1cb" not in out, out)
    _, out = get("nope.example.org", "203.0.113.5", acme, "http")
    rec("S2.http-unknown", "[404" in out and "s1cb" not in out, out)
    rc, out = get("app.example.org", "203.0.113.3", acme, "http")
    rec("S2.http-closed", rc != 0 and "s1ca" not in out, f"no acme_port on the address, port 80 stays closed: rc {rc} {out}")

    # R-FW-48: what a taken-over proxy could reach. The same connections as root are the control.
    probe = ("for t in 10.20.0.150:443 10.20.0.151:80 10.20.0.150:8080 10.20.0.150:22 192.168.255.2:22 127.0.0.1:22 203.0.113.1:9000; do "
             "timeout 3 %s bash -c \"exec 3<>/dev/tcp/${t%%:*}/${t##*:}\" 2>/dev/null && echo $t=yes || echo $t=no; done")
    _, u = sh("s1a", probe % "setpriv --reuid 61100 --regid 61100 --clear-groups")
    _, rt = sh("s1a", probe % "")
    rec("S2.contained", u.split() == ["10.20.0.150:443=yes", "10.20.0.151:80=yes", "10.20.0.150:8080=no", "10.20.0.150:22=no", "192.168.255.2:22=no", "127.0.0.1:22=no", "203.0.113.1:9000=no"]
        and all(x in rt for x in ("8080=yes", "192.168.255.2:22=yes", "127.0.0.1:22=yes", "9000=yes")), "as the proxy's user: " + " ".join(u.split()) + "; as root: " + " ".join(rt.split()))

    # a reload keeps an open connection: a new name, then the name answers
    sh("s1i", "(nohup python3 /root/hold.py 203.0.113.3 app.example.org 40 > /root/hold.log 2>&1 &)")
    time.sleep(3)
    rc, out = sh("s1a", S2_CONF + "sed -i 's/app.example.org, to: 10.20.0.150}/&\\n        - {name: new.example.org, to: 10.20.0.150}/' $f; "
                        "dmzctl apply 2>&1 | tail -6 && dmzctl confirm 2>&1", 600)
    r1, o1 = get("new.example.org", "203.0.113.3")
    time.sleep(40)
    _, h = sh("s1i", "cat /root/hold.log")
    rec("S2.reload", r1 == 0 and o1.startswith("s1ca tls") and h.startswith("held"), f"new name: {o1}; the open connection: {h.strip()}; apply: " + " ".join(out.split())[-200:])

    # a killed proxy comes back; no slice moves
    a0, b0 = addrs("s1a"), addrs("s1b")
    sh("s1a", "pkill -9 -x haproxy")
    t0 = time.time()
    ok = False
    while time.time() - t0 < 30 and not ok:
        ok = get("app.example.org", "203.0.113.3")[0] == 0
    dt = time.time() - t0
    rec("S2.killed", ok and (addrs("s1a"), addrs("s1b")) == (a0, b0), f"served again {dt:.1f} s after kill -9, the slices did not move")

    # the failover of slice a: the proxy on fw-b already listens
    q = "systemctl show dmz-publish.service -p MainPID -p ActiveEnterTimestampMonotonic"
    _, p0 = sh("s1b", q)
    sh("s1a", "systemctl stop dmz-ha-guard")
    t0 = time.time()
    ok, out = False, ""
    while time.time() - t0 < 30 and not ok:
        rc, out = get("app.example.org", "203.0.113.3", opt="--connect-timeout 1")
        ok = rc == 0 and out.startswith("s1ca tls")
    dt = time.time() - t0
    _, p1 = sh("s1b", q)
    rec("S2.failover", ok and p0 == p1 and "203.0.113.3/29" in addrs("s1b"), f"fw-b serves slice a's name {dt:.1f} s after the stop, the proxy not restarted: {out}")
    _, out = get("shop.example.org", "203.0.113.5", acme, "http")
    rec("S2.failover-b", out.startswith("s1cb plain"), "slice b is untouched: " + out)

    # a reboot of the node without a slice: the sockets open on addresses it does not hold
    st = reboot("s1a")
    _, u = sh("s1a", "systemctl is-active dmz-publish.socket dmz-publish.service; ss -Hltn | grep -c '203.0.113'; systemctl --failed --no-legend | tr '\\n' ' '")
    rec("S2.reboot", u.split()[:3] == ["active", "active", "3"], f"after a reboot ({st}): " + " ".join(u.split()))

    # the key removed
    rc, out = sh("s1b", S2_CONF + "sed -i '/^  publish:/,/acme_port/d' $f; dmzctl apply 2>&1 | tail -6 && dmzctl confirm 2>&1", 600)
    _, u = sh("s1b", "ls /etc/systemd/system/ /etc/haproxy | grep -E 'dmz-publish|dmzd.cfg'; pgrep -x haproxy; ss -Hltn | grep 203.0.113; nft list ruleset | grep -c 61100")
    rc2, o2 = get("app.example.org", "203.0.113.3")
    rec("S2.removed", rc == 0 and u.split() == ["0"] and rc2 != 0, f"left on fw-b: {u.split()}; curl rc {rc2}; " + " ".join(out.split())[-200:])


S1_CHURN = """import sys, time, urllib.request
ok = fail = 0
end = time.time() + float(sys.argv[1])
while time.time() < end:
    t = time.time()
    try:
        urllib.request.urlopen("http://203.0.113.1:9000/", timeout=4).read()
        ok += 1
    except OSError:
        fail += 1
    time.sleep(max(0, 0.02 - (time.time() - t)))
print(ok, fail)
"""


def s1_echo():
    """report-136, Q-HA-59 (split-ha action): does a split pair, which keeps conntrackd without an external cache (R-SPLIT-7), echo the flows back?
    A minute of short HTTP connections from ca (slice a, carried by fw-a) to the ISP; conntrackd's counters on both nodes before and after. On a VIP
    pair with 1B the active node injected about one create per own connection, the destroys broke live entries and requests failed (run 1690)."""
    def counts(n):
        _, out = sh(n, "conntrackd -C /etc/conntrackd/conntrackd.conf -s 2>/dev/null")
        res, sec = {}, ""
        for ln in out.splitlines():
            ln = ln.strip()
            if ln.endswith(":") and not any(ch.isdigit() for ch in ln):
                sec = ln[:-1].split(" (")[0]
            elif ":" in ln and sec in ("cache internal", "cache external", "external inject"):
                k, _, v = ln.partition(":")
                num = v.split()[0] if v.split() else ""
                if num.isdigit():
                    res[f"{sec}/{k.strip()}"] = int(num)
        return res
    c0 = {n: counts(n) for n in ("s1a", "s1b")}
    sh("s1ca", "cat > /root/churn.py <<'X'\n" + S1_CHURN + "X")
    _, out = sh("s1ca", "python3 /root/churn.py 60", 120)
    ok, fail = (int(x) for x in (out.split() + ["0", "0"])[:2])
    time.sleep(3)
    for n in ("s1a", "s1b"):
        c1 = counts(n)
        d = {k: v - c0[n].get(k, 0) for k, v in c1.items() if v - c0[n].get(k, 0)}
        rec(f"S1.echo-counters-{n}", True, f"conntrackd counters that rose on {n} during the churn (information): {dict(sorted(d.items()))}")
    a = {k: v - c0["s1a"].get(k, 0) for k, v in counts("s1a").items()}
    own, back = a.get("cache internal/connections created", 0), a.get("external inject/connections created", 0)
    rec("S1.echo-churn", fail == 0 and ok > 100, f"{ok} short connections from ca through fw-a, {fail} failed (report-136: a VIP pair with no external cache lost about 0.7 %)")
    rec("S1.echo-no-echo", own > 0 and back * 4 < own, f"fw-a made {own} entries of its own and took {back} back from fw-b through external inject (an echo would be about one per entry)")


def v16():
    """`dmzctl ha add` stops after the primary's apply (the second box refuses its takeover): the primary is standalone again at once, the client works."""
    bed = ha_add_bed("v16")
    if not bed:
        return
    a, b, i, cl, baddr = bed
    sh(b, "mv /usr/bin/dmzctl /usr/bin/dmzctl.real; printf '#!/bin/sh\\ncase \"$*\" in *\"host takeover\"*) echo refused by the test >&2; exit 1;; esac\\n"
          "exec /usr/bin/dmzctl.real \"$@\"\\n' > /usr/bin/dmzctl; chmod 755 /usr/bin/dmzctl")
    rc, out = sh(a, f"dmzctl ha add --yes admin@{baddr} > /root/ha-add.log 2>&1; echo rc=$?; grep -E '^STOPPED|standalone again' /root/ha-add.log", 2400)
    rec("V16.ha-add-stops", "rc=1" in out and "STOPPED" in out and "standalone again" in out, " ".join(out.split())[-700:])
    _, cfg = sh(a, "sha256sum -c --quiet /root/standalone.sum && echo same; ip -br link show ha0 2>&1 | head -1; systemctl is-active dmz-ha-add-revert.timer")
    rec("V16.primary-standalone", cfg.startswith("same"), " ".join(cfg.split()))
    _, lan = sh(a, "ip -4 -br addr show lan0")
    rec("V16.lan-address", "10.20.0.1/24" in lan, " ".join(lan.split()))
    rec("V16.client-after", client_ok(cl, 15), "the LAN client works through the standalone box again")
    stop_(cl, b, a, i)


def v18():
    """report-73, Q-HA-37: the pairing fails after the second box's takeover. The second box is stopped and rolled back first; afterwards only the
    primary holds the LAN address and the WAN lease, the client works, and both journals are on (Q-HA-36)."""
    bed = ha_add_bed("v18")
    if not bed:
        return
    a, b, i, cl, baddr = bed
    sh(b, "mv /usr/bin/dmzctl /usr/bin/dmzctl.real; printf '#!/bin/sh\\ncase \"$*\" in \"ha pair\"*) echo pairing refused by the test >&2; exit 1;; esac\\n"
          "exec /usr/bin/dmzctl.real \"$@\"\\n' > /usr/bin/dmzctl; chmod 755 /usr/bin/dmzctl")
    rc, out = sh(a, f"dmzctl ha add --yes admin@{baddr} > /root/ha-add.log 2>&1; echo rc=$?; grep -E '^STOPPED|^stopping the second box|^  the second box|^#  THE SECOND|standalone again' /root/ha-add.log", 2400)
    rec("V18.ha-add-stops", "rc=1" in out and "STOPPED" in out and "stopped and rolled back" in out and "standalone again" in out,
        " ".join(out.split())[-900:])
    # for a minute: the second box holds neither the LAN address nor a WAN lease, and is not MASTER; the primary holds both
    bad, good = [], 0
    for _ in range(12):
        _, sb = sh(b, "ip -4 -o addr show | awk '{print $2, $4}'; cat /run/dmz/ha.state 2>/dev/null; systemctl is-active keepalived")
        _, sa = sh(a, "ip -4 -o addr show | awk '{print $2, $4}'")
        if "10.20.0.1/" in sb or "198.51.100." in "\n".join(l for l in sb.splitlines() if not l.startswith("eth0")) or "MASTER" in sb:
            bad.append(" ".join(sb.split()))
        if "10.20.0.1/24" in sa and "198.51.100." in sa:
            good += 1
        time.sleep(5)
    rec("V18.second-box-holds-nothing", not bad, "the second box never held the LAN address, a WAN lease or MASTER" if not bad else bad[0][:400])
    rec("V18.primary-holds-both", good >= 10, f"the primary held 10.20.0.1 and its WAN lease in {good}/12 samples")
    _, cfg = sh(a, "sha256sum -c --quiet /root/standalone.sum && echo same")
    rec("V18.primary-standalone", cfg.startswith("same"), " ".join(cfg.split()))
    rec("V18.client-after", client_ok(cl, 15), "the LAN client works through the standalone box")
    _, ja = sh(a, "dmzctl journal status")
    _, jb = sh(b, "dmzctl.real journal status; dmzctl.real journal show 2>/dev/null | grep -c takeover")
    rec("V18.journal-both", "(ha add)" in ja and "(ha add --receive)" in jb and jb.strip().split("\n")[-1] not in ("", "0"),
        f"{a}: {' '.join(ja.split())[:120]} | {b}: {' '.join(jb.split())[:160]}")
    stop_(cl, b, a, i)


def alerts_firing(n):
    _, out = sh(n, "curl -s --unix-socket /run/dmz/dmzd.sock http://dmzd/v1/alerts")
    try:
        return [(a.get("id"), a.get("subject")) for a in json.loads(out).get("alerts", []) if a.get("state", "firing") == "firing"]
    except ValueError:
        return [("unreadable", out[:200])]


def v19():
    """Q-ALERT-4: AL-WAN-2 when the ISP stops answering DHCP; AL-NET-9 when another machine takes the box's WAN address."""
    bed = ha_add_bed("v19")
    if not bed:
        return
    a, b, i, cl, baddr = bed
    vm.stop(b)
    _, ok = sh(a, "dmzctl doctor 2>&1 | grep -E 'wan.lease|net.duplicate'")
    rec("V19.healthy", "ok" in ok and "AL-WAN-2" not in ok and "AL-NET-9" not in ok, " | ".join(l.strip() for l in ok.splitlines()))
    _, wanip = sh(a, "ip -4 -o addr show wan0 | awk '{print $4}' | head -1")
    wanip = wanip.strip()
    # the ISP stops serving DHCP; the box loses its lease
    sh(i, "sed -i 's/^DHCPServer=yes/DHCPServer=no/' /etc/systemd/network/31-wan.network; networkctl reload; networkctl reconfigure eth1")
    sh(a, "ip addr flush dev wan0 scope global; networkctl reconfigure wan0")
    time.sleep(5)
    _, doc = sh(a, "dmzctl doctor 2>&1 | grep wan.lease")
    rec("V19.doctor-wan-lease", "DEFECT" in doc and "AL-WAN-2" in doc, " ".join(doc.split())[:300])
    fired = []
    for _ in range(20):
        fired = alerts_firing(a)
        if ("AL-WAN-2", "wan0") in fired:
            break
        time.sleep(5)
    rec("V19.engine-wan-lease", ("AL-WAN-2", "wan0") in fired, f"firing: {fired}")
    # the lease back: it clears
    sh(i, "sed -i 's/^DHCPServer=no/DHCPServer=yes/' /etc/systemd/network/31-wan.network; networkctl reload; networkctl reconfigure eth1")
    sh(a, "networkctl reconfigure wan0")
    cleared = False
    for _ in range(30):
        if ("AL-WAN-2", "wan0") not in alerts_firing(a) and sh(a, "ip -4 -o addr show wan0 scope global")[1].strip():
            cleared = True
            break
        time.sleep(5)
    rec("V19.wan-lease-clears", cleared, f"firing: {alerts_firing(a)}")
    # another machine takes the box's WAN address
    _, wanip2 = sh(a, "ip -4 -o addr show wan0 | awk '{print $4}' | head -1")
    addr = (wanip2.strip() or wanip).split("/")[0]
    sh(i, f"ip addr add {addr}/24 dev eth1 nodad 2>/dev/null; sysctl -qw net.ipv4.conf.eth1.arp_ignore=0")
    _, doc = sh(a, "dmzctl doctor 2>&1 | grep net.duplicate")
    rec("V19.doctor-duplicate", "DEFECT" in doc and "AL-NET-9" in doc and addr in doc, " ".join(doc.split())[:300])
    fired = []
    for _ in range(20):
        fired = alerts_firing(a)
        if ("AL-NET-9", addr) in fired:
            break
        time.sleep(5)
    rec("V19.engine-duplicate", ("AL-NET-9", addr) in fired, f"firing: {fired}")
    stop_(cl, a, i)


def v17():
    """report-72 (rig 1b run 925): a static WAN (V3's file), sshd masked, so the takeover rolls back by itself (V2); the default route must be there
    after the rollback AND stay there (the rig node had none 6 s after the live restore said it had put it back)."""
    boot("v17")
    sh("v17", "printf '[Match]\\nMACAddress=52:54:00:aa:00:01\\n\\n[Network]\\nAddress=10.0.2.15/24\\nGateway=10.0.2.2\\nDNS=10.0.2.3\\n' "
              "> /etc/systemd/network/20-wan.network && networkctl reload && sleep 3 && ip route show default")
    # the rig node also had a DHCP default on its LAN NIC (rig 1b's leak to rig 1's LAN): an address and a proto dhcp default on eth1
    sh("v17", "ip addr add 192.168.77.50/24 dev eth1 2>/dev/null; ip route add default via 192.168.77.1 dev eth1 proto dhcp metric 1024 2>/dev/null; ip -4 route show default")
    sh("v17", "systemctl mask --runtime --now sshd.service sshd.socket >/dev/null 2>&1")
    rc, out = takeover("v17")
    _, st = sh("v17", "dmzctl host status | sed -n 's/^state *//p'")
    rec("V17.rolled-back", st.strip() == "rolled-back", f"state={st.strip()!r}" + ("" if st.strip() == "rolled-back" else f" {out[-600:]!r}"))
    seen = []
    for _ in range(10):
        _, r = sh("v17", "ip -4 route show default")
        seen.append(r.strip() or "-")
        time.sleep(3)
    ok = all("default via 10.0.2.2 dev eth0" in x for x in seen)
    rec("V17.default-stays", ok, "the static default route is back and stays for 30 s after the rollback" + ("" if ok else f": {seen}"))
    _, rt = sh("v17", "ip -4 route show default; networkctl status eth0 --no-pager 2>&1 | head -12; journalctl -b --no-pager -n 40 -t dmzctl 2>&1 | tail -15")
    if not ok:
        print("::group::V17 diag\n" + rt + "\n::endgroup::", flush=True)
    sh("v17", "systemctl unmask --runtime sshd.service sshd.socket; systemctl start sshd")


# ----------------------------------------------------------------------------------------------------------------------------- V23: the lease witness on a shared-WAN pair
WIT_ADDR = "10.20.0.99"
WIT_KEY = "dmzvm-witness-key-0123456789abcdef0123456789abcdef"
V23_PORTS = (12408, 12409, 12410)   # the WAN segment, the LAN, the HA link: own hubs


def wst(n):
    """(witness state, failover allowed, failover reason, cause, hold, phase) from the guard's status file of node n."""
    _, out = sh(n, "python3 -c \"import json;d=json.load(open('/run/dmz/ha.guard'));w=d.get('witness') or {};f=w.get('failover') or {};"
                   "print(w.get('state'),'|',f.get('allowed'),'|',f.get('reason'),'|',w.get('cause'),'|',d.get('hold'),'|',d.get('phase'),'|',w.get('epoch'),'|',w.get('holder'))\" 2>&1", 30)
    p = [x.strip() for x in out.strip().splitlines()[-1].split("|")] if out.strip() else []
    return p if len(p) == 8 else ["?", "?", out.strip()[-80:], "", "", "", "", ""]


def has_wan(n):
    return "198.51.100." in sh(n, "ip -4 -br addr show wan0 2>/dev/null")[1]


def wait_until(f, tries, pause=2):
    for _ in range(tries):
        if f():
            return True
        time.sleep(pause)
    return False


def wit_start(c):
    sh(c, "systemctl stop wit 2>/dev/null; systemctl reset-failed wit 2>/dev/null; mkdir -p /var/lib/dmzd-witness; "
          f"systemd-run --unit=wit --collect /usr/bin/dmzd-witness serve --pair 10 --listen {WIT_ADDR}:7947 --key-file /etc/dmz/ha/witness.key "
          "--state /var/lib/dmzd-witness/state.json --peers /var/lib/dmzd-witness/peers.json --status-file /run/wit-status.json --intent-file /run/wit-intent.json "
          "--startup 5s --confirmations 2 --name v23c")


def diag(nodes_a, nodes_b):
    """After a failed check: the last guard and keepalived lines of both nodes, for the log."""
    for n in (nodes_a, nodes_b):
        _, out = sh(n, "journalctl -u dmz-ha-guard -u keepalived --no-pager -o short-precise -n 45 | grep -v 'gratuitous\\|dhcpcd' | cut -c1-190 | tail -32", 60)
        _, st = sh(n, "python3 -c \"import json;d=json.load(open('/run/dmz/ha.guard'));print('phase',d.get('phase'),'hold',d.get('hold'),'reason',d.get('reason'),'vrrp',d.get('vrrp'),'peer',(d.get('peer') or {}).get('state'))\" 2>&1", 30)
        print(f"--- diag {n}: {st.strip()}\n{out}", flush=True)
    _, ws = sh("v23c", "cat /run/wit-status.json 2>&1 | tr -d '\\n ' | cut -c1-400")
    print(f"--- diag witness: {ws.strip()}", flush=True)


def v23(p="V23", witness=True):
    """V23 with a witness; V24 (R-HA-41) is the same bring-up without one, then the link-fitness checks."""
    q = p.lower()
    i, a, b, c = q + "i", q + "a", q + "b", q + "c"
    boot(i, idx=5, push=False, lans=(V23_PORTS[0],))
    sh(i, "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
          "printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > /etc/systemd/network/30-up.network; "
          "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=198.51.100.1/24\\nDHCPServer=yes\\n\\n[DHCPServer]\\nPoolOffset=100\\nPoolSize=50\\n"
          "EmitRouter=yes\\nEmitDNS=yes\\nDNS=10.0.2.3\\nDefaultLeaseTimeSec=600\\n' > /etc/systemd/network/31-wan.network; "
          "systemctl restart systemd-networkd; sleep 4; nft add table ip nat; "
          "nft add chain ip nat post '{ type nat hook postrouting priority 100; }'; nft add rule ip nat post oifname eth0 masquerade")
    boot(a, idx=1, wan=False, lans=V23_PORTS)
    addr = ""
    for _ in range(20):
        _, addr = sh(a, "ip -4 -br addr show eth0; ip route show default")
        if "198.51.100." in addr and "default" in addr:
            break
        time.sleep(3)
    if not rec(p + ".wan-dhcp", "198.51.100." in addr, " ".join(addr.split())):
        return
    sh(a, "dmzctl takeover --lan eth1 --address 10.20.0.1/24 > /root/takeover.log 2>&1", 900)
    sh(a, "cat > /root/standalone.yml <<'X'\n" + STANDALONE + "X\n")
    rc, out = sh(a, "dmzd-webbs install /root/standalone.yml --replace >/dev/null 2>&1 && dmzctl apply 2>&1 | tail -2 && dmzctl confirm 2>&1 && sha256sum /etc/dmz/node.yml /etc/dmz/dmzd.yml > /root/standalone.sum", 900)
    if not rec(p + ".standalone", rc == 0, out[-300:] if rc else "the standalone box runs its full config"):
        return
    boot(c, idx=4, push=False, wan=False, lans=(V23_PORTS[1],))
    sh(c, "rm -f /etc/systemd/network/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\nAddress=" + WIT_ADDR + "/24\\n' > /etc/systemd/network/30-lan.network; "
          "systemctl restart systemd-networkd; sleep 8")
    for n in (c,):  # the witness binary and the key: the witness has its own key, never the sync key (contract 9.7)
        vm.put(n, os.path.join(BIN, "dmzd-witness"), "/usr/bin/dmzd-witness.new")
        sh(n, "mv /usr/bin/dmzd-witness.new /usr/bin/dmzd-witness && chmod 755 /usr/bin/dmzd-witness; install -d -m 700 /etc/dmz/ha; "
              f"printf %s '{WIT_KEY}' > /etc/dmz/ha/witness.key; chmod 600 /etc/dmz/ha/witness.key")
    rec(p + ".client-before", client_ok(c, 10), "the LAN client works through the standalone box")
    rc, out = sh(a, "mkdir -p /root/conv && dmzctl ha convert --shape shared --ha-nic 52:54:00:cc:00:01 --secondary-wan-mac 52:54:00:aa:00:02 "
                    "--secondary-lan-mac 52:54:00:bb:00:02 --secondary-ha-mac 52:54:00:cc:00:02 --out-dir /root/conv 2>&1 | tail -3")
    _, prim = sh(a, "cat /root/conv/gateway.primary.yml")
    _, sec = sh(a, "cat /root/conv/gateway.secondary.yml")
    if not rec(p + ".convert", "shared: true" in prim and "role: secondary" in sec, out[-200:]):
        return
    witness_line = f"  witness_lease: {{address: {WIT_ADDR}, on_unreachable: block}}"
    if witness:
        prim = prim.replace("\nha:\n", "\nha:\n" + witness_line + "\n", 1)
        sec = sec.replace("\nha:\n", "\nha:\n" + witness_line + "\n", 1)
        rec(p + ".witness-config", witness_line in prim and witness_line in sec, "both files name the witness")
    secrets = ("install -d -m 700 /etc/dmz/ha; printf dmzvm01 > /etc/dmz/ha/vrrp.secret; printf 0123456789abcdef0123456789abcdef0123456789abcdef > /etc/dmz/ha/sync.key; "
               f"printf %s '{WIT_KEY}' > /etc/dmz/ha/witness.key; chmod 600 /etc/dmz/ha/vrrp.secret /etc/dmz/ha/sync.key /etc/dmz/ha/witness.key")

    def push_guard(n):
        for bn in ("dmz-ha-guard",):
            vm.put(n, os.path.join(BIN, bn), f"/usr/bin/{bn}.new")
            sh(n, f"mv /usr/bin/{bn}.new /usr/bin/{bn} && chmod 755 /usr/bin/{bn}")
    push_guard(a)
    sh(a, secrets)
    sh(a, "mkdir -p /root/standalone-pair && cp /etc/dmz/node.yml /etc/dmz/dmzd.yml /root/standalone-pair/; rm -f /etc/dmz/node.yml /etc/dmz/dmzd.yml; cat > /etc/dmz/gateway.yml <<'X'\n" + prim + "X\nchmod 600 /etc/dmz/gateway.yml")
    if witness:
        wit_start(c)  # the witness is up before the pair: nodes find it at once
    rc, out = sh(a, "dmzctl validate 2>&1 | tail -2 && dmzctl apply -e dmz_rename_links=true > /root/apply.log 2>&1 || "
                    "{ grep -vE '^(installed|enabled|removed|handler|warning)' /root/apply.log | tail -8; false; }", 900)
    if not rec(p + ".primary-apply", rc == 0, out[-500:] if rc else "the primary applied its pair file with ha.witness_lease"):
        return
    boot(b, idx=2, wan=False, lans=V23_PORTS)
    push_guard(b)
    sh(b, secrets + "; cat > /etc/dmz/gateway.yml <<'X'\n" + sec + "X\nchmod 600 /etc/dmz/gateway.yml")
    rc, out = sh(b, "dmzctl validate 2>&1 | tail -1 && dmzctl host takeover --rename-links --window 15 2>&1 | tail -3", 900)
    _, st = sh(b, "dmzctl host status | sed -n 's/^state *//p'")
    if st.strip() == "done":
        sh(b, "dmzctl host confirm 2>&1 | tail -2")
        _, st = sh(b, "dmzctl host status | sed -n 's/^state *//p'")
    if not rec(p + ".secondary-takeover", st.strip() == "confirmed", f"state={st.strip()!r} " + out[-300:]):
        return
    import threading
    res = {}

    def pair(n):
        res[n] = sh(n, "systemctl stop dmz-ha-guard; dmzctl ha pair --yes --timeout 90 2>&1 | tail -3; systemctl start dmz-ha-guard", 200)
    th = [threading.Thread(target=pair, args=(n,)) for n in (a, b)]
    [t.start() for t in th]
    [t.join() for t in th]
    rec(p + ".pair", all(res[n][0] == 0 for n in res), " | ".join(f"{n}: {res[n][1].strip()[-100:]}" for n in res))
    if not witness:
        return v24_links(p, a, b, c, i)
    # ---- 1. the pair with the witness: one active, both see the witness operational, the standby is held with a reason
    both_up = wait_until(lambda: [wst(n)[0] for n in (a, b)] == ["operational", "operational"], 40)
    rec(p + ".operational", both_up, "both guards see the witness operational: " + " | ".join(f"{n}: {wst(n)[:3]}" for n in (a, b)))
    wait_until(lambda: sum(has_wan(n) for n in (a, b)) == 1, 40)
    holders = [n for n in (a, b) if has_wan(n)]
    rec(p + ".one-active", len(holders) == 1, f"exactly one node holds the WAN: {holders}")
    if len(holders) != 1:
        return
    act = holders[0]
    stb = b if act == a else a
    wa, ws = wst(act), wst(stb)
    rec(p + ".lease-held", wa[7] in ("primary", "secondary") and wa[6] not in ("None", "0", "?"), f"the active node's lease: holder {wa[7]} epoch {wa[6]}")
    rec(p + ".standby-held", ws[2] != "None" and ws[1] == "False" and ws[4] == "True", f"the standby is held with the reason {ws[2]!r} (failover allowed {ws[1]}, hold {ws[4]})")
    _, hs = sh(stb, "dmzctl ha status 2>&1 | grep -E '^(witness|lease|failover):'")
    rec(p + ".status-lines", "witness:  operational" in hs and "failover: blocked" in hs, " ".join(hs.split()))
    rec(p + ".client", client_ok(c, 10), "the LAN client works through the active node")
    wait_until(lambda: wst(stb)[5] == "ready", 40, 3)  # the standby has finished its sync: no hold of its own
    # ---- 2. the witness is polite: a maintenance stop is a faulted notice with a cause; today's failover applies; its hello brings the nodes back
    sh(c, "dmzd-witness stop --maintenance --back 5m --unit wit --intent-file /run/wit-intent.json 2>&1")
    gone = wait_until(lambda: all(wst(n)[0] == "faulted" and wst(n)[3] == "shutdown-planned" for n in (a, b)), 15, 1)
    rec(p + ".notice", gone, "both nodes: faulted (shutdown-planned) from the witness's notice: " + " | ".join(f"{n}: {wst(n)[:4]}" for n in (a, b)))
    wait_until(lambda: wst(stb)[4] == "False", 8, 1)
    rec(p + ".faulted-failover-allowed", wst(stb)[1] == "True" and wst(stb)[4] == "False", f"a faulted witness reverts to today's failover: the standby is not held ({wst(stb)[1:]})")
    if not results[-1][1]:
        diag(a, b)
    rec(p + ".faulted-no-fence", has_wan(act), "the holder keeps the WAN while the witness is stopped")
    wit_start(c)
    back = wait_until(lambda: [wst(n)[0] for n in (a, b)] == ["operational", "operational"], 40)
    rec(p + ".hello", back, "after the hello both nodes are operational again: " + " | ".join(f"{n}: {wst(n)[:4]}" for n in (a, b)))
    # ---- 3. the witness dies without a word (SIGKILL): unreachable, failover blocked, the holder keeps the WAN
    sh(c, "systemctl kill -s KILL wit")
    unreach = wait_until(lambda: all(wst(n)[0] == "unreachable" for n in (a, b)), 25, 1)
    rec(p + ".unreachable", unreach, "SIGKILL of the witness: both nodes unreachable " + " | ".join(f"{n}: {wst(n)[:3]}" for n in (a, b)))
    rec(p + ".blocked", wst(stb)[1] == "False" and "unreachable" in wst(stb)[2] and wst(stb)[4] == "True", f"failover is blocked on the standby: {wst(stb)[1:5]}")
    time.sleep(15)
    rec(p + ".holder-keeps", has_wan(act) and not has_wan(stb), "the holder keeps the WAN, the standby has none (a witness failure never takes the WAN down)")
    rec(p + ".client-unreachable", client_ok(c, 5), "the client works while the witness is down")
    wit_start(c)
    rec(p + ".recovers", wait_until(lambda: all(wst(n)[0] == "operational" for n in (a, b)), 45), "the witness back: both operational: " + " | ".join(f"{n}: {wst(n)[:3]}" for n in (a, b)))
    # ---- 4. the pair is partitioned, both reach the witness: exactly one keeps the WAN
    _, stb_lan = sh(stb, "ip -4 -o addr show lan0 | awk '{print $4}' | head -1 | cut -d/ -f1")
    # nft, not `ip link set down`: a downed NIC takes keepalived's VRRP instance to FAULT (today's behaviour), which is a different failure from a cut path
    cut = ("nft add table ip part; nft add chain ip part i '{ type filter hook input priority -400; }'; nft add chain ip part o '{ type filter hook output priority -400; }'; "
           "nft add rule ip part i iifname ha0 drop; nft add rule ip part o oifname ha0 drop; nft add rule ip part i udp dport 7946 drop; nft add rule ip part o udp dport 7946 drop; "
           "nft add table ip6 part; nft add chain ip6 part i '{ type filter hook input priority -400; }'; nft add chain ip6 part o '{ type filter hook output priority -400; }'; "
           "nft add rule ip6 part i udp dport 7946 drop; nft add rule ip6 part o udp dport 7946 drop; "
           f"nft add rule ip part i ip saddr {stb_lan.strip()} drop; nft add rule ip part o ip daddr {stb_lan.strip()} drop")
    sh(act, cut)
    samples = []
    for _ in range(25):
        samples.append((has_wan(act), has_wan(stb)))
        time.sleep(1.5)
    rec(p + ".partition", all(x[0] and not x[1] for x in samples), f"HA link and LAN heartbeat cut, both reach the witness: only the holder has the WAN in {len(samples)} samples (both ever: {any(x[0] and x[1] for x in samples)})")
    rec(p + ".partition-held", wst(stb)[4] == "True", f"the standby stays held by the lease: {wst(stb)[1:5]}")
    if not results[-2][1] or not results[-1][1]:
        diag(a, b)
    sh(act, "nft delete table ip part; nft delete table ip6 part")
    time.sleep(10)
    # ---- 5. a planned handover with the witness: maintenance on the holder, the standby takes the WAN; then maintenance off and a takeback
    t0 = time.time()
    sh(act, "dmzctl ha failover --wait 5 2>&1 | tail -2")
    moved = wait_until(lambda: has_wan(stb), 40, 1)
    rec(p + ".handover", moved, f"dmzctl ha failover: the standby took the WAN after {time.time() - t0:.0f} s (peer yielding, release, acquire)")
    if not moved:
        diag(a, b)
    rec(p + ".handover-one", not (has_wan(act) and has_wan(stb)), "never two holders after the handover")
    rec(p + ".client-handover", client_ok(c, 10), "the client works through the new active node")
    sh(act, "dmzctl ha maintenance off 2>&1")
    time.sleep(20)
    prim_node = a  # the converted pair: v23a is the primary
    if has_wan(prim_node):  # make the secondary the active node first, so that the takeback is exercised
        sh(prim_node, "dmzctl ha failover --wait 5 2>&1 | tail -1")
        wait_until(lambda: has_wan(b) and not has_wan(a), 40, 1)
        sh(prim_node, "dmzctl ha maintenance off 2>&1")
        time.sleep(20)
    sh(prim_node, "dmzctl ha takeback 2>&1 | tail -1")
    rec(p + ".takeback", wait_until(lambda: has_wan(prim_node) and not has_wan(b), 60, 2), "dmzctl ha takeback with the witness: the primary holds the WAN again (from the secondary)")
    if not results[-1][1]:
        diag(a, b)
    if not results[-1][1]:
        diag(a, b)
    act = a if has_wan(a) else b
    stb = b if act == a else a
    # ---- 5b. the guard of the active node hangs (SIGSTOP): its status file goes stale, the dead-man check fails (R-HA-43), keepalived goes FAULT and the standby takes the WAN
    sh(act, "test -x /usr/lib/dmz/ha/guard-alive.sh && grep -c dmz_guard_alive /etc/keepalived/keepalived.conf")
    t0 = time.time()
    sh(act, "systemctl kill -s STOP dmz-ha-guard")
    took = wait_until(lambda: has_wan(stb) and not has_wan(act), 60, 1)
    rec(p + ".deadman", took, f"the guard of the active node is hung: the standby took the WAN after {time.time() - t0:.0f} s (status stale 10 s, then keepalived's fall time, then the lease promise)")
    if not took:
        diag(a, b)
    sh(act, "systemctl kill -s CONT dmz-ha-guard")
    time.sleep(20)
    rec(p + ".deadman-one-holder", not (has_wan(act) and has_wan(stb)), "never two holders after the hung guard resumes")
    act = a if has_wan(a) else b
    stb = b if act == a else a
    # ---- 6. the guard of the active node stops (SIGTERM): fence first, release, the knell, and the standby takes over quickly
    stamps = []
    sh(stb, "rm -f /root/took")
    watcher = ("for i in $(seq 1 200); do if ip -4 -br addr show wan0 2>/dev/null | grep -q 198.51.100; then date +%s.%N > /root/took; exit 0; fi; sleep 0.25; done")
    sh(stb, f"( {watcher} ) >/dev/null 2>&1 &")
    t0 = time.time()
    sh(act, "systemctl stop dmz-ha-guard")
    gone = not has_wan(act)
    ok = wait_until(lambda: has_wan(stb), 30, 1)
    _, took = sh(stb, "cat /root/took 2>/dev/null")
    rec(p + ".sigterm-fence", gone, "the active node's guard stopped: its WAN device is gone")
    rec(p + ".sigterm-takeover", ok, f"the standby took the WAN {time.time() - t0:.0f} s after the stop (without the knell: the lease promise, then the VRRP timers)")
    _, lg = sh(act, "journalctl -u dmz-ha-guard --no-pager -n 40 | grep -E 'released at stop|was told|witness'")
    rec(p + ".sigterm-log", "released at stop" in lg, " ".join(lg.split())[-250:])
    _, bl = sh(stb, "journalctl -u dmz-ha-guard --no-pager -n 80 | grep 'announced its stop on'")
    _, pb = sh(stb, "python3 -c \"import json;print(json.load(open('/run/dmz/ha.guard')).get('peer_bye'))\" 2>&1")
    rec(p + ".bye-linklocal", "(active, stop)" in bl and "'role': 'active'" in pb, f"R-HA-42: the standby read the holder's knell on a link-local path: {' '.join(bl.split())[-120:]} | status peer_bye {pb.strip()}")
    if not (results[-3][1] and results[-2][1]):
        diag(a, b)
    sh(act, "systemctl start dmz-ha-guard")
    time.sleep(15)
    # ---- 7. no witness, the active node dies, the standby is blocked; the admin forces it
    act = b if has_wan(b) else a
    stb = a if act == b else b
    sh(c, "systemctl kill -s KILL wit")
    wait_until(lambda: wst(stb)[0] == "unreachable", 25, 1)
    stop_(act)
    time.sleep(1)
    vm.stop(act)
    time.sleep(40)
    rec(p + ".dark", not has_wan(stb) and wst(stb)[1] == "False", f"the active node is dead and the witness is down: the standby stays dark (automatic failover is impossible): {wst(stb)[1:5]}")
    rc, out = sh(stb, "dmzctl ha takeover --force --yes 2>&1")
    rec(p + ".force", rc == 0 and wait_until(lambda: has_wan(stb), 30, 1), "dmzctl ha takeover --force: " + " ".join(out.split())[-160:])
    rec(p + ".client-forced", client_ok(c, 15), "the client works through the forced node")
    stop_(c, b, a, i)


def lst(n):
    """(phase, hold, reason, link_alarm, links down) from the guard's status file of node n."""
    _, out = sh(n, "python3 -c \"import json;d=json.load(open('/run/dmz/ha.guard'));l=d.get('links') or {};"
                   "print(d.get('phase'),'|',d.get('hold'),'|',d.get('reason'),'|',d.get('link_alarm'),'|',','.join(k for k in ('wan','lan','ha') if not l.get(k,True)))\" 2>&1", 30)
    p = [x.strip() for x in out.strip().splitlines()[-1].split("|")] if out.strip() else []
    return p if len(p) == 5 else ["?", "?", out.strip()[-80:], "", ""]


def drop(n, tag, ifaces):
    """Take the carrier of links of node n away (`ip link set down`); the link guard reads carrier files. `tag` is only for the log."""
    sh(n, "; ".join(f"ip link set {d} down" for d in ifaces))


def undrop(n, ifaces):
    sh(n, "; ".join(f"ip link set {d} up" for d in ifaces))


def v24_links(p, a, b, c, i):
    """R-HA-41 (contract ha-lease 9.14): link fitness of a shared-WAN pair, no witness."""
    wait_until(lambda: sum(has_wan(n) for n in (a, b)) == 1, 60)
    holders = [n for n in (a, b) if has_wan(n)]
    if not rec(p + ".one-active", len(holders) == 1, f"exactly one node holds the WAN: {holders}"):
        return
    act = holders[0]
    stb = b if act == a else a
    wait_until(lambda: lst(stb)[0] == "ready" and lst(act)[0] == "ready" and lst(act)[4] == "" and lst(stb)[4] == "", 60, 3)
    rec(p + ".links-up", lst(act)[4] == "" and lst(stb)[4] == "", f"both guards report all three links up: {lst(act)} {lst(stb)}")
    rec(p + ".client", client_ok(c, 10), "the LAN client works through the active node")
    # 1. a fast flap of the holder's WAN link (shorter than 3 s): nothing moves
    # not `ip link set down`: networkd drops the DHCP address with the carrier and the link is really out until it is back; the gateway ping unanswered for 1.5 s is the flap the damping is for
    sh(act, "nft add table ip flap; nft add chain ip flap o '{ type filter hook output priority -400; }'; nft add rule ip flap o oifname wan0 ip protocol icmp drop")
    time.sleep(1.5)
    sh(act, "nft delete table ip flap")
    time.sleep(8)
    rec(p + ".flap", has_wan(act) and not has_wan(stb) and lst(act)[0] == "ready", f"a 1.5 s WAN flap on the holder is damped: nothing moved ({lst(act)})")
    # 2. the holder's WAN link stays down: one link, the peer fit: the role moves
    t0 = time.time()
    drop(act, "lanloss", ["wan0"])
    moved = wait_until(lambda: has_wan(stb) and not has_wan(act), 45, 1)
    rec(p + ".single-link-failover", moved, f"the holder's WAN link is down: the peer took the WAN after {time.time() - t0:.0f} s; guard {lst(act)}")
    if not moved:
        diag(a, b)
        return
    _, lg = sh(act, "journalctl -u dmz-ha-guard --no-pager -n 80 | grep -E 'link failover' | tail -1")
    rec(p + ".reason", "link failover" in lg, f"the old holder's guard says why: {' '.join(lg.split())[-160:]!r}")
    rec(p + ".link-one-holder", not (has_wan(act) and has_wan(stb)), "never two holders")
    rec(p + ".client-moved", client_ok(c, 15), "the client works through the new active node")
    # 3. the old holder's link is repaired: the role does not go back inside 120 s, a manual takeback is refused
    undrop(act, ["wan0"])
    time.sleep(40)
    rec(p + ".no-takeback", has_wan(stb) and not has_wan(act), "the link is back for 30+ s: the role does not go back (hold-down, no ping-pong)")
    rc, out = sh(act, "dmzctl ha takeback 2>&1 | tail -2")
    rec(p + ".takeback-refused", has_wan(stb) and not has_wan(act) and "120 s" in out, "a manual takeback inside the hold-down is refused: " + " ".join(out.split())[-150:])
    # 4. the new holder loses WAN and the HA paths: two links, no failover can help: stays, alarm
    act, stb = stb, act
    wait_until(lambda: lst(stb)[0] in ("ready", "yield") and lst(stb)[4] == "", 60, 3)
    _, stb_lan = sh(stb, "ip -4 -o addr show lan0 | awk '{print $4}' | head -1 | cut -d/ -f1")
    sh(act, "nft add table ip hain; nft add chain ip hain i '{ type filter hook input priority -400; }'; nft add rule ip hain i iifname ha0 drop; "
            f"nft add rule ip hain i udp dport 7946 drop; nft add rule ip hain i ip saddr {stb_lan.strip()} drop")
    drop(act, "twolinks", ["wan0"])
    alarm = wait_until(lambda: "two or more links" in lst(act)[3], 30, 1)
    rec(p + ".two-links-alarm", alarm, f"WAN down and the HA paths cut on the holder: the alarm is set: {lst(act)}")
    time.sleep(10)
    rec(p + ".two-links-stay", lst(act)[0] != "yield" and lst(act)[2] != "?" and "link failover" not in lst(act)[2], f"no failover attempt: {lst(act)}")
    undrop(act, ["wan0"])
    sh(act, "nft delete table ip hain")
    wait_until(lambda: lst(act)[3] in ("None", ""), 40, 2)
    # 4b. R-HA-42 without a witness: a standby's guard that stops says so on the link-local paths; a holder's guard that stops sends none (today's stop: it still holds the WAN)
    wait_until(lambda: lst(act)[3] in ("None", ""), 40, 2)
    sh(stb, "systemctl stop dmz-ha-guard")
    heard = wait_until(lambda: "(standby, stop)" in sh(act, "journalctl -u dmz-ha-guard --no-pager --since -40s | grep 'announced its stop on'")[1], 20, 1)
    _, pb = sh(act, "python3 -c \"import json;print(json.load(open('/run/dmz/ha.guard')).get('peer_bye'))\" 2>&1")
    rec(p + ".bye-standby", heard and "'role': 'standby'" in pb, f"the holder read the standby's knell on a link-local path: status peer_bye {pb.strip()}")
    rec(p + ".bye-moves-nothing", has_wan(act) and not has_wan(stb), "a knell moves nothing: the holder keeps the WAN")
    sh(stb, "systemctl start dmz-ha-guard")
    time.sleep(20)
    sh(act, "systemctl stop dmz-ha-guard")
    time.sleep(8)
    _, nb = sh(stb, "journalctl -u dmz-ha-guard --no-pager --since -30s | grep -c 'announced its stop on'")
    rec(p + ".bye-holder-none", nb.strip().endswith("0") and has_wan(act), f"a holder without a witness sends no knell and still holds the WAN (knell lines on the peer: {nb.strip()})")
    sh(act, "systemctl start dmz-ha-guard")
    time.sleep(20)
    # 5. one link down on the holder and the peer unfit (its underlay down): stays, the alarm says the peer is not fit
    drop(stb, "peerwan", ["wan0p"])
    time.sleep(15)
    drop(act, "lanloss2", ["wan0"])
    alarm = wait_until(lambda: "peer is not fit" in lst(act)[3], 30, 1)
    rec(p + ".peer-unfit-alarm", alarm, f"the holder's WAN is down, the peer's WAN-side link is down: stay, alarm: {lst(act)}")
    time.sleep(8)
    rec(p + ".peer-unfit-stay", not has_wan(stb) and lst(act)[0] != "yield" and "link failover" not in lst(act)[2], f"the peer does not take the role, the holder does not give it up: {lst(act)}")
    stop_(c, b, a, i)



def mwan_by(n, cl, dst):
    """R-MWAN-9: which member a new connection to dst left by, from the box's conntrack entry: the reply goes to the member's address after the
    masquerade (10.0.2.15 wan0, 10.0.3.15 wan1). cl is the guest that connects (the box itself or a LAN client)."""
    sh(n, f"conntrack -D -d {dst} >/dev/null 2>&1")
    sh(cl, f"curl -s -m 8 -o /dev/null http://{dst}/")
    _, out = sh(n, f"conntrack -L -d {dst} -p tcp 2>/dev/null | head -1")
    m = re.findall(r"dst=(\S+)", out)
    return {"10.0.2.15": "wan0", "10.0.3.15": "wan1"}.get(m[1] if len(m) > 1 else "", "none: " + out.strip()[:200])


def mwan_active(n):
    _, out = sh(n, "dmzctl status uplinks 2>&1")
    return [l.split()[1] for l in out.splitlines() if l.startswith("* ") and len(l.split()) > 2 and l.split()[1].startswith("wan")], out


def mwan_wait(n, want, tries):
    got, out = [], ""
    for _ in range(tries):
        got, out = mwan_active(n)
        if got == want:
            break
        time.sleep(1)
    return got, out


def v30():
    """Q-RT-3, R-MWAN-9: multi-WAN on one node. eth0 (qemu user network 10.0.2.0/24) is the WAN, eth2 (a second user network, 10.0.3.0/24) the uplink
    wan1, both DHCP. Failover when the WAN loses its carrier (QMP set_link) and when it stops answering with carrier up (its ICMP dropped), failback after
    up_after, a LAN client's and the box's own connections on the picked member, and the pick put back after a ruleset load."""
    boot("v30", uplink=True)
    rc, out = takeover("v30")
    _, st = sh("v30", "dmzctl host status | sed -n 's/^state *//p'")
    if not rec("V30.confirmed", st.strip() == "confirmed", f"state={st.strip()!r} {out[-300:]!r}"):
        return
    sh("v30", "cat >> /etc/dmz/node.yml <<'X'\nuplinks:\n  - name: wan1\n    match: {mac: \"52:54:00:ff:00:01\"}\n    address: dhcp\n"
              "    check: {targets: [gateway], interval: 1s, down_after: 3s, up_after: 10s}\nX\n")
    rc, out = sh("v30", "dmzctl apply 2>&1 && dmzctl confirm 2>&1", 600)
    if not rec("V30.apply", rc == 0, "uplinks applied and confirmed" if rc == 0 else out[-600:]):
        return
    got, out, up = [], "", False
    for _ in range(90):  # the apply restarted the leases: each member is up once its gateway is in its table and it has answered for up_after
        got, out = mwan_active("v30")
        up = all(re.search(rf"\b{w}\s+\d+\s+up\b", out) for w in ("wan0", "wan1"))
        if got == ["wan0"] and up:
            break
        time.sleep(1)
    rec("V30.status", got == ["wan0"] and up, "dmzctl status uplinks: both up, wan0 carries new connections" if got == ["wan0"] and up else out)
    _, r = sh("v30", "ip rule; ip route show table 201")
    ok = "fwmark 0x101 lookup 201" in r and "32001:\tfrom all lookup 201" in r and "default via 10.0.3.2 dev wan1" in r
    rec("V30.tables", ok, "the mark and fallback rules and wan1's DHCP default route in table 201 (R-MWAN-3)" if ok else r)
    boot("v30c", idx=2, push=False)
    # the takeover's document serves no DHCP on the LAN (V5 covers that): the client gets a static address
    sh("v30c", "ip link set eth0 down; rm -f /etc/systemd/network/20-wan.network; "
               "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=192.168.177.50/24\\nGateway=192.168.177.1\\n' > /etc/systemd/network/30-lan.network; "
               "systemctl restart systemd-networkd")
    addr = ""
    for _ in range(20):
        addr = sh("v30c", "ip -4 -br addr show eth1")[1]
        if "192.168.177.50" in addr:
            break
        time.sleep(2)
    rec("V30.lan", "192.168.177.50" in addr, f"the LAN client: {addr.strip()!r}")
    lan, box = mwan_by("v30", "v30c", "1.1.1.1"), mwan_by("v30", "v30", "1.0.0.1")
    rec("V30.lan-wan0", lan == "wan0", f"a LAN client's connection leaves by {lan}")
    rec("V30.box-wan0", box == "wan0", f"the box's own connection leaves by {box}")
    t0 = time.time()
    vm.qmp("v30", "set_link", name="wan", up=False)
    got, out = mwan_wait("v30", ["wan1"], 20)
    rec("V30.carrier", got == ["wan1"], f"wan0 lost its carrier: wan1 carries new connections after {time.time() - t0:.1f}s" if got == ["wan1"] else out)
    _, r = sh("v30", "ip rule")
    rc, _ = sh("v30c", "ping -c2 -W1 192.168.177.1")
    rec("V30.rules-kept", "100:\tfrom all lookup main suppress_prefixlength 0" in r and rc == 0,
        "wan0's rules outlive its carrier (IgnoreCarrierLoss) and the LAN client still reaches the box" if rc == 0 else r)
    lan, box = mwan_by("v30", "v30c", "1.1.1.1"), mwan_by("v30", "v30", "1.0.0.1")
    rec("V30.lan-wan1", lan == "wan1", f"a LAN client's new connection leaves by {lan}")
    rec("V30.box-wan1", box == "wan1", f"the box's own new connection leaves by {box} (its pin taken out, masqueraded to wan1's address)")
    _, j = sh("v30", "journalctl -u dmzd --since -2min | grep 'mwan: new connections leave by wan1 (was wan0; down: wan0)'")
    rec("V30.journal", j.strip() != "", "one journal line names the switch and why")
    al = alerts_firing("v30")
    rec("V30.alerts", ("AL-MWAN-1", "wan0") in al and ("AL-MWAN-3", "uplinks") in al, f"firing: {al}")
    t0 = time.time()
    vm.qmp("v30", "set_link", name="wan", up=True)
    got, out = mwan_wait("v30", ["wan0"], 60)
    el = time.time() - t0
    rec("V30.failback", got == ["wan0"] and el >= 30, f"wan0 is back after {el:.1f}s (the WAN's default up_after, 30s)" if got == ["wan0"] else out)
    sh("v30", "nft add table inet v30; nft add chain inet v30 o '{ type filter hook output priority 0; }'; "
              "nft add rule inet v30 o oifname wan0 icmp type echo-request drop")
    t0 = time.time()
    got, out = mwan_wait("v30", ["wan1"], 20)
    rec("V30.silent", got == ["wan1"], f"wan0 has carrier but does not answer: wan1 after {time.time() - t0:.1f}s (the WAN's default down_after, 5s)" if got == ["wan1"] else out)
    lan, box = mwan_by("v30", "v30c", "1.1.1.1"), mwan_by("v30", "v30", "1.0.0.1")
    rec("V30.silent-traffic", lan == "wan1" and box == "wan1",
        f"table 200 still has its route: the LAN client leaves by {lan}, the box by {box} (masqueraded to wan1's address, R-MWAN-5)")
    sh("v30", "nft -f /etc/dmz/nftables.nft")  # a ruleset load puts back the rendered chains
    time.sleep(7)
    _, pk = sh("v30", "nft list chain inet dmz mwan_pick; nft list chain inet dmz mwan_own")
    ok = "0x00000101" in pk and "10.0.2.15" not in pk
    rec("V30.reload", ok, "the selector wrote its pick again after the ruleset load (R-MWAN-7)" if ok else pk)
    sh("v30", "nft delete table inet v30")
    got, out = mwan_wait("v30", ["wan0"], 40)
    rec("V30.back", got == ["wan0"], "wan0 answers again and carries new connections" if got == ["wan0"] else out)
    # the DHCP uplink's carrier goes and comes back (rig run 1887, MW3: wan1 stayed down): it is down at once and up again after its up_after
    vm.qmp("v30", "set_link", name="wan1", up=False)
    down = ""
    for _ in range(15):
        down = sh("v30", "dmzctl status uplinks 2>&1")[1]
        if re.search(r"\bwan1\s+\d+\s+down\b", down):
            break
        time.sleep(1)
    rec("V30.uplink-carrier", bool(re.search(r"\bwan1\s+\d+\s+down\b", down)), "wan1 lost its carrier: down" if "down" in down else down)
    t0 = time.time()
    vm.qmp("v30", "set_link", name="wan1", up=True)
    up = ""
    for _ in range(60):
        up = sh("v30", "dmzctl status uplinks 2>&1")[1]
        if re.search(r"\bwan1\s+\d+\s+up\b", up):
            break
        time.sleep(1)
    ok = bool(re.search(r"\bwan1\s+\d+\s+up\b", up))
    _, diag = sh("v30", "ip route show table 201; networkctl status wan1 --no-pager 2>&1 | tail -8; journalctl -u dmzd --since -2min --no-pager | grep mwan | tail -8")
    rec("V30.uplink-back", ok, f"wan1's carrier back: up after {time.time() - t0:.1f}s (its up_after is 10 s)" if ok else up + "\n" + diag)
    # an administrative down and up of the uplink (what a driver reset does; rig run 1887 MW3): the kernel drops its routes, so table 201's default
    # route must come back with the link, or the selector has no gateway to probe
    t0 = time.time()
    sh("v30", "ip link set wan1 down; sleep 3; ip link set wan1 up")
    up = ""
    for _ in range(90):
        up = sh("v30", "dmzctl status uplinks 2>&1")[1]
        if re.search(r"\bwan1\s+\d+\s+up\b", up) and time.time() - t0 > 8:
            break
        time.sleep(1)
    ok = bool(re.search(r"\bwan1\s+\d+\s+up\b", up))
    _, diag = sh("v30", "ip route show table 201; networkctl status wan1 --no-pager 2>&1 | tail -8; journalctl -u dmzd --since -2min --no-pager | grep mwan | tail -8")
    fixed = "no route in table 201" in diag and "networkctl reconfigure wan1" in diag
    rec("V30.uplink-bounce", ok and "default via" in diag and fixed,
        f"wan1 set down and up: the selector had networkd configure it again, up after {time.time() - t0:.1f}s, table 201 has its default route (R-MWAN-6)"
        if ok and "default via" in diag and fixed else up + "\n" + diag)
    stop_("v30c")

def v31():
    """Q-NET-11, R-NET-17, R-FW-51, R-CLI-117: a plain interface. eth2 (the second user network, 10.0.3.0/24, holding no role) gets 10.0.3.50/24 and a
    route from `dmzctl ifconfig set`; after the apply and confirm the address and the route are on it, its networkd files are dmzd's, the ruleset
    accepts nothing on it, and the box's own ping out of it is answered. `unset` removes the files and the address."""
    boot("v31", uplink=True)
    rc, out = takeover("v31")
    _, st = sh("v31", "dmzctl host status | sed -n 's/^state *//p'")
    if not rec("V31.confirmed", st.strip() == "confirmed", f"state={st.strip()!r} {out[-300:]!r}"):
        return
    _, show = sh("v31", "dmzctl ifconfig")
    rec("V31.free", re.search(r"^eth2\s.*\sfree\s", show, re.M) is not None, show)
    rc, out = sh("v31", "dmzctl ifconfig set eth2 10.0.3.50/24 --route 198.18.0.0/15,10.0.3.2 --no-apply 2>&1 && dmzctl apply 2>&1 && dmzctl confirm 2>&1", 600)
    if not rec("V31.apply", rc == 0, "ifconfig set, applied and confirmed" if rc == 0 else out[-600:]):
        return
    a = ""
    for _ in range(20):
        _, a = sh("v31", "ip -4 -br addr show eth2; ip route show 198.18.0.0/15")
        if "10.0.3.50/24" in a and "via 10.0.3.2 dev eth2" in a:
            break
        time.sleep(1)
    rec("V31.address", "10.0.3.50/24" in a and "via 10.0.3.2 dev eth2" in a, f"eth2: {a.strip()!r}")
    _, f = sh("v31", "head -1 /etc/systemd/network/10-dmz-if-eth2.network /etc/systemd/network/10-dmz-if-eth2.link 2>&1")
    rec("V31.files", f.count("# dmzd (interface eth2).") == 2, f)
    _, show = sh("v31", "dmzctl ifconfig")
    rec("V31.role", re.search(r"^eth2\s.*\sinterface\s+eth2", show, re.M) is not None, show)
    _, nft = sh("v31", "nft list ruleset")
    named = [l.strip() for l in nft.splitlines() if "eth2" in l and "accept" in l]
    excl = [l.strip() for l in nft.splitlines() if "iifname !=" in l and "accept" in l]
    rec("V31.closed", not named and not excl, "no accept rule names eth2 or admits it by exclusion (R-FW-51)" if not named and not excl else str(named + excl))
    rc, p = sh("v31", "ping -c2 -W2 -I eth2 10.0.3.2")
    rec("V31.own-out", rc == 0, "the box's own ping out of eth2 is answered (the established rule)" if rc == 0 else p)
    rc, out = sh("v31", "dmzctl ifconfig unset eth2 --no-apply 2>&1 && dmzctl apply 2>&1 && dmzctl confirm 2>&1", 600)
    if not rec("V31.unset", rc == 0, "ifconfig unset, applied and confirmed" if rc == 0 else out[-600:]):
        return
    time.sleep(3)
    _, f = sh("v31", "ls /etc/systemd/network/ | grep -c 10-dmz-if-; ip -4 -br addr show eth2")
    rec("V31.removed", f.splitlines()[0].strip() == "0" and "10.0.3.50" not in f, f"after unset: {f.strip()!r}")


def v32():
    """Q-FW-21 phase 1, R-FW-55, R-FW-56, R-FW-57: firewall rules on a box. A LAN client (a second guest, static 192.168.177.50) reaches the host's
    http server through the box's NAT; a block rule for it on lan0, applied through dmzd and confirmed, stops that flow while the box itself still
    reaches it, and `dmzctl fw rules lan0` counts the hits. A block of everything to the box from lan0, applied with a one-minute window and never
    confirmed, leaves ssh open from the LAN (the lock-out guard) and is rolled back by the timer: the client's ping to the box answers again."""
    boot("v32")
    rc, out = takeover("v32")
    _, st = sh("v32", "dmzctl host status | sed -n 's/^state *//p'")
    if not rec("V32.confirmed", st.strip() == "confirmed", f"state={st.strip()!r} {out[-300:]!r}"):
        return
    boot("v32c", idx=2, push=False)
    sh("v32c", "ip link set eth0 down; rm -f /etc/systemd/network/20-wan.network; "
               "printf '[Match]\\nName=eth1\\n\\n[Network]\\nAddress=192.168.177.50/24\\nGateway=192.168.177.1\\n' > /etc/systemd/network/30-lan.network; "
               "systemctl restart systemd-networkd; sleep 3")
    web = "curl -s -m 5 -o /dev/null -w '%{http_code}' http://10.0.2.2:8765/"
    code = ""
    for _ in range(10):
        _, code = sh("v32c", web)
        if code.strip() == "200":
            break
        time.sleep(2)
    if not rec("V32.baseline", code.strip() == "200", f"the client reaches the host's http server through the box: {code.strip()!r}"):
        stop_("v32c")
        return
    cfg = "/etc/dmz/dmzd.yml"
    add = ("f=" + cfg + "; grep -q '^firewall:' $f || printf 'firewall: {}\\n' >> $f; "
           "sed -i 's/^firewall: {}$/firewall:/' $f; sed -i '/^firewall:$/a\\  rules:\\n  - {id: RULE}' $f")
    rule = "r-bed, interface: lan0, action: block, proto: tcp, from: 192.168.177.50, to: 10.0.2.2, ports: 8765, comment: bed V32"
    rc, out = sh("v32", "cp " + cfg + " /root/before.yml; " + add.replace("RULE", rule) + " && dmzctl apply 2>&1 && dmzctl confirm 2>&1", 600)
    if not rec("V32.apply", rc == 0, "a block rule applied through dmzd and confirmed" if rc == 0 else out[-600:]):
        stop_("v32c")
        return
    _, code = sh("v32c", web)
    rec("V32.blocked", code.strip() != "200", f"the client's flow is blocked by r-bed: http {code.strip()!r}")
    _, own = sh("v32", web)
    rec("V32.box-still", own.strip() == "200", f"the box itself still reaches it (the rule is in on lan0): http {own.strip()!r}")
    _, rl = sh("v32", "dmzctl fw rules lan0")
    row = next((l for l in rl.splitlines() if "rule r-bed" in l), "")
    cols = row.split()  # #, ACTION, PROTO, FROM, TO, PORTS, HITS, ORIGIN
    rec("V32.listed", len(cols) > 7 and cols[6].isdigit() and int(cols[6]) > 0, f"dmzctl fw rules lan0 shows r-bed with its hits: {row.strip()!r}")
    rc, p = sh("v32c", "ping -c2 -W2 192.168.177.1")
    rec("V32.ping-before", rc == 0, "the client pings the box (lan_to_local icmp)")
    box = "r-box, interface: lan0, action: block, to: self, comment: bed V32 lock-out"
    rc, out = sh("v32", "sed -i 's/^  - {id: r-bed.*$/  - {id: " + box + "}/' " + cfg + " && dmzctl apply --window 1 2>&1", 600)
    rec("V32.unconfirmed", rc == 0, "r-box applied with a one-minute window, not confirmed" if rc == 0 else out[-600:])
    rc, _ = sh("v32c", "ping -c2 -W2 192.168.177.1")
    rec("V32.box-blocked", rc != 0, "r-box blocks the client's ping to the box")
    rc, _ = sh("v32c", "timeout 4 bash -c '</dev/tcp/192.168.177.1/22'")
    rec("V32.guard", rc == 0, "ssh to the box from the LAN still connects: the lock-out guard comes before r-box (R-FW-56)")
    ok = False
    for _ in range(40):
        time.sleep(5)
        if sh("v32c", "ping -c1 -W2 192.168.177.1")[0] == 0:
            ok = True
            break
    rec("V32.rolled-back", ok, "the window ran out: the rollback restored the confirmed ruleset and the ping answers again")
    _, code = sh("v32c", web)
    rec("V32.restored", code.strip() != "200", f"the confirmed r-bed is what is loaded again: http {code.strip()!r}")
    stop_("v32c")


# V34: a box whose WAN, LAN and management are VLANs on one NIC (report-180; the field's fw0: a passthrough 10G NIC, every network a VLAN on it).
# The peer guest is the switch side of the trunk: VLAN 100 the ISP gateway (NAT to the internet), 200 a LAN client, 300 the management network,
# where an echo server stands in for the admin's ssh session. Before the takeover the box runs Arch's own networkd VLAN devices (eth0.100 ...).
V34_TRUNK = 12440
V34_CFG = """schema_version: 2
hostname: fw
links:
  - {name: eth0, kind: ethernet, match: {name: eth0}}   # the trunk keeps its kernel name: no rename, its VLANs stay up
  - {name: wan0, kind: vlan, parent: eth0, id: 100}
  - {name: lan0, kind: vlan, parent: eth0, id: 200}
  - {name: mgmt0, kind: vlan, parent: eth0, id: 300}
wan:
  link: wan0
  mode: gateway
  address: 203.0.113.10/24
  gateway: 203.0.113.1
  dns: [10.0.2.3]
lan:
  link: lan0
  address: 192.168.77.21/24
  domain: lan.example.net
  dhcp: {enabled: false}
interfaces:
  - link: mgmt0
    addresses: [172.16.77.199/24]
firewall:
  lan_to_wan: allow
  wan_to_local: [icmp]
  lan_to_local: [ssh, icmp]
"""


def v34_peer():
    boot("v34p", idx=5, push=False, lans=(V34_TRUNK,))
    vm.put("v34p", os.path.join(HERE, "echo_server.py"), "/root/echo_server.py")
    net = "/etc/systemd/network"
    nd = "".join(f"printf '[NetDev]\\nName=eth1.{v}\\nKind=vlan\\n\\n[VLAN]\\nId={v}\\n' > {net}/40-eth1.{v}.netdev; "
                 f"printf '[Match]\\nName=eth1.{v}\\n\\n[Network]\\nAddress={a}\\n' > {net}/41-eth1.{v}.network; "
                 for v, a in ((100, "203.0.113.1/24"), (200, "192.168.77.50/24"), (300, "172.16.77.1/24")))
    sh("v34p", "rm -f /etc/systemd/network/20-wan.network; sysctl -qw net.ipv4.ip_forward=1; "
               f"printf '[Match]\\nName=eth0\\n\\n[Network]\\nDHCP=ipv4\\n' > {net}/30-up.network; "
               f"printf '[Match]\\nName=eth1\\n\\n[Network]\\nVLAN=eth1.100\\nVLAN=eth1.200\\nVLAN=eth1.300\\nLinkLocalAddressing=no\\n' > {net}/31-trunk.network; " + nd +
               "systemctl restart systemd-networkd; sleep 5; nft add table ip nat; "
               "nft add chain ip nat post '{ type nat hook postrouting priority 100; }'; nft add rule ip nat post oifname eth0 masquerade; "
               "sed -i 's/127.0.0.1/172.16.77.1/' /root/echo_server.py; (nohup python3 /root/echo_server.py /root/echo.log >/dev/null 2>&1 &)")


def v34_box(name, idx):
    """A box as an Arch install leaves it on the field: networkd's own VLAN devices eth0.100/.200/.300 on the trunk, its addresses on them, a
    connection open on the management VLAN, and the migrated configuration in /etc/dmz/gateway.yml."""
    boot(name, idx=idx, wan=False, lans=(V34_TRUNK,))
    net = "/etc/systemd/network"
    nd = "".join(f"printf '[NetDev]\\nName=eth0.{v}\\nKind=vlan\\n\\n[VLAN]\\nId={v}\\n' > {net}/20-eth0.{v}.netdev; "
                 f"printf '[Match]\\nName=eth0.{v}\\n\\n[Network]\\n{extra}' > {net}/21-eth0.{v}.network; "
                 for v, extra in ((100, "Address=203.0.113.10/24\\nGateway=203.0.113.1\\nDNS=10.0.2.3\\n"), (200, "Address=192.168.77.21/24\\n"),
                                  (300, "Address=172.16.77.199/24\\n")))
    sh(name, f"rm -f {net}/20-wan.network; printf '[Match]\\nName=eth0\\n\\n[Network]\\nVLAN=eth0.100\\nVLAN=eth0.200\\nVLAN=eth0.300\\n"
             f"LinkLocalAddressing=no\\n' > {net}/19-trunk.network; " + nd + "systemctl restart systemd-networkd; sleep 5")
    keep = ("import socket,time\ns=socket.create_connection(('172.16.77.1',8799)); f=s.makefile('rwb'); n=0\n"
            "while True:\n    n+=1; f.write(b'ping %d\\n' % n); f.flush(); f.readline(); print(int(time.time()), n, flush=True); time.sleep(2)\n")
    sh(name, "cat > /root/keep.py <<'X'\n" + keep + "X\n(nohup python3 /root/keep.py > /root/keep.log 2>&1 &)")
    sh(name, "cat > /etc/dmz/gateway.yml <<'X'\n" + V34_CFG + "X\nchmod 600 /etc/dmz/gateway.yml")
    time.sleep(6)
    _, before = sh(name, "ip -br addr; wc -l < /root/keep.log")
    return before


def v34_session(name):
    _, last = sh(name, "tail -1 /root/keep.log | cut -d' ' -f1")
    _, now = sh(name, "date +%s")
    _, n = sh(name, "wc -l < /root/keep.log")
    try:
        age = int(now.strip()) - int(last.strip())
    except ValueError:
        age = 9999
    return age, n.strip()


def v34():
    v34_peer()
    before = v34_box("v34", 1)
    rec("V34.setup", "eth0.300@eth0" in before and "172.16.77.199/24" in before, before.replace("\n", " | "))
    rc, out = sh("v34", "dmzctl validate 2>&1 && dmzctl host takeover --auto-confirm 2>&1 | tail -8", 900)
    time.sleep(15)
    _, st = sh("v34", "dmzctl host status | sed -n 's/^state *//p'")
    rec("V34.confirmed", st.strip() == "confirmed", f"state={st.strip()!r}" + ("" if st.strip() == "confirmed" else " " + out[-900:]))
    _, ln = sh("v34", "ip -d -br link; ip -br addr")
    vl = {}
    for line in sh("v34", "ip -d -j link show type vlan")[1:]:
        try:
            for l in json.loads(line):
                vl[l["ifname"]] = (l.get("link"), l.get("linkinfo", {}).get("info_data", {}).get("id"))
        except ValueError:
            pass
    rec("V34.links", vl == {"wan0": ("eth0", 100), "lan0": ("eth0", 200), "mgmt0": ("eth0", 300)},
        f"the VLANs are dmzd's, the OS's eth0.<id> are gone: {vl}")
    _, a = sh("v34", "ip -br addr show wan0; ip -br addr show lan0; ip -br addr show mgmt0; ip route show default")
    rec("V34.addresses", all(x in a for x in ("203.0.113.10/24", "192.168.77.21/24", "172.16.77.199/24", "default via 203.0.113.1 dev wan0")),
        a.replace("\n", " | "))
    age, n = v34_session("v34")
    rec("V34.mgmt-session", age < 10, f"the connection on the management VLAN, open before the takeover, still answers ({n} replies, the last {age} s ago)")
    rec("V34.mgmt-closed", sh("v34p", "ping -c 2 -W 2 172.16.77.199 >/dev/null")[0] != 0,
        "nothing new is admitted on the management VLAN, a plain interface (R-FW-51): log in on the LAN address after the takeover")
    rec("V34.lan", sh("v34p", "ping -c 2 -W 2 -I eth1.200 192.168.77.21 >/dev/null")[0] == 0, "the LAN address answers from the LAN VLAN")
    rec("V34.wan", sh("v34", "ping -c 2 -W 2 203.0.113.1 >/dev/null && getent hosts archlinux.org >/dev/null")[0] == 0,
        "the box reaches its gateway on the WAN VLAN and resolves")
    st = reboot("v34")
    _, a = sh("v34", "ip -br addr show wan0; ip -br addr show mgmt0; ls /sys/class/net")
    rec("V34.boot", st in ("running", "degraded") and "203.0.113.10/24" in a and "172.16.77.199/24" in a and not re.search(r"eth0\.\d", a),
        f"{st!r} {a.split()}")

    # the way back: the same box, the takeover fails its checks (sshd masked) and rolls back: the OS's VLAN devices and their addresses return
    before = v34_box("v34b", 2)
    sh("v34b", "systemctl mask --runtime --now sshd.service sshd.socket >/dev/null 2>&1")
    rc, out = sh("v34b", "dmzctl host takeover --auto-confirm 2>&1 | tail -8", 900)
    time.sleep(10)
    _, st = sh("v34b", "dmzctl host status | sed -n 's/^state *//p'")
    rec("V34.rb-rolled-back", st.strip() == "rolled-back", f"state={st.strip()!r}" + ("" if st.strip() == "rolled-back" else " " + out[-900:]))
    _, a = sh("v34b", "ip -br addr; ip route show default")
    rec("V34.rb-vlans", all(x in a for x in ("eth0.100@eth0", "eth0.200@eth0", "eth0.300@eth0", "203.0.113.10/24", "172.16.77.199/24",
                                             "default via 203.0.113.1")) and "wan0" not in a and "mgmt0" not in a, a.replace("\n", " | "))
    time.sleep(8)
    rec("V34.rb-mgmt", sh("v34p", "ping -c 2 -W 2 172.16.77.199 >/dev/null")[0] == 0, "the management address answers again after the rollback")
    sh("v34b", "systemctl unmask --runtime sshd.service sshd.socket; systemctl start sshd")
    stop_("v34p", "v34b")


# V35: Q-CLI-28. The V34 box with no hand-written networkd file: dmzctl links writes node.yml and dmzd's networkd files before dmzd runs.
V35_NODE_ROLES = V34_CFG.split("firewall:")[0].split("links:")[0].replace("schema_version: 2\n", "") + V34_CFG.split("firewall:")[0].split("eth0, id: 300}\n")[1]
V35_MAIN = "schema_version: 2\nfirewall:" + V34_CFG.split("firewall:")[1]


def v35():
    v34_peer()
    boot("v35", idx=1, wan=False, lans=(V34_TRUNK,))
    sh("v35", "rm -f /etc/systemd/network/20-wan.network; systemctl restart systemd-networkd; mkdir -p /etc/dmz")
    out = ""
    for name, vid in (("wan0", 100), ("lan0", 200), ("mgmt0", 300)):
        rc, o = sh("v35", f"dmzctl links add vlan {name} --on eth0 --id {vid} 2>&1")
        out += o
    _, node = sh("v35", "cat /etc/dmz/node.yml")
    rec("V35.add", "match:\n    name: eth0" in node and "mac" not in node and node.count("kind: vlan") == 3, (out + node).replace("\n", " | ")[-900:])
    sh("v35", "cat >> /etc/dmz/node.yml <<'X'\n" + V35_NODE_ROLES + "X\ncat > /etc/dmz/dmzd.yml <<'X'\n" + V35_MAIN + "X\nchmod 600 /etc/dmz/dmzd.yml")
    rc, out = sh("v35", "dmzctl links apply 2>&1; echo rc=$?")
    time.sleep(8)
    _, a = sh("v35", "ip -br addr; systemctl is-active dmzd; sysctl -n net.ipv4.ip_forward; ls /etc/systemd/network")
    rec("V35.apply", "rc=0" in out and all(x in a for x in ("wan0@eth0", "lan0@eth0", "mgmt0@eth0", "203.0.113.10/24", "192.168.77.21/24", "172.16.77.199/24"))
        and not re.search(r"eth0\.\d", a) and "dmz-" in a, (out + a).replace("\n", " | ")[-1200:])
    fwd = a.split("\n")
    rec("V35.no-forwarding", any(l.strip() in ("inactive", "failed", "unknown") for l in fwd) and "\n0\n" in "\n" + a + "\n",
        "dmzd is not running and forwarding is off before the takeover")
    rec("V35.reach", sh("v34p", "ping -c 2 -W 2 -I eth1.200 192.168.77.21 >/dev/null && ping -c 2 -W 2 172.16.77.199 >/dev/null")[0] == 0,
        "the LAN and management addresses answer from the trunk before dmzd runs")
    _, idx_before = sh("v35", "cat /sys/class/net/wan0/ifindex /sys/class/net/lan0/ifindex /sys/class/net/mgmt0/ifindex")
    keep = ("import socket,time\ns=socket.create_connection(('172.16.77.1',8799)); f=s.makefile('rwb'); n=0\n"
            "while True:\n    n+=1; f.write(b'ping %d\\n' % n); f.flush(); f.readline(); print(int(time.time()), n, flush=True); time.sleep(2)\n")
    sh("v35", "cat > /root/keep.py <<'X'\n" + keep + "X\n(nohup python3 /root/keep.py > /root/keep.log 2>&1 &)")
    time.sleep(6)
    rc, out = sh("v35", "dmzctl validate 2>&1 && dmzctl host takeover --auto-confirm 2>&1 | tail -8", 900)
    time.sleep(15)
    _, st = sh("v35", "dmzctl host status | sed -n 's/^state *//p'")
    rec("V35.confirmed", st.strip() == "confirmed", f"state={st.strip()!r}" + ("" if st.strip() == "confirmed" else " " + out[-900:]))
    _, idx_after = sh("v35", "cat /sys/class/net/wan0/ifindex /sys/class/net/lan0/ifindex /sys/class/net/mgmt0/ifindex")
    rec("V35.same-devices", idx_before.split() == idx_after.split() and len(idx_after.split()) == 3,
        f"the takeover kept links' devices (ifindex {idx_before.split()} -> {idx_after.split()})")
    age, n = v34_session("v35")
    rec("V35.session", age < 10, f"the connection open before the takeover still answers ({n} replies, the last {age} s ago)")
    _, f = sh("v35", "sysctl -n net.ipv4.ip_forward")
    rec("V35.forwarding", f.strip() == "1", f"dmzd turned forwarding on with the firewall: {f.strip()!r}")
    st = reboot("v35")
    _, a = sh("v35", "ip -br addr show wan0; ip -br addr show lan0; ls /sys/class/net")
    rec("V35.boot", st in ("running", "degraded") and "203.0.113.10/24" in a and "192.168.77.21/24" in a and not re.search(r"eth0\.\d", a), f"{st!r} {a.split()}")
    stop_("v34p")


# V36 (Debian 13, ifupdown) and V37 (Fedora 45, NetworkManager): R-CLI-121, R-CLI-122. `dmzctl links` on an installed box of another distribution,
# from the real packages (DMZVM_PKG_DIR: a release run's pkg-debian/ and pkg-fedora/ artifacts), the guide's C2 then its reboot path.
VLINKS = {  # scenario: (base image, guest, package subdirectory, its own seed port: a server on 8765 hands a guest the Arch seed)
    "V36": ("base-debian.qcow2", "v36", "pkg-debian", 8767),
    "V37": ("base-fedora.qcow2", "v37", "pkg-fedora", 8768),
}
DEB_IFUPDOWN = """auto lo
iface lo inet loopback
auto ens3
iface ens3 inet dhcp
auto ens4.200
iface ens4.200 inet static
    address 192.168.77.21/24
    vlan-raw-device ens4
"""


def vlinks(sid):
    base, g, sub, port = VLINKS[sid]
    pkgs = os.path.join(os.environ.get("DMZVM_PKG_DIR", ""), sub)
    if not os.path.isdir(pkgs):
        rec(f"{sid}.packages", False, f"no {pkgs}: set DMZVM_PKG_DIR to a release run's artifacts (pkg-debian/, pkg-fedora/)")
        return
    v34_peer()
    vm.stop(g)
    time.sleep(1)
    vm.start(g, os.path.join(vm.HERE, base), True, http_port=port, idx=1, lans=(V34_TRUNK,), mem="2048")
    if not rec(f"{sid}.boot0", vm.wait_agent(g, 300), "the guest agent answers"):
        return
    names = sorted(f for f in os.listdir(pkgs) if f.startswith(("dmzd-tools", "dmzd_", "dmzd-2", "dmzd-features")))
    sh(g, "mkdir -p /root/pkg")
    for f in names:
        vm.put(g, os.path.join(pkgs, f), "/root/pkg/" + f)
    deb = sid == "V36"
    if deb:  # the netinst installer's box: ifupdown, the LAN on ens4.200; netplan and networkd of the cloud image off
        rc, out = sh(g, "export DEBIAN_FRONTEND=noninteractive; apt-get update -q >/dev/null && apt-get install -y -q ifupdown vlan isc-dhcp-client "
                        "/root/pkg/*.deb 2>&1 | tail -3; echo rc=$?", 1200)
        sh(g, "mkdir -p /root/cloudnet && mv /etc/netplan/*.yaml /root/cloudnet/; rm -f /run/systemd/network/*netplan*; "
              "printf 'network: {config: disabled}\n' > /etc/cloud/cloud.cfg.d/99-installer.cfg; "
              "cat > /etc/network/interfaces <<'X'\n" + DEB_IFUPDOWN + "X\n"
              "systemctl disable systemd-networkd.service systemd-networkd.socket >/dev/null 2>&1; systemctl enable networking >/dev/null 2>&1")
        mgr = "networking"
    else:  # Fedora's installer: NetworkManager, the LAN VLAN as an NM connection
        rc, out = sh(g, "dnf -y -q install /root/pkg/*.rpm 2>&1 | tail -3; echo rc=$?", 1200)
        sh(g, "nmcli con add type vlan con-name lan200 ifname ens4.200 dev ens4 id 200 ipv4.method manual ipv4.addresses 192.168.77.21/24 "
              "ipv6.method disabled >/dev/null")
        mgr = "NetworkManager"
    _, ver = sh(g, "dmzctl --version 2>&1 | head -1")
    rec(f"{sid}.install", "rc=0" in out and ver.strip().startswith("dmzctl 2."), (out + " " + ver).replace("\n", " | ")[-500:])
    _, en = sh(g, "systemctl is-enabled dmzd.service; systemctl is-active dmzd.service")
    rec(f"{sid}.dmzd-off", en.split()[:2] in (["disabled", "inactive"],), f"the package neither enables nor starts dmzd: {en.split()}")
    st = reboot(g)
    _, a = sh(g, "ip -br addr show ens4.200; sysctl -n net.ipv4.ip_forward; systemctl is-active " + mgr)
    up = rec(f"{sid}.installer-box", st in ("running", "degraded") and "192.168.77.21/24" in a
             and sh("v34p", "ping -c 2 -W 2 -I eth1.200 192.168.77.21 >/dev/null")[0] == 0,
             f"the box as its installer leaves it: {mgr}, the LAN on ens4.200, the peer reaches it: {st!r} {a.split()}")
    if not up:
        return
    _, before = sh(g, "ls /etc/systemd/network; ip -br link")
    out = ""
    for argv in ("add vlan wan0 --on ens4 --id 100", "add vlan lan0 --on ens4 --id 200",
                 "role lan0 lan --address 192.168.77.21/24", "role wan0 wan --address 203.0.113.10/24 --gateway 203.0.113.1 --dns 10.0.2.3"):
        rc, o = sh(g, f"dmzctl links {argv} --no-apply 2>&1; echo rc=$?")
        out += o
    _, after = sh(g, "ls /etc/systemd/network; ip -br link")
    _, node = sh(g, "cat /etc/dmz/node.yml")
    rec(f"{sid}.no-apply", out.count("rc=0") == 4 and before == after and "203.0.113.10/24" in node and "match:\n    name: ens4" in node,
        "node.yml holds the links and roles, nothing on the network changed: " + (out + node).replace("\n", " | ")[-700:])
    rc, out = sh(g, "dmzctl links apply 2>&1; echo rc=$?")
    rec(f"{sid}.live-refuses", "rc=0" not in out and mgr.split(".")[0] in out and "--at-boot" in out, out.replace("\n", " | ")[-400:])
    rc, out = sh(g, "dmzctl links apply --at-boot 2>&1; echo rc=$?")
    _, act = sh(g, "systemctl is-active " + mgr)
    rec(f"{sid}.at-boot", "rc=0" in out and act.strip() == "active", f"files written, {mgr} disabled but still running: {act.strip()!r} " + out.replace("\n", " | ")[-600:])
    st = reboot(g)
    _, a = sh(g, "ip -br addr; ip route show default; sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.forwarding; "
                 f"systemctl is-enabled {mgr}; systemctl is-active {mgr} systemd-networkd dmzd")
    rec(f"{sid}.boot", st in ("running", "degraded"), repr(st))
    vl = {}
    for line in sh(g, "ip -d -j link show type vlan")[1:]:
        try:
            for l in json.loads(line):
                vl[l["ifname"]] = (l.get("link"), l.get("linkinfo", {}).get("info_data", {}).get("id"))
        except ValueError:
            pass
    rec(f"{sid}.vlans", vl == {"wan0": ("ens4", 100), "lan0": ("ens4", 200)}, f"dmzd's VLANs, the installer's ens4.200 gone: {vl}")
    rec(f"{sid}.addresses", all(x in a for x in ("203.0.113.10/24", "192.168.77.21/24", "default via 203.0.113.1 dev wan0")), a.replace("\n", " | "))
    w = a.split()
    rec(f"{sid}.manager", "disabled" in w or "masked" in w, f"{mgr} is no longer started at boot: " + a.replace("\n", " | ")[-200:])
    if deb:
        _, m = sh(g, "systemctl is-enabled ifup@ens4.service 2>&1")
        rec(f"{sid}.ifup-masked", "masked" in m, f"ifup@.service masked (udev starts it for a hot-plugged NIC): {m.strip()!r}")
    _, f = sh(g, "sysctl -n net.ipv4.ip_forward net.ipv6.conf.all.forwarding; systemctl is-active dmzd")
    rec(f"{sid}.no-forwarding", f.split()[:2] == ["0", "0"] and "active" not in f.split()[2:3], f"forwarding off, dmzd not running: {f.split()}")
    rec(f"{sid}.reach", sh("v34p", "ping -c 2 -W 2 -I eth1.200 192.168.77.21 >/dev/null && ping -c 2 -W 2 -I eth1.100 203.0.113.10 >/dev/null")[0] == 0,
        "the peer reaches the LAN and the WAN address on their VLANs")
    rec(f"{sid}.gateway", sh(g, "ping -c 2 -W 2 203.0.113.1 >/dev/null")[0] == 0, "the box reaches its gateway on wan0")
    _, ls = sh(g, "dmzctl links 2>&1")
    rec(f"{sid}.list", "absent" not in ls and "wan0" in ls and "lan0" in ls, ls.replace("\n", " | ")[-400:])
    stop_("v34p", g)


def main(argv):
    global KEEP
    unknown = [a for a in argv[1:] if a.startswith("-") and a != "--keep"]
    if unknown:  # --help and a misspelt option start nothing: without names every scenario runs, for hours, over the guests of the same names
        print(__doc__)
        return 0 if unknown[0] in ("-h", "--help") else 2
    keep = KEEP = "--keep" in argv
    names = [a for a in argv[1:] if not a.startswith("--")] or ["V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8", "V9", "V10", "V11", "V12", "V13", "V14", "V15", "V16", "V17", "V18", "V19", "V20", "V21", "V22", "V23", "V24", "V25"]
    if not os.path.exists(os.path.join(vm.HERE, os.environ.get("DMZVM_BASE", "base.qcow2"))):
        print("no base.qcow2: run tests/vm/setup.sh first", file=sys.stderr)
        return 2
    http = subprocess.Popen([sys.executable, "-m", "http.server", "8765", "--bind", "127.0.0.1", "--directory", os.path.join(vm.HERE, "seed")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    echo = subprocess.Popen([sys.executable, os.path.join(HERE, "echo_server.py"), os.path.join(vm.HERE, "echo.log")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    build()
    try:
        for n in names:
            try:
                {"V1": v1, "V2": v2, "V3": v3, "V4": v4, "V5": v5, "V6": v6, "V7": v7, "V8": v8, "V9": v9, "V10": v10, "V11": v11, "V12": v12, "V13": v13, "V14": v14, "V15": v15, "V16": v16, "V17": v17, "V18": v18, "V19": v19, "V20": v20, "V21": v21, "V22": v22, "V23": v23, "V24": lambda: v23("V24", witness=False), "V25": v25, "V26": v26, "V27": lambda: v26(cold=True), "V28": v28, "V29": v29, "V30": v30, "V31": v31, "V32": v32, "V33": v33, "V34": v34, "V35": v35, "V36": lambda: vlinks("V36"), "V37": lambda: vlinks("V37"), "S1": s1, "S2": lambda: s1(publish=True)}[n]()
            except Exception as e:  # noqa: BLE001: the next scenario still runs
                tb = traceback.extract_tb(e.__traceback__)
                rec(f"{n}.exception", False, repr(e) + " at " + "; ".join(f"{fr.name}:{fr.lineno} {fr.line}" for fr in tb[-3:]))
            finally:
                if not keep:
                    vm.stop(n.lower())
    finally:
        http.terminate()
        echo.terminate()
    failed = [t for t, ok in results if not ok]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed" + (": " + ", ".join(failed) if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
