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
   takeover resolved still uses that DNS server (behind the resolved stub, R-CLI-70).
V4 a long-lived poller (as a CI runner): a loop in the guest fetches from the host every 2 s through the WAN during the takeover; after it, the
   fetches succeed again and the gap is printed.
V5 the runbook's step 5: after the takeover the full configuration (DHCP and DNS on the LAN, the box as the clients' resolver) is installed with
   `dmzd-webbs install FILE --replace`, applied through dmzd and confirmed; a second guest on the LAN hub (its WAN NIC down) gets a lease, the box as
   its DNS server, resolves a name and reaches the internet through the box's NAT; provisioning ends with `provision off`.
V6 the rig 1b loss (report-44): a static IPv4 WAN set by hand (no networkd file, so nothing but the rollback can put it back) next to a SLAAC IPv6
   address, then the failure path: the rollback must restore the address and the default gateway itself.
V7 MCP from a workstation on the LAN (docs/MCP.md, docs/REMOTE.md): after the takeover a second guest (192.168.177.50, an ordinary user) holds an SSH
   key that the firewall binds to `dmzd proxy --scope apply`; `dmzctl --host` reads the status, and `dmz-mcp` over stdio lists its tools, reads the
   status, validates, plans a change (ssh on the WAN side), applies it by the plan's hash and confirms it; the change is live on the firewall.
Every check prints `TEST <id> PASS|FAIL <detail>`; exit 1 if any failed. Guests are stopped at the end unless --keep.
"""
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import vm  # noqa: E402

REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
BIN = os.path.join(vm.HERE, "bin")
LAN, ADDR, IP = "eth1", "192.168.177.1/24", "192.168.177.1"
results = []


def rec(tid, ok, detail=""):
    results.append((tid, ok))
    print(f"TEST {tid} {'PASS' if ok else 'FAIL'} {detail}".rstrip(), flush=True)
    return ok


def sh(name, script, timeout=300):
    rc, out, err = vm.run(name, ["/bin/sh", "-c", script], timeout)
    return rc, out + err


def build():
    os.makedirs(BIN, exist_ok=True)
    subprocess.run(["go", "build", "-trimpath", "-o", BIN + "/", "./cmd/dmzctl", "./cmd/dmzd", "./cmd/dmzd-webbs", "./cmd/dmz-mcp"], cwd=REPO, check=True,
                   env=dict(os.environ, CGO_ENABLED="0"))


def boot(name, idx=1, push=True):
    vm.stop(name)
    time.sleep(1)
    vm.start(name, os.path.join(vm.HERE, "base.qcow2"), True, idx=idx)
    if not vm.wait_agent(name, 240):
        raise RuntimeError(f"{name}: the guest agent did not answer")
    if not push:
        return
    for b in ("dmzctl", "dmzd", "dmzd-webbs"):
        vm.put(name, os.path.join(BIN, b), f"/usr/bin/{b}.new")
        sh(name, f"mv /usr/bin/{b}.new /usr/bin/{b} && chmod 755 /usr/bin/{b}")
    vm.put(name, os.path.join(REPO, "packaging/arch/dmz-provision-resume.service"), "/usr/lib/systemd/system/dmz-provision-resume.service")
    sh(name, "systemctl daemon-reload && dmzctl journal on >/dev/null")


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
    rec(f"{sid}.console", "Verified and confirmed" in out and "provisioning mode is on" in out, "the console shows the confirm and the webbs URL")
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
    rc, out = sh(name, "sed -i 's/wan_to_local: \\[icmp\\]/wan_to_local: [icmp, ssh]/' /etc/dmz/gateway.yml && dmzctl apply 2>&1 && dmzctl confirm 2>&1")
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
    rec("V2.rolled-back", st.strip() == "rolled-back", f"state={st.strip()!r}")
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
    happy("v3", "V3", reboot_too=False)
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
    vm.stop("v5c")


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
    _, cfg = sh("v7", "cat /etc/dmz/gateway.yml")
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
    vm.stop("v7c")


def main(argv):
    keep = "--keep" in argv
    names = [a for a in argv[1:] if not a.startswith("--")] or ["V1", "V2", "V3", "V4", "V5", "V6", "V7"]
    if not os.path.exists(os.path.join(vm.HERE, "base.qcow2")):
        print("no base.qcow2: run tests/vm/setup.sh first", file=sys.stderr)
        return 2
    http = subprocess.Popen([sys.executable, "-m", "http.server", "8765", "--bind", "127.0.0.1", "--directory", os.path.join(vm.HERE, "seed")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    build()
    try:
        for n in names:
            try:
                {"V1": v1, "V2": v2, "V3": v3, "V4": v4, "V5": v5, "V6": v6, "V7": v7}[n]()
            except Exception as e:  # noqa: BLE001: the next scenario still runs
                rec(f"{n}.exception", False, repr(e))
            finally:
                if not keep:
                    vm.stop(n.lower())
    finally:
        http.terminate()
    failed = [t for t, ok in results if not ok]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed" + (": " + ", ".join(failed) if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
