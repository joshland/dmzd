#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""dmzd on the Fedora rig node rig-fed-1a (docs/dev/FEDORA-PLAN.md work items 3 and 7, stages 1 and 2). Run by `.forgejo/workflows/rig-fed-1a-stage.yml`
on the node itself, as root, in host mode. Stdlib only. Prints `TEST <phase>.<id> PASS|FAIL|SKIP [fed-1a] text` lines like the rig suites; the exit
status is non-zero when any check failed.

    fed_stage.py PHASE [--src DIR] [--minutes N]

PHASE
    probe     read-only: what the node looks like (networkd taken over, WAN facts, tools). Changes nothing.
    proof     build, install, write the stage 1 document, then PROVE the way back before anything is kept: (A) an apply on dmzd's 1 minute rollback window
              that is never confirmed must be undone by dmzd; (B) the external dead-man of this script, fired by hand after a second apply, must leave the
              node as `probe` saw it.
    stage1    the same apply, confirmed: host check, ruleset, units, status, doctor, test; the dead-man is disarmed at the end.
    reboot    arm the dead-man and schedule the reboot (the job that runs this is killed by it: expected).
    post      after the reboot: the node came back as stage 1 left it; disarm the dead-man.
    stage2    one feature at a time on top of stage 1 (time, dhcp, dns, routing), each applied through the daemon on a rollback window, checked with its
              validator (chronyc, kea-dhcp4 -t, dnsdist --check-config, bird -p), confirmed or rolled back. `--blocks time,dhcp,dns,routing` selects.

Safety (the owner is away from the console): the node is taken over to systemd-networkd with a static WAN, and its management address is the WAN NIC. Every
change to the network or the firewall goes through the daemon's apply (R-APPLY-52: snapshot, rollback timer) and an external dead-man (a real systemd
timer, so it survives a reboot) restores the pre-dmzd state by itself. Nothing here runs `dmzctl takeover` or an in-process apply (`-e`, `--tags`).
"""
import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dmzd_build as DB  # noqa: E402  (the Go selection and the version string of the rig's build)

NODE = os.environ.get("FED_NODE", "fed-1a")
WAN, LAN = os.environ.get("FED_WAN", "ens18"), os.environ.get("FED_LAN", "ens19")      # the env is for the local KVM bed (ens3, ens4) only
STATE = "/var/lib/fed-stage"
BACKUP = f"{STATE}/backup"
CACHE = f"{STATE}/cache"
CONFIG = "/etc/dmz/gateway.yml"
SPLIT_FILES = ("/etc/dmz/node.yml", "/etc/dmz/dmzd.yml")     # the two-file layout (R-CFG-58): in force when node.yml exists
SOCKET = "/run/dmz/dmzd.sock"
NETD = "/etc/systemd/network"
WAN_FILE = f"{NETD}/10-fedora-wan.network"     # the owner's takeover wrote it (tools/fedora-networkd-takeover.sh); dmzd never names a file like it
DEADMAN = "fed-stage-deadman"
DEADMAN_SH = "/usr/local/sbin/fed-stage-deadman.sh"
BOOT_ID = f"{STATE}/boot-id-before-reboot"
HAND_PACKAGES = "nftables iproute ethtool chrony iputils procps-ng util-linux git"
LAN_CIDR = "192.168.93.1/24"                   # isonet3 of rig-fedora: nothing else uses it (docs/ci/RIG-NETWORK.md)
BLOCKS = ("time", "dhcp", "dns", "routing")


# ------------------------------------------------------------------ pure parts (tests/test_fed_stage.py)
def addr_facts(ip_json, nic=WAN):
    """`ip -j -4 addr show NIC` -> (address, prefix length) of the first global IPv4 address, or None."""
    for ent in ip_json or []:
        for a in ent.get("addr_info", []):
            if a.get("family") == "inet" and a.get("scope") == "global":
                return a["local"], int(a["prefixlen"])
    return None


def default_gateway(route_json, nic=WAN):
    """`ip -j -4 route show default` -> the gateway of the default route on NIC, or None."""
    for r in route_json or []:
        if r.get("dst") == "default" and r.get("dev") == nic and r.get("gateway"):
            return r["gateway"]
    return None


def dns_servers(resolvectl_text, resolv_conf_text=""):
    """The upstream DNS servers: `resolvectl dns NIC` ("Link 2 (ens18): 10.77.9.1 ..."), else the non-loopback nameservers of resolv.conf."""
    out = []
    for ln in (resolvectl_text or "").splitlines():
        if ":" in ln and "Link" in ln:
            out += [t for t in ln.split(":", 1)[1].split() if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", t)]
    if not out:
        for ln in (resolv_conf_text or "").splitlines():
            m = re.match(r"\s*nameserver\s+(\d+\.\d+\.\d+\.\d+)\s*$", ln)
            if m and not m.group(1).startswith("127."):
                out.append(m.group(1))
    seen = []
    for d in out:
        if d not in seen:
            seen.append(d)
    return seen


def lan_pool(lan_cidr):
    """192.168.93.1/24 -> ('192.168.93.100 - 192.168.93.199', '192.168.93.31')."""
    base = lan_cidr.split("/")[0].rsplit(".", 1)[0]
    return f"{base}.100 - {base}.199", f"{base}.31"


def build_config(facts, features=(), lan_cidr=LAN_CIDR):
    """The gateway.yml of a single standalone node (schema 2) as a dict. facts: macs{wan,lan}, address (CIDR), gateway, dns. features: a subset of BLOCKS
    already on; stage 1 is the empty set (WAN, LAN, firewall, and the time service every schema 2 document renders, R-TIME-1)."""
    cfg = {
        "schema_version": 2,
        "hostname": "rig-fed-1a",
        # the hypervisor hands the WAN NIC MTU 9100; the rig's rule is 1500 (R-DOC-1, AL-NET-1 in run 1104): the NIC is declared as a link with mtu 1500 and the WAN sits on it
        "links": [{"name": WAN, "kind": "ethernet", "match": {"mac": facts["macs"]["wan"]}, "mtu": 1500}],
        "wan": {"link": WAN, "mode": "gateway", "address": facts["address"], "gateway": facts["gateway"], "dns": list(facts["dns"])},
        "lan": {"match": {"mac": facts["macs"]["lan"]}, "name": LAN, "mode": "flat", "address": lan_cidr, "domain": "fed.test",
                "dhcp": {"enabled": False}, "dns": {"enabled": False}},     # both default to on: stage 1 has neither
        # ssh on the WAN: the management path is the WAN NIC itself (docs/dev/FEDORA-PLAN.md 9.7; R-CLI-52)
        "firewall": {"lan_to_wan": "allow", "wan_to_local": ["icmp", "ssh"], "lan_to_local": ["ssh", "dhcp", "dns", "icmp"]},
    }
    pool, core = lan_pool(lan_cidr)
    if "dhcp" in features:
        cfg["lan"]["dhcp"] = {"enabled": True, "range": pool, "lease_time": 600}
    if "dns" in features:
        cfg["lan"]["dns"] = {"enabled": True}
        cfg["dns"] = {"upstream": {"mode": "forward", "servers": list(facts["dns"][:2]) or ["9.9.9.9"]}}
    if "routing" in features:
        cfg["routing"] = {"router_id": lan_cidr.split("/")[0],
                          "bgp": {"enabled": True, "asn": 65001,
                                  "neighbors": [{"name": "core", "address": core, "asn": 65100, "source": LAN, "import": "bgp-in",
                                                 "redistribute": ["connected"]}]},
                          "filters": [{"name": "bgp-in", "rules": [{"match": "10.200.1.0/24", "action": "accept"}]}]}
    return cfg


def doctor_defects(text):
    """`dmzctl doctor --json` -> ([defect findings other than the WAN's link MTU], [the WAN link MTU defects]). An unreadable answer is one defect."""
    try:
        fs = json.loads(text).get("findings") or []
    except (TypeError, ValueError, AttributeError):
        return ["doctor output is not JSON"], []
    other, mtu = [], []
    for f in fs:
        if isinstance(f, dict) and f.get("level") == "defect":
            (mtu if f.get("check", "").startswith("mtu.link") else other).append(f"{f.get('check')} {f.get('alert', '')}".strip())
    return other, mtu


def host_check_rows(text):
    """`dmzctl host check` -> [(status, rest)] for the lines that start with a status word."""
    rows = []
    for ln in (text or "").splitlines():
        m = re.match(r"^\s*(ok|FIX|WARN|INFO|info|warn)\s+(.*\S)\s*$", ln)
        if m:
            rows.append((m.group(1), m.group(2)))
    return rows


def deadman_script(wan=WAN, lan=LAN):
    """The external dead-man's shell: leave the node as the owner's takeover left it (networkd, the static WAN file, the old resolv.conf), without dmzd."""
    return f"""#!/bin/sh
# fed_stage.py dead-man: restore the pre-dmzd state of rig-fed-1a. Written by tests/rig/fed_stage.py; runs from a systemd timer.
exec >>/var/log/{DEADMAN}.log 2>&1
echo "== $(date -Is) dead-man fired"
for u in dmzd dmz-ha-guard keepalived conntrackd kea-dhcp4 dnsdist bird strongswan; do systemctl stop $u.service 2>&1; done     # one by one: a stop that names an unloaded unit stops nothing
for u in dmzd dmz-ha-guard keepalived conntrackd strongswan; do systemctl disable $u.service 2>&1; done     # the pair's units too (tests/rig/fed_pair.py)
# the pair's IPsec tunnel (fed_pair.py feature ipsec): the namespace dmz-vpn made (its XFRM interface goes with it) and dmzd's strongSwan files
systemctl stop 'dmz-vpn@*.service' 2>&1
for ns in $(ip netns list 2>/dev/null | awk '{{print $1}}'); do ip netns del "$ns" 2>&1; done
grep -qs '^# dmzd' /etc/strongswan/swanctl/swanctl.conf && rm -f /etc/strongswan/swanctl/swanctl.conf
rm -f /etc/strongswan/swanctl/conf.d/dmzd-secrets.conf /etc/strongswan/strongswan.d/zz-dmzd.conf /etc/strongswan/swanctl/private/dmzd-*.pem
rm -rf /etc/dmz/vpn
nft delete table inet dmz 2>&1
rm -f /var/lib/dmz/apply/pending.json /var/lib/dmz/apply/snapshot.json     # else dmzd's boot recovery rolls the pending apply back at the next start and puts the old files back
rm -f /etc/dmz/nftables.nft /etc/dmz/nftables.hold      # left behind, the next apply's snapshot has them and its rollback keeps the table (report-94, report-95)
# dmzd's /etc/nftables.conf only includes /etc/dmz/nftables.nft (Fedora has none of its own): kept without it, the proof's first-apply rollback
# restored a file that names a missing include and its "reload nftables" failed (run 1497)
grep -qs '^# dmzd' /etc/nftables.conf && rm -f /etc/nftables.conf
rm -f {NETD}/*-dmz-*.network {NETD}/*-dmz-*.link {NETD}/*-dmz-*.netdev /etc/systemd/system/nftables.service.d/dmz.conf
if [ ! -s {WAN_FILE} ] && [ -s {BACKUP}/10-fedora-wan.network ]; then cp -a {BACKUP}/10-fedora-wan.network {WAN_FILE}; fi
if [ -f {BACKUP}/resolv.target ]; then
  rm -f /etc/resolv.conf; ln -s "$(cat {BACKUP}/resolv.target)" /etc/resolv.conf
  systemctl enable --now systemd-resolved.service 2>&1
fi
systemctl daemon-reload
networkctl reload 2>&1
networkctl reconfigure {wan} 2>&1
ip -4 addr flush dev {lan} 2>&1          # an address dmzd gave a NIC that had none stays after the files are gone
ip -4 addr flush dev ens20 2>&1          # the HA link of the pair (fed_pair.py): no address before dmzd
echo "== done"
"""


def deadman_units(when):
    """(service, timer) texts; `when` is an absolute local time 'YYYY-MM-DD HH:MM:SS' (a real timer survives a reboot: Persistent)."""
    svc = f"[Unit]\nDescription=fed_stage dead-man: restore the pre-dmzd state of the node\n\n[Service]\nType=oneshot\nExecStart={DEADMAN_SH}\n"
    tmr = f"[Unit]\nDescription=fed_stage dead-man timer\n\n[Timer]\nOnCalendar={when}\nPersistent=true\nUnit={DEADMAN}.service\n\n[Install]\nWantedBy=timers.target\n"
    return svc, tmr


# ------------------------------------------------------------------ the harness
class T:
    """TEST lines and a count; `phase` is the id prefix (FD.PROOF, FD.S1, ...)."""

    def __init__(self, phase):
        self.phase, self.n = phase, {"PASS": 0, "FAIL": 0, "SKIP": 0}

    def rec(self, tid, ok, text, skip=False):
        res = "SKIP" if skip else ("PASS" if ok else "FAIL")
        self.n[res] += 1
        print(f"TEST {self.phase}.{tid} {res} [{NODE}] {text}", flush=True)
        return ok

    def summary(self):
        print(f"SUMMARY {self.phase} pass={self.n['PASS']} fail={self.n['FAIL']} skip={self.n['SKIP']}", flush=True)
        return 1 if self.n["FAIL"] else 0


def sh(cmd, timeout=300, check=False, show=True):
    """Run a shell line (list or str); returns (rc, combined output). Output goes to the log, trimmed."""
    shell = isinstance(cmd, str)
    try:
        cp = subprocess.run(cmd, shell=shell, capture_output=True, text=True, timeout=timeout)
        rc, out = cp.returncode, (cp.stdout or "") + (cp.stderr or "")
    except subprocess.TimeoutExpired as e:
        rc, out = 124, f"timeout after {timeout}s: {e.stdout or ''}"
    if show:
        txt = out.strip()
        print(f"$ {cmd if shell else ' '.join(cmd)}  -> rc {rc}" + (("\n" + "\n".join("    " + l for l in txt.splitlines()[-40:])) if txt else ""), flush=True)
    if check and rc:
        raise SystemExit(f"fed_stage: command failed (rc {rc}): {cmd}")
    return rc, out


def jsh(cmd):
    rc, out = sh(cmd, show=False)
    try:
        return json.loads(out) if rc == 0 else None
    except ValueError:
        return None


def read(path, default=""):
    try:
        with open(path) as fh:
            return fh.read()
    except OSError:
        return default


def active(unit):
    return sh(["systemctl", "is-active", unit], show=False)[1].strip() == "active"


def nic_mac(nic):
    return read(f"/sys/class/net/{nic}/address").strip()


def wan_file_dns(text):
    """The `DNS=` addresses of the owner's WAN file (tools/fedora-networkd-takeover.sh --static): what the node uses, whatever resolved says after a dead-man."""
    out = []
    for ln in (text or "").splitlines():
        m = re.match(r"\s*DNS=(.+)$", ln)
        if m:
            out += [t for t in m.group(1).split() if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", t)]
    return out


def wan_facts(prefix_override=None):
    """The observed WAN: from the node itself, never a constant (the owner's static takeover keeps whatever the NIC had)."""
    a = addr_facts(jsh(["ip", "-j", "-4", "addr", "show", "dev", WAN]))
    gw = default_gateway(jsh(["ip", "-j", "-4", "route", "show", "default"]))
    dns = wan_file_dns(read(WAN_FILE)) or dns_servers(sh(["resolvectl", "dns", WAN], show=False)[1], read("/etc/resolv.conf"))
    if not a or not gw:
        return None
    addr, plen = a
    if prefix_override:
        plen = int(prefix_override)
    return {"macs": {"wan": nic_mac(WAN), "lan": nic_mac(LAN)}, "address": f"{addr}/{plen}", "gateway": gw, "dns": dns or ["1.1.1.1"], "observed_prefix": a[1]}


def safety(t):
    """The node must be the one the owner took over: networkd active, NetworkManager not, the WAN file there, the WAN address and default route present.
    Without that nothing is changed (a node still on NetworkManager would be cut by dmzd)."""
    ok = True
    ok &= t.rec("SAFE.networkd", active("systemd-networkd"), "systemd-networkd is active")
    nm = sh(["systemctl", "is-active", "NetworkManager"], show=False)[1].strip()
    ok &= t.rec("SAFE.nm", nm != "active", f"NetworkManager is {nm}")
    ok &= t.rec("SAFE.wanfile", os.path.getsize(WAN_FILE) > 0 if os.path.exists(WAN_FILE) else False, f"{WAN_FILE} exists (the owner's takeover)")
    f = wan_facts()
    ok &= t.rec("SAFE.wan", bool(f), f"{WAN} has a global IPv4 address and a default route: {f and f['address']} via {f and f['gateway']}, DNS {f and f['dns']}")
    if f:
        print(f"WAN facts: {json.dumps(f)}", flush=True)
    return f if ok else None


def backup_state():
    os.makedirs(BACKUP, exist_ok=True)
    if os.path.exists(WAN_FILE):
        shutil.copy2(WAN_FILE, f"{BACKUP}/10-fedora-wan.network")
    if os.path.islink("/etc/resolv.conf"):
        open(f"{BACKUP}/resolv.target", "w").write(os.readlink("/etc/resolv.conf") + "\n")
    elif not os.path.exists(f"{BACKUP}/resolv.target"):
        open(f"{BACKUP}/resolv.target", "w").write("../run/systemd/resolve/stub-resolv.conf\n")


# ------------------------------------------------------------------ dead-man
def arm(minutes):
    when = (datetime.datetime.now() + datetime.timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")
    os.makedirs(os.path.dirname(DEADMAN_SH), exist_ok=True)
    open(DEADMAN_SH, "w").write(deadman_script())
    os.chmod(DEADMAN_SH, 0o755)
    svc, tmr = deadman_units(when)
    open(f"/etc/systemd/system/{DEADMAN}.service", "w").write(svc)
    open(f"/etc/systemd/system/{DEADMAN}.timer", "w").write(tmr)
    sh("systemctl daemon-reload", check=True)
    sh(["systemctl", "enable", "--now", f"{DEADMAN}.timer"], check=True)
    print(f"dead-man armed for {when} (local), in {minutes} min", flush=True)


def disarm():
    sh(["systemctl", "disable", "--now", f"{DEADMAN}.timer"])
    for u in (f"{DEADMAN}.timer", f"{DEADMAN}.service"):
        try:
            os.remove(f"/etc/systemd/system/{u}")
        except OSError:
            pass
    sh("systemctl daemon-reload")


def armed():
    return sh(["systemctl", "is-active", f"{DEADMAN}.timer"], show=False)[1].strip() == "active"


# ------------------------------------------------------------------ build and install
# the programs of the dmzd and dmzd-tools packages that a node runs: an HA pair starts dmz-ha-guard (run 1515: the unit failed, the binary was not
# there), a VPN starts dmz-vpn
PROGRAMS = ("dmzd", "dmzctl", "dmz-ha-guard", "dmz-vpn")


def build(src):
    """go build the PROGRAMS from the checked-out commit (the rig's selection of Go: dmzd_build). Returns the bin dir and the version string."""
    sh(f"dnf -y install {HAND_PACKAGES}", timeout=900)
    if os.environ.get("FED_BINDIR"):       # the local bed ships binaries it built on the host
        ver = DB.parse_version_go(read(os.path.join(src, "internal", "version", "version.go")))
        return os.environ["FED_BINDIR"], f"{ver}+prebuilt"
    with open(os.path.join(src, "go.mod")) as fh:
        want = DB.wanted_go(fh.read())
    os.makedirs(CACHE, exist_ok=True)
    go = shutil.which("go")
    have = DB.installed_go_version(go or "go")
    if not DB.go_is_enough(have, want):
        print(f"go {have} on PATH is older than go{want}: downloading from go.dev (sha256 checked)", flush=True)
        go = DB.install_go(CACHE, want)
    commit = sh(["git", "-C", src, "rev-parse", "HEAD"], show=False)[1].strip()
    version = DB.parse_version_go(read(os.path.join(src, "internal", "version", "version.go")))
    out = os.path.join(CACHE, "bin")
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    env = dict(os.environ, CGO_ENABLED="0", GOTOOLCHAIN="local", GOCACHE=os.path.join(CACHE, "gocache"), GOPATH=os.path.join(CACHE, "gopath"),
               GOFLAGS="-mod=readonly", PATH=os.path.dirname(go) + os.pathsep + os.environ.get("PATH", os.defpath))
    for n in PROGRAMS:
        cp = subprocess.run([go, "build", "-trimpath", "-ldflags", DB.ldflags(version, commit[:12]), "-o", os.path.join(out, n), f"./cmd/{n}"],
                            cwd=src, env=env, capture_output=True, text=True, timeout=1800)
        print(f"go build ./cmd/{n} -> rc {cp.returncode} {(cp.stdout + cp.stderr).strip()[-600:]}", flush=True)
        if cp.returncode:
            return None, None
    return out, f"{version}+{commit[:12]}"


def install(src, bindir):
    for n in PROGRAMS:
        sh(["install", "-m", "0755", os.path.join(bindir, n), f"/usr/bin/{n}"], check=True)
    sh(["install", "-Dm644", os.path.join(src, "packaging", "arch", "dmzd.service"), "/usr/lib/systemd/system/dmzd.service"], check=True)
    sh(["install", "-Dm644", os.path.join(src, "packaging", "arch", "dmzd.tmpfiles"), "/usr/lib/tmpfiles.d/dmzd.conf"], check=True)
    sh("systemd-tmpfiles --create /usr/lib/tmpfiles.d/dmzd.conf; systemctl daemon-reload")


SELINUX_PATHS = ("/usr/bin/dmzd", "/etc/dmz", "/var/lib/dmz", "/run/dmz", "/var/log/dmz", "/usr/lib/dmz")


def selinux_enabled():
    return bool(shutil.which("getenforce")) and sh("getenforce", show=False)[1].strip() in ("Enforcing", "Permissive")


def selinux_module(t, src):
    """Q-FED-8: build packaging/selinux/dmzd.pp on the node (selinux-policy-devel), load it, label dmzd's paths. A node without SELinux skips."""
    if not selinux_enabled():
        return True
    if sh("rpm -q selinux-policy-devel make", show=False)[0] != 0:
        sh("dnf -y install selinux-policy-devel make", timeout=900)
    work = "/var/lib/fed-stage/selinux"
    sh(f"rm -rf {work}; install -d -m 0755 {work}; cp {os.path.join(src, 'packaging', 'selinux')}/dmzd.* {work}/", check=True)
    if evidence_round():     # dmzd_t alone permissive in the copy built here, never in the committed module: one run logs every denial of a new path
        with open(f"{work}/dmzd.te", "a") as fh:
            fh.write("\n# fed_stage evidence round (DMZD_T_PERMISSIVE=on): the rest of the system keeps its mode\npermissive dmzd_t;\n")
        print("SELinux: evidence round, dmzd_t is permissive in the module built on this node (the committed module is not)", flush=True)
    rc, out = sh(f"cd {work} && make -f /usr/share/selinux/devel/Makefile dmzd.pp", timeout=600)
    if not t.rec("selinux.build", rc == 0, f"dmzd.pp builds from packaging/selinux (rc {rc})"):
        return False
    rc, out = sh(f"semodule -i {work}/dmzd.pp", timeout=600)
    if not t.rec("selinux.load", rc == 0, f"semodule -i dmzd.pp (rc {rc}): {out.strip()[-120:]}"):
        return False
    # while the domain gathers evidence, the dontaudit rules are off: a denial they hide would break dmzd only once enforcing (semodule -B restores them)
    # the dontaudit rules stay off on the rig: a denial they hide still denies when enforcing, silently (run 1469: converged timed out after the boot
    # with no AVC line). The AVC check judges dmzd's denials only, so the base system's that this shows are listed, not judged.
    if os.environ.get("DONTAUDIT", "off") == "on":     # the policy as shipped (the confirmation round)
        rc, _ = sh("semodule -B", timeout=900)
        t.rec("selinux.dontaudit-on", rc == 0, "semodule -B: the dontaudit rules are in force (the policy as shipped)")
    else:
        rc, _ = sh("semodule -DB", timeout=900)
        t.rec("selinux.dontaudit-off", rc == 0, "semodule -DB: denials the dontaudit rules hide are logged too")
    sh("restorecon -RFi " + " ".join(SELINUX_PATHS))
    enforce_if_ready(src)
    rc, out = sh("ls -Z /usr/bin/dmzd", show=False)
    t.rec("selinux.label", "dmzd_exec_t" in out, f"/usr/bin/dmzd is labelled dmzd_exec_t: {out.strip()}")
    if active("dmzd.service"):     # the running daemon keeps the domain it started in
        sh("systemctl restart dmzd.service")
    return True


def evidence_round():
    """DMZD_T_PERMISSIVE=on (a workflow input): dmzd_t is permissive on the node for this run, so a path no run has taken yet logs every denial
    instead of stopping at the first (run 1509: the pair's apply stopped at /etc/sysctl.d on one node and /etc/conntrackd on the other)."""
    return os.environ.get("DMZD_T_PERMISSIVE", "off") == "on"


SELINUX_MODE0 = []
SELINUX_CONFIG = "/etc/selinux/config"
SELINUX_CONFIG_WAS = "/var/lib/fed-stage/selinux-config-was"


def boot_enforcing(src):
    """Q-FED-8: with dmzd_t enforced, the reboot comes up enforcing too (the boot is part of the proof); the node's own setting is kept in
    SELINUX_CONFIG_WAS and put back by the post phase."""
    if not selinux_enabled() or "permissive dmzd_t" in read(os.path.join(src, "packaging", "selinux", "dmzd.te")):
        return
    cfg = read(SELINUX_CONFIG)
    m = re.search(r"(?m)^SELINUX=(\w+)", cfg)
    if not m or m.group(1) == "enforcing":
        return
    os.makedirs(os.path.dirname(SELINUX_CONFIG_WAS), exist_ok=True)
    open(SELINUX_CONFIG_WAS, "w").write(m.group(1))
    open(SELINUX_CONFIG, "w").write(cfg[:m.start()] + "SELINUX=enforcing" + cfg[m.end():])
    print(f"SELinux: the reboot comes up enforcing ({SELINUX_CONFIG} was SELINUX={m.group(1)}; the post phase puts it back)", flush=True)


def restore_boot_mode(t):
    """The post phase: the node's own SELINUX= setting and its running mode come back."""
    was = read(SELINUX_CONFIG_WAS).strip()
    if not was:
        return
    if t:
        t.rec("selinux.booted", sh("getenforce", show=False)[1].strip() == "Enforcing", "the node booted enforcing (the boot under dmzd_t)")
    cfg = read(SELINUX_CONFIG)
    open(SELINUX_CONFIG, "w").write(re.sub(r"(?m)^SELINUX=\w+", f"SELINUX={was}", cfg, count=1))
    os.remove(SELINUX_CONFIG_WAS)
    SELINUX_MODE0[:] = ["Permissive" if was == "permissive" else "Enforcing"]
    print(f"SELinux: {SELINUX_CONFIG} back to SELINUX={was}; the running mode follows after the phase", flush=True)


def enforce_if_ready(src):
    """Q-FED-8: once the module no longer declares dmzd_t permissive, the phase runs with the node enforcing (after the module is loaded), and
    main() puts back the mode the node had (the owner's choice; a boot comes up in the mode of /etc/selinux/config)."""
    if not selinux_enabled() or "permissive dmzd_t" in read(os.path.join(src, "packaging", "selinux", "dmzd.te")):
        return
    mode = sh("getenforce", show=False)[1].strip()
    if mode != "Enforcing":
        SELINUX_MODE0.append(mode)
        sh("setenforce 1")
        print("SELinux: enforcing for this phase (the module enforces dmzd_t)", flush=True)


def selinux_domain(t):
    """The daemon runs in dmzd_t (systemd enters it from dmzd_exec_t, init_daemon_domain)."""
    if not selinux_enabled():
        return
    rc, out = sh("ps -eo label,comm | grep -w dmzd | grep -v grep", show=False)
    t.rec("selinux.domain", ":dmzd_t:" in out, f"the daemon's context: {out.strip()[:160]}")


def write_config(cfg):
    """The whole document as the one-file gateway.yml. Once an apply has split a box (R-CFG-58, R-CFG-61) node.yml is in force and gateway.yml is not
    read (run 1280: every stage2 block applied the stage1 document), so the split files go and the next apply splits the new document again."""
    os.makedirs(os.path.dirname(CONFIG), exist_ok=True)
    for f in SPLIT_FILES:
        if os.path.exists(f):
            os.remove(f)
    text = json.dumps(cfg, indent=2) + "\n"        # JSON is YAML
    tmp = CONFIG + ".new"
    with open(tmp, "w") as fh:
        fh.write(text)
    os.chmod(tmp, 0o640)
    os.replace(tmp, CONFIG)


# ------------------------------------------------------------------ checks shared by the phases
def nft_dmz():
    return sh(["nft", "list", "table", "inet", "dmz"], show=False)


def ssh_still_open(t, tid):
    rc, rules = nft_dmz()
    ok = rc == 0 and bool(re.search(r"\b22\b", rules))
    ok_listen = bool(re.search(r":22\b", sh(["ss", "-ltn"], show=False)[1]))
    return t.rec(tid, ok and ok_listen, "management stays reachable: sshd listens on 22 and the dmz table accepts ssh from the WAN")


def net_intact(t, tid):
    f = wan_facts()
    return t.rec(tid, bool(f), f"{WAN} keeps its address and the default route ({f and f['address']} via {f and f['gateway']})")


def socket_answers():
    import socket
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.settimeout(2)
    try:
        c.connect(SOCKET)
        return True
    except OSError:
        return False
    finally:
        c.close()


def apply_via_daemon(t, tid, window, args=(), settle=60):
    """dmzctl apply on the daemon's rollback window. Refuses to run in-process: the socket must answer first. Returns (rc, output)."""
    if not (active("dmzd.service") and os.path.exists(SOCKET)):
        t.rec(tid, False, "the daemon is not running: an apply would run in-process without a rollback; refused")
        return 99, ""
    wait_for(socket_answers, 30, 1)      # a socket file that nobody listens on yet sends dmzctl down the in-process path (run 1193)
    rc, out = sh(["dmzctl", "apply", "--window", str(window), *args], timeout=600)
    end = time.time() + settle
    while rc and "waiting for its confirm" in out and time.time() < end:       # an earlier rollback is still finishing (R-APPLY-56)
        time.sleep(5)
        rc, out = sh(["dmzctl", "apply", "--window", str(window), *args], timeout=600)
    via = "through the daemon" in out
    t.rec(tid, rc == 0 and via, f"dmzctl apply --window {window} went through the daemon (rc {rc})")
    if rc:
        unit_diagnostics(out)
    return (rc if via else rc or 98), out


def unit_diagnostics(out):
    """Why a unit a handler restarted did not start (runs 1512 to 1518 named only the handler): its status and journal, and the audit lines of the
    last two minutes."""
    units = sorted(set(re.findall(r"systemctl (?:re)?start ([\w@.-]+\.service)", out)))
    if not units:
        return
    names = " ".join(units)
    sh(f"systemctl status --no-pager -l {names} | head -60; journalctl --no-pager -n 50 -o short-monotonic " + " ".join(f"-u {u}" for u in units))
    if selinux_enabled():
        sh("ausearch -m AVC,USER_AVC,SELINUX_ERR -ts recent -i 2>/dev/null | tail -30")


def wait_for(pred, seconds, step=5):
    end = time.time() + seconds
    while time.time() < end:
        if pred():
            return True
        time.sleep(step)
    return pred()


def start_daemon(t):
    sh("systemctl enable --now dmzd.service")
    ok = wait_for(lambda: active("dmzd.service") and os.path.exists(SOCKET), 30, 2)
    return t.rec("daemon", ok, "dmzd.service is active and its socket answers")


# ------------------------------------------------------------------ phases
def phase_probe(a):
    t = T("FD.PROBE")
    f = safety(t)
    for tool in ("go", "git", "nft", "chronyc", "dnf", "kea-dhcp4", "dnsdist", "bird", "chronyd"):
        print(f"tool {tool}: {shutil.which(tool)}", flush=True)
    sh("cat /etc/os-release | head -4; ip -br a; ip r; networkctl --no-pager; nft list tables; systemctl is-active NetworkManager firewalld systemd-networkd systemd-resolved chronyd")
    sh(f"cat {WAN_FILE}; ls -l /etc/resolv.conf; getenforce || true")
    return t.summary() or (0 if f else 1)


def prepare(t, a, window_note="", clean=False):
    """Safety, (for the proof) the pre-dmzd baseline, backup, build, install, config, daemon. Returns the facts or None."""
    f = safety(t)
    if not f or (clean and not clean_slate(t)):
        return None
    backup_state()
    bindir, ver = build(a.src)
    if not t.rec("build", bool(bindir), f"dmzd and dmzctl built from the checked-out commit: {ver}"):
        return None
    install(a.src, bindir)
    if not selinux_module(t, a.src):
        return None
    rc, out = sh(["dmzctl", "--version"], show=True)
    t.rec("installed", rc == 0 and ver.split("+")[0] in out, f"/usr/bin/dmzctl runs and reports {ver}")
    if f["observed_prefix"] == 32:
        print("note: the WAN address has a /32 prefix; the document says so (wan_prefix input overrides)", flush=True)
    write_config(build_config(wan_facts(a.wan_prefix or None)))
    sh("dmzctl journal on")
    rc, out = sh(["dmzctl", "validate"])
    if not t.rec("validate", rc == 0, f"dmzctl validate accepts the stage 1 document ({CONFIG})"):
        return None
    if not start_daemon(t):
        return None
    selinux_domain(t)
    return f


def leftovers():
    """What a previous stage left that the proof's first-apply checks would read as dmzd's doing: the table, dmz network files, an address on the LAN."""
    out = []
    if nft_dmz()[0] == 0:
        out.append("table inet dmz")
    out += [n for n in sorted(os.listdir(NETD)) if "-dmz-" in n]
    if sh(["ip", "-4", "-o", "addr", "show", "dev", LAN], show=False)[1].strip():
        out.append(f"an address on {LAN}")
    if read("/etc/nftables.conf").startswith("#!/usr/bin/nft -f\n# dmzd"):
        out.append("dmzd's /etc/nftables.conf")
    ns = sh(["ip", "netns", "list"], show=False)[1].split()
    if ns:
        out.append(f"network namespace {ns[0]}")       # dmz-vpn's (the pair's IPsec tunnel)
    return out


def clean_slate(t):
    """The proof needs the node as `probe` sees it before any dmzd apply (run 1275: stage2 of an earlier series had left its files, so the "first"
    apply was not a first one and its rollback rightly put that state back). The dead-man's own script restores that state; run it once, now."""
    left = leftovers()
    if not left:
        t.rec("clean", True, "the node is at its pre-dmzd baseline (no table inet dmz, no dmz network file, no LAN address)")
        return True
    print(f"leftovers of an earlier stage: {left}; running the dead-man script once to restore the baseline", flush=True)
    backup_state()
    os.makedirs(os.path.dirname(DEADMAN_SH), exist_ok=True)
    open(DEADMAN_SH, "w").write(deadman_script())
    os.chmod(DEADMAN_SH, 0o755)
    sh([DEADMAN_SH], timeout=180)
    time.sleep(5)
    after = leftovers()
    return t.rec("clean", not after, f"an earlier stage's state removed before the proof ({', '.join(left)}){'; still there: ' + ', '.join(after) if after else ''}")


def phase_proof(a):
    t = T("FD.PROOF")
    f = prepare(t, a, clean=True)
    if not f:
        return t.summary() or 1
    rc, out = sh(["dmzctl", "host", "check"])
    rows = host_check_rows(out)
    t.rec("hostcheck", rc in (0, 1) and any(s == "ok" and "operating system" in r for s, r in rows),
          f"dmzctl host check recognises the platform ({sum(1 for s, _ in rows if s == 'FIX')} FIX rows before the apply installs packages)")
    rc, out = sh(["dmzctl", "apply", "--check"])
    t.rec("check", rc == 0, "dmzctl apply --check plans without changing anything")
    before_files = sorted(os.listdir(NETD))
    arm(25)
    t.rec("armed", armed(), "the external dead-man is armed (25 min)")

    # A: dmzd's own rollback. An apply on a 1 minute window that nobody confirms.
    rc, out = apply_via_daemon(t, "A.apply", 1)
    if rc != 0:
        return finish_failed(t, "A: the apply did not run through the daemon; the dead-man stays armed")
    t.rec("A.applied", nft_dmz()[0] == 0, "the apply is in effect: table inet dmz is loaded")
    net_intact(t, "A.net")
    # the window is 1 minute; dmzd logs "rolling back" and restores the files (the table check is separate: report-87)
    gone = wait_for(lambda: "rolling back" in sh("journalctl -u dmzd --no-pager -n 20", show=False)[1], 170)
    t.rec("A.rollback", gone, "unconfirmed, dmzd rolled the apply back by itself within its window (log line `rolling back`)")
    # the rollback takes a while after its log line (run 1100: still pending 10 s later): wait until dmzd's own network files are gone, then settle
    wait_for(lambda: not [n for n in os.listdir(NETD) if n.startswith("10-dmz-")], 90, 3)
    time.sleep(8)
    # what the rollback leaves behind is recorded, not fatal: the node stays reachable and the dead-man (B) cleans up (report-87, report-90)
    # the table goes at the very end of the rollback (after the handlers, report-95): wait for it, as for the files
    wait_for(lambda: nft_dmz()[0] != 0, 90, 3)
    t.rec("A.table", nft_dmz()[0] != 0, "...and the ruleset it loaded is gone (report-87: a first apply's table stays loaded)")
    ok = net_intact(t, "A.net2")
    dns_ok = sh(["getent", "hosts", "fedoraproject.org"], show=False)[0] == 0
    if not dns_ok:      # run 1103: names did not resolve after the rollback; say why (resolv.conf, resolved, per-link servers)
        sh("ls -l /etc/resolv.conf; cat /etc/resolv.conf; systemctl is-active systemd-resolved; systemctl is-enabled systemd-resolved; resolvectl dns; ls -l /etc/systemd/resolved.conf.d 2>&1")
    t.rec("A.dns", dns_ok, "name resolution works after dmzd's rollback (report-91)")
    t.rec("A.files", sorted(os.listdir(NETD)) == before_files, f"/etc/systemd/network is as before (report-90): {sorted(os.listdir(NETD))}")
    t.rec("A.addr", not sh(["ip", "-4", "-o", "addr", "show", "dev", LAN], show=False)[1].strip(), f"{LAN} has no address again (report-90)")
    if not (gone and ok):
        return finish_failed(t, "A failed: dmzd did not roll back, or the management path is damaged; the dead-man stays armed and no further apply is made")

    # B: the external dead-man, fired by hand under a live apply.
    rc, out = apply_via_daemon(t, "B.apply", 10)
    if rc != 0:
        return finish_failed(t, "B: the apply did not run through the daemon")
    t.rec("B.applied", nft_dmz()[0] == 0, "second apply in effect (10 min window, not confirmed)")
    rc, out = sh(["systemctl", "start", f"{DEADMAN}.service"], timeout=120)
    t.rec("B.fired", rc == 0, "the dead-man script ran (systemctl start)")
    time.sleep(8)
    t.rec("B.table", nft_dmz()[0] != 0, "the dead-man removed table inet dmz")
    t.rec("B.units", not active("dmzd.service"), "the dead-man stopped dmzd.service")
    t.rec("B.files", not [n for n in os.listdir(NETD) if "-dmz-" in n] and os.path.exists(WAN_FILE), "no dmz-written network file left; the owner's WAN file is there")
    t.rec("B.addr", not sh(["ip", "-4", "-o", "addr", "show", "dev", LAN], show=False)[1].strip(), f"{LAN} has no address after the dead-man")
    ok = net_intact(t, "B.net")
    t.rec("B.networkd", active("systemd-networkd"), "systemd-networkd is still active")
    t.rec("B.resolv", sh(["getent", "hosts", "fedoraproject.org"], show=False)[0] == 0, "name resolution works after the dead-man")
    if ok:
        disarm()
        t.rec("disarmed", not armed(), "the dead-man is disarmed; the node is where `probe` left it, dmzd installed but stopped")
    return t.summary()


def finish_failed(t, why):
    print(f"STOP: {why}", flush=True)
    sh("systemctl status dmzd --no-pager -l | tail -20; journalctl -u dmzd -n 60 --no-pager; ip -br a; ip r; nft list tables")
    return t.summary() or 1


def stage1_checks(t, f):
    rc, out = sh(["dmzctl", "host", "check"])
    rows = host_check_rows(out)
    fix = [r for s, r in rows if s == "FIX"]
    t.rec("hostcheck", rc == 0 and not fix, f"dmzctl host check: every row ok after the apply ({len(rows)} rows, FIX: {fix})")
    rc, rules = nft_dmz()
    t.rec("ruleset", rc == 0 and "chain" in rules, "table inet dmz is loaded")
    t.rec("nft.valid", sh("nft list table inet dmz > /run/fed-dmz.nft && nft -c -f /run/fed-dmz.nft", show=False)[0] == 0, "the loaded ruleset is accepted by nft -c")
    ssh_still_open(t, "ssh")
    net_intact(t, "net")
    for u in ("dmzd.service", "systemd-networkd.service", "nftables.service", "chronyd.service"):
        t.rec("unit." + u.split(".")[0], active(u), f"{u} is active")
    t.rec("unit.enabled", all(sh(["systemctl", "is-enabled", u], show=False)[1].strip() == "enabled" for u in ("dmzd.service", "nftables.service", "chronyd.service")),
          "dmzd, nftables and chronyd are enabled (they come back after a reboot)")
    t.rec("nm.off", sh(["systemctl", "is-active", "NetworkManager", "firewalld"], show=False)[1].count("active") == sh(["systemctl", "is-active", "NetworkManager", "firewalld"], show=False)[1].count("inactive"),
          "NetworkManager and firewalld are not active")
    t.rec("forward", read("/proc/sys/net/ipv4/ip_forward").strip() == "1", "net.ipv4.ip_forward = 1")
    synced = wait_for(lambda: "Leap status     : Normal" in sh(["chronyc", "tracking"], show=False)[1], 180, 10)     # iburst: seconds, but the first boot of chronyd needs a moment
    t.rec("time.sync", synced, "chronyd is synchronised to a source (Leap status Normal)")
    rc, out = sh(["dmzctl", "status"])
    t.rec("status", rc == 0, "dmzctl status runs")
    rc, out = sh(["dmzctl", "doctor", "--no-probe", "--json"])
    defects, mtu = doctor_defects(out)
    t.rec("doctor", not defects, f"dmzctl doctor: no defect besides the live WAN MTU (exit {rc}; defects: {defects})")
    t.rec("mtu", not mtu, f"{WAN} has MTU 1500 as the document says (a link's .link file applies at the next boot or re-add: {mtu or 'ok'})")
    rc, out = sh(["dmzctl", "test"])
    t.rec("test", rc == 0, f"dmzctl test: the box does what the config says (rc {rc})")
    rc, out = converged_watched()
    t.rec("converged", rc == 0, f"dmzctl converged: nothing waits, the plan is empty (rc {rc})")
    if rc != 0:    # runs 1469 and 1492: the daemon's check timed out after 10 s about a minute after the boot; a second try says whether it lasts
        time.sleep(20)
        rc2, _ = converged_watched()
        print(f"converged again after 20 s: rc {rc2}", flush=True)
    rc, out = sh("chronyc tracking | head -8; chronyc sources | head -8")
    t.rec("time.running", active("chronyd.service"), "chronyd runs under the rendered /etc/chrony.conf")
    sh("systemctl --failed --no-pager; journalctl -u dmzd -n 40 --no-pager")
    failed = [l for l in sh("systemctl --failed --no-legend --plain --no-pager", show=False)[1].splitlines() if l.strip() and " masked " not in l]
    t.rec("failed", not failed, f"systemctl --failed lists no unit (a masked NetworkManager-wait-online from the takeover is not counted): {failed}")


def phase_stage1(a):
    t = T("FD.S1")
    f = prepare(t, a)
    if not f:
        return t.summary() or 1
    arm(25)
    rc, out = apply_via_daemon(t, "apply", 5)
    if rc != 0:
        return finish_failed(t, "the apply failed or was refused: dmzd rolls it back (5 min window) and the dead-man (25 min) stays armed")
    net_intact(t, "net.after")
    rc, out = sh(["dmzctl", "confirm"])
    t.rec("confirm", rc == 0, "dmzctl confirm keeps the apply")
    sh("systemctl enable --now chronyd.service nftables.service")
    stage1_checks(t, f)
    if t.n["FAIL"] == 0:
        disarm()
        t.rec("disarmed", not armed(), "dead-man disarmed (every check of stage 1 passed)")
    else:
        print("some checks failed: the dead-man stays armed and will restore the node at its time", flush=True)
    return t.summary()


def phase_reboot(a):
    t = T("FD.RB")
    f = safety(t)
    if not f or not t.rec("daemon", active("dmzd.service"), "dmzd.service is active before the reboot"):
        return t.summary() or 1
    t.rec("nft", nft_dmz()[0] == 0, "table inet dmz is loaded before the reboot")
    arm(30)
    t.rec("armed", armed(), "dead-man armed for 30 min (it survives the reboot)")
    boot_enforcing(a.src)
    os.makedirs(STATE, exist_ok=True)
    open(BOOT_ID, "w").write(read("/proc/sys/kernel/random/boot_id"))
    print("rebooting rig-fed-1a in 10 s", flush=True)
    sh("systemd-run --on-active=10s --unit=fed-stage-reboot systemctl reboot")
    time.sleep(150)         # killed by the reboot; the post job waits for the new boot
    return t.summary()


def converged_watched():
    """dmzctl converged, with what dmzd is running while it waits: the daemon's child processes at 3, 6 and 9 s (what a check that times out
    after 10 s was waiting for; runs 1469, 1492)."""
    p = subprocess.Popen(["dmzctl", "converged"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for _ in range(3):
        try:
            p.wait(timeout=3)
            break
        except subprocess.TimeoutExpired:
            sh("for p in $(pgrep -x dmzd); do ps -o pid,etimes,stat,wchan:20,args --ppid $p; done; ps -eo pid,etimes,args | grep -E '[r]pm |[n]etworkctl|[k]ea-|[n]ft |[c]hronyc|[s]ystemctl' | head")
    out, _ = p.communicate()
    print("$ dmzctl converged  -> rc %d\n    %s" % (p.returncode, out.strip().replace("\n", "\n    ")), flush=True)
    return p.returncode, out


def phase_post(a):
    t = T("FD.POST")
    old = read(BOOT_ID).strip()
    new = read("/proc/sys/kernel/random/boot_id").strip()
    for _ in range(60):
        new = read("/proc/sys/kernel/random/boot_id").strip()
        if new != old:
            break
        time.sleep(5)
    if not t.rec("rebooted", old != "" and new != old, f"the node rebooted (boot id changed; up {read('/proc/uptime').split()[0]} s)"):
        return t.summary() or 1
    time.sleep(40)
    t.rec("timer", armed(), "the dead-man timer survived the reboot (Persistent=true)")
    f = safety(t)
    stage1_checks(t, f or {})
    selinux_domain(t)    # after a boot: systemd started the daemon into dmzd_t, the labels held
    restore_boot_mode(t)
    t.rec("machineid", bool(read("/etc/machine-id").strip()), "machine-id present")
    if t.n["FAIL"] == 0:
        disarm()
        t.rec("disarmed", not armed(), "dead-man disarmed: the node survived the reboot as stage 1 left it")
    return t.summary()


# stage 2 ------------------------------------------------------------------
def block_time(t, f):
    rc, out = sh("chronyc tracking")
    t.rec("TM.tracking", rc == 0 and "Reference ID" in out, "chronyc tracking answers")
    rc, out = sh("chronyc -n sources")
    t.rec("TM.sources", rc == 0 and bool(re.search(r"^\^[*+-?x~]", out, re.M)), "chronyc sources lists sources")
    rc, out = sh("chronyd -p -f /etc/chrony.conf")
    t.rec("TM.validate", rc == 0, "chronyd -p reads the rendered /etc/chrony.conf")
    rc, rules = nft_dmz()
    t.rec("TM.udp123", "dport 123" in rules, "the ruleset accepts UDP 123 from the served LAN")
    t.rec("TM.nowan", not re.search(r'iifname "?%s"?[^\n]*dport 123' % WAN, rules), "...and not from the WAN (R-TIME-6)")


def block_dhcp(t, f):
    rc, out = sh("kea-dhcp4 -t /etc/kea/kea-dhcp4.conf")
    t.rec("DH.validate", rc == 0, "kea-dhcp4 -t accepts the rendered /etc/kea/kea-dhcp4.conf (control socket /var/run/kea)")
    t.rec("DH.active", wait_for(lambda: active("kea-dhcp4.service"), 20, 2), "kea-dhcp4.service is active")
    t.rec("DH.listen", bool(re.search(r":67\b", sh(["ss", "-lun"], show=False)[1])), "udp 67 is listened on")
    rc, out = sh(["dmzctl", "dhcp", "status"])
    t.rec("DH.status", rc == 0, "dmzctl dhcp status reads Kea's control socket")
    t.rec("DH.rule", "dport 67" in nft_dmz()[1] or "dhcp" in nft_dmz()[1], "the ruleset accepts DHCP on the LAN")
    rc, out = sh("rpm -q kea kea-hooks")
    t.rec("DH.pkgs", rc == 0, "kea and kea-hooks were installed by the apply (dnf)")


def block_dns(t, f):
    """R-DNS-31 (Q-FED-3): on Fedora the DNS path is dnsdist forwarding to dns.upstream.servers, with no Knot Resolver in the plan."""
    cf = "/etc/dnsdist/dnsdist.conf"
    t.rec("DN.file", os.path.exists(cf), f"dmzd wrote {cf} (the distribution's path)")
    rc, out = sh(f"dnsdist --check-config -C {cf}")
    t.rec("DN.validate", rc == 0, "dnsdist --check-config accepts the file the apply wrote")
    t.rec("DN.active", wait_for(lambda: active("dnsdist.service"), 20, 2), "dnsdist.service is active")
    conf = read(cf)
    t.rec("DN.forwarders", all(f'address = "{d}:53"' in conf for d in dns_forward_servers(f)) and "5301" not in conf,
          f"dnsdist.conf forwards to {dns_forward_servers(f)} and has no Knot backend")
    t.rec("DN.noknot", not os.path.exists("/etc/knot-resolver/config.yaml") and not active("knot-resolver.service"),
          "no Knot Resolver: no config.yaml, knot-resolver.service not active (R-DNS-31)")
    lan = LAN_CIDR.split("/")[0]
    # a real query through dnsdist to the forwarder; a name outside the box's own data, so only the upstream can answer it
    rc, out = sh(["dig", "+short", "+time=3", "+tries=2", "@" + lan, "fedoraproject.org", "A"], show=False)
    t.rec("DN.answer", rc == 0 and re.search(r"\d+\.\d+\.\d+\.\d+", out) is not None, f"dnsdist answers an A query on {lan} from the forwarder: {out.strip()[:60]!r}")
    rc, out = sh("dnsdist -C /etc/dmz/dns-client.lua -c -e 'showServers()'", show=False)
    t.rec("DN.upstream_up", rc == 0 and " up " in out.replace("\t", " ") + " ", "the console lists the upstream server as up")


def dns_forward_servers(f):
    """The addresses build_config puts in dns.upstream.servers (the node's own DNS servers)."""
    return list(f["dns"][:2]) or ["9.9.9.9"]


def block_routing(t, f):
    cf = "/etc/bird/dmz-bird.conf"
    t.rec("RT.file", os.path.exists(cf), f"dmzd wrote {cf}")
    rc, out = sh(f"bird -p -c {cf}")
    t.rec("RT.validate", rc == 0, "bird -p accepts the rendered configuration")
    t.rec("RT.active", wait_for(lambda: active("bird.service"), 20, 2), "bird.service is active")
    rc, out = sh("birdc show protocols")
    t.rec("RT.birdc", rc == 0 and "BGP" in out, "birdc lists the BGP protocol")
    sh("birdc show protocols all | head -30")     # the session to the absent core stays Active: no peer exists on isonet3


BLOCK_FN = {"time": block_time, "dhcp": block_dhcp, "dns": block_dns, "routing": block_routing}


def phase_stage2(a):
    t = T("FD.S2")
    f = safety(t)
    if not f or not active("dmzd.service") or nft_dmz()[0] != 0:
        t.rec("precond", False, "stage 1 is not in place (dmzd active, table inet dmz loaded): run phase stage1 first")
        return t.summary() or 1
    facts = wan_facts(a.wan_prefix or None)
    on = []
    arm(40)
    for b in [x for x in a.blocks.split(",") if x]:
        if b not in BLOCKS:
            t.rec(b, False, f"unknown block {b}")
            continue
        feats = on + ([b] if b != "time" else [])
        write_config(build_config(facts, feats))
        print(f"=== block {b}: features {feats}", flush=True)
        if b == "time":
            rc, out = 0, ""
        else:
            # no package pre-install: the apply installs the feature's packages (report-89, fixed in 2.0.53: --check no longer stops on a unit that is not installed yet)
            rc, out = sh(["dmzctl", "apply", "--check"])
            if not t.rec(b.upper() + ".plan", rc == 0, f"dmzctl apply --check plans the {b} change on a box without its packages (rc {rc})"):
                write_config(build_config(facts, on))     # the last good document (gateway.yml is gone once an apply split it)
                continue
            rc, out = apply_via_daemon(t, b.upper() + ".apply", 4)
        if rc != 0:
            print(f"block {b}: the apply failed or was refused; dmzd rolls it back on its window; waiting for it", flush=True)
            time.sleep(20)
            write_config(build_config(facts, on))
            net_intact(t, b.upper() + ".net")
            continue
        BLOCK_FN[b](t, facts)
        ssh_still_open(t, b.upper() + ".ssh")
        net_intact(t, b.upper() + ".net")
        if b != "time":
            rc, out = sh(["dmzctl", "confirm"])
            t.rec(b.upper() + ".confirm", rc == 0, "dmzctl confirm")
            on.append(b)
    sh("systemctl --failed --no-pager; dmzctl doctor --no-probe | tail -25")
    if t.n["FAIL"] == 0:
        disarm()
    else:
        print("some checks failed: the dead-man (40 min) stays armed", flush=True)
    return t.summary()


# ------------------------------------------------------------------ SELinux: what the phase was denied (or, permissive, would have been)
AVC_RE = re.compile(r"avc:\s+denied\s+\{\s*([^}]*?)\s*\}\s+for\s+(.*)")
AVC_KEYS = ("comm", "name", "path", "scontext", "tcontext", "tclass", "permissive")


def selinux_type(context):
    """system_u:system_r:bird_t:s0 -> bird_t (the type is the third field)."""
    parts = (context or "").split(":")
    return parts[2] if len(parts) >= 3 else context or "?"


# the programs dmzd runs or whose configuration it writes: a denial of one of them is dmzd's to fix, whatever the domain
DMZD_COMMS = {"dmzd", "dmzctl", "nft", "ip", "ss", "arping", "conntrack", "conntrackd", "keepalived", "kea-dhcp4", "dnsdist", "bird", "birdc",
              "chronyd", "chronyc", "networkctl", "systemd-network", "wg", "ethtool", "sysctl", "dmz-ha-guard", "dmz-vpn", "kea-leaselink",
              "charon", "charon-systemd", "swanctl", "strongswan"}     # the IPsec tunnel of the pair (fed_pair.py feature ipsec, R-IPSEC-5)


def dmzd_related(line):
    """An avc_summary line is dmzd's when a dmzd_* type is either end, or the command is one dmzd runs or configures. networkd's own
    cgroup memory.pressure write and the like are the base system's (they show with any configuration)."""
    m = re.match(r"(\S+) -> (\S+) (\S+) \{ (.*?) \} comm=(\S+)", line)
    if not m:
        return True
    src, tgt, cls, perms, comm = m.groups()
    if src.startswith("dmzd") or tgt.startswith("dmzd"):
        return True
    if comm in ("systemd-network", "systemd-resolve") and tgt == "cgroup_t":
        return False
    return comm in DMZD_COMMS


def avc_summary(raw):
    """ausearch --raw text -> [(count, line)], one line per distinct denial (domain, target type, class, permissions, command, name), most frequent first.
    pid, inode and time are left out: they differ on every repeat of the same denial."""
    seen = {}
    for ln in raw.splitlines():
        m = AVC_RE.search(ln)
        if not m:
            continue
        kv = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', m.group(2)))
        kv = {k: v.strip('"') for k, v in kv.items()}
        perms = " ".join(sorted(m.group(1).split()))
        key = (selinux_type(kv.get("scontext")), selinux_type(kv.get("tcontext")), kv.get("tclass", "?"), perms, kv.get("comm", "?"),
               kv.get("name") or kv.get("path") or "")
        seen[key] = seen.get(key, 0) + 1
    out = [(n, f"{k[0]} -> {k[1]} {k[2]} {{ {k[3]} }} comm={k[4]}" + (f" name={k[5]}" if k[5] else "")) for k, n in seen.items()]
    return sorted(out, key=lambda x: (-x[0], x[1]))


MODULE_TE = os.path.join(os.path.dirname(os.path.dirname(HERE)), "packaging", "selinux", "dmzd.te")


def module_dontaudits(text):
    """The dontaudit rules of the module's .te -> {(source, target, class): {permissions}}. A denial they cover is one the module chose not to
    allow and not to log; `semodule -DB` (DONTAUDIT=off) logs it anyway, so the judge reports it apart (run 1535: keepalived's /etc/iproute2)."""
    out = {}
    for m in re.finditer(r"^\s*dontaudit\s+(\w+)\s+(\w+):(\w+)\s+(\{[^}]*\}|\w+)\s*;", text, re.M):
        tgt = m.group(1) if m.group(2) == "self" else m.group(2)            # `self` is the source type (the denial line names it twice; run 1573)
        out.setdefault((m.group(1), tgt, m.group(3)), set()).update(m.group(4).strip("{} ").split())
    return out


def dontaudited(line, rules):
    """An avc_summary line ("src -> tgt class { perms } comm=...") that the module's dontaudit rules cover in full."""
    m = re.match(r"(\S+) -> (\S+) (\S+) \{ ([^}]*) \}", line)
    return bool(m) and set(m.group(4).split()) <= rules.get((m.group(1), m.group(2), m.group(3)), set())


def selinux_report(phase, since, boot=False):
    """After every phase: the SELinux mode, the contexts dmzd and the daemons it drives run in, and every AVC since the phase started (since the boot for
    `post`). Enforcing: a denial fails the phase. Permissive: the denials are listed and the check is a SKIP (they show what a confined dmzd_t needs, Q-FED-8)."""
    if not shutil.which("getenforce"):
        return 0
    t = T(f"FD.SELINUX.{phase}")
    mode = sh("getenforce", show=False)[1].strip()
    print(f"SELinux mode: {mode}", flush=True)
    if mode == "Disabled":
        t.rec("avc", True, "SELinux is disabled on this node", skip=True)
        return t.summary()
    sh("ps -eZ | grep -E 'dmzd|dmz-|kea|dnsdist|bird|chronyd|keepalived|conntrackd|systemd-networkd|nft|forgejo|act_runner' | grep -v grep")
    # the CI runner builds from source, installs and drives the whole node as root: it must stay unconfined, or enforcing would break the rig, not dmzd
    rc, out = sh("ps -eo label,comm | grep -E 'forgejo-runner|act_runner' | grep -v grep", show=False)
    if out.strip():
        t.rec("runner", "unconfined_service_t" in out or "unconfined_t" in out, f"the CI runner's context (it must be unconfined): {out.strip()[:120]}")
    sh("ls -Z /usr/bin/dmzd /usr/bin/dmzctl /usr/lib/systemd/system/dmzd.service; ls -dZ /etc/dmz /var/lib/dmz /run/dmz /var/log/dmz 2>&1")
    ts = "-ts boot" if boot else f"-ts $(date -d @{int(since)} +%x) $(date -d @{int(since)} +%T)"
    rc, raw = sh(f"ausearch -m AVC,USER_AVC,SELINUX_ERR {ts} --raw", show=False)
    if rc not in (0, 1):   # 1: no matches
        t.rec("avc", False, f"ausearch failed (rc {rc}): {raw.strip()[:160]}", skip=mode != "Enforcing")
        return t.summary()
    allrows = avc_summary(raw)
    try:
        rules = module_dontaudits(read(MODULE_TE))
    except OSError:
        rules = {}
    quiet = [r for r in allrows if dontaudited(r[1], rules)]
    rows = [r for r in allrows if dmzd_related(r[1]) and r not in quiet]
    for n, line in rows:
        print(f"AVC {n}x {line}", flush=True)
    for n, line in quiet:
        print(f"AVC-dontaudit {n}x {line} (the module's dontaudit rule: denied by design, shown because the dontaudit rules are off)", flush=True)
    for n, line in allrows:
        if (n, line) not in rows and (n, line) not in quiet:
            print(f"AVC-other {n}x {line}", flush=True)
    text = (f"{sum(n for n, _ in rows)} denials of dmzd or what it drives, {len(rows)} distinct ({'since the boot' if boot else 'in this phase'}; mode {mode});"
            f" {len(allrows) - len(rows) - len(quiet)} distinct of the base system, not judged (AVC-other); {len(quiet)} the module dontaudits")
    if not rows:
        t.rec("avc", True, text)
    else:
        judged = mode == "Enforcing" and not evidence_round()
        t.rec("avc", False, text + ("; listed above as AVC lines" if judged else "; permissive (the node or, in an evidence round, dmzd_t): listed above, not judged"),
              skip=not judged)
    return t.summary()


PHASES = {"probe": phase_probe, "proof": phase_proof, "stage1": phase_stage1, "reboot": phase_reboot, "post": phase_post, "stage2": phase_stage2}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("phase", choices=sorted(PHASES))
    ap.add_argument("--src", default=os.path.dirname(os.path.dirname(HERE)))
    ap.add_argument("--blocks", default=",".join(BLOCKS))
    ap.add_argument("--wan-prefix", default="")
    a = ap.parse_args(argv)
    if os.geteuid() != 0:
        print("fed_stage: root only", file=sys.stderr)
        return 2
    since = time.time() - 2
    if a.phase in ("post", "reboot", "stage2"):     # these phases load no module; the node runs (or comes back with) the module of the last stage
        enforce_if_ready(a.src)
    try:
        rc = PHASES[a.phase](a)
        return max(rc or 0, selinux_report(a.phase, since, boot=a.phase == "post"))
    finally:
        if a.phase == "post":      # a post phase that stopped early still puts the node's own boot mode back
            restore_boot_mode(None)
        if SELINUX_MODE0 and SELINUX_MODE0[0] == "Permissive":
            sh("setenforce 0")
            print("SELinux: back to Permissive (the node's own mode)", flush=True)


if __name__ == "__main__":
    sys.exit(main())
