#!/usr/bin/env python3
"""Read-only node inventory for the dmz test rig. Stdlib only, run as root by the CI runner.

Collects identity, OS, kernel, virtualisation, NICs (MAC, driver, state, addresses), routes,
DHCP/DNS, installed tools and packages, kernel modules, sysctls, services, listeners, runner
details, and (optionally) an L2 beacon exchange that shows which NICs share a network.

Changes nothing persistent: no addresses, routes, rules or services are touched. The only
write on the host is `ip link set up` on a NIC that was down (restored afterwards) and the
output files. Secrets are never collected (env names matching TOKEN/SECRET/PASS/KEY are dropped).

    collect_node.py [--node NAME] [--out DIR] [--no-active] [--no-l2] [--l2-seconds N]
                    [--l2-align N] [--run-id ID]
Writes DIR/<node>.json and DIR/<node>.log; prints the log (with ::group:: markers) to stdout, then the
whole result as checksummed RIGJSON| lines (see rigjson.py) so it survives in a job log with no
artifact support. Findings carry the preflight test id (A1-A7, docs/ci/TEST-PLAN.md) and the result a
fingerprint of the stable facts, so repeated runs can be compared for drift (report.py --compare).
"""
import argparse
import glob
import hashlib
import json
import logging
import os
import platform
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rigjson  # noqa: E402
import mtucheck  # noqa: E402

ETH_P_BEACON = 0x88B5          # IEEE local experimental ethertype
log = logging.getLogger("rig")
SECRET_RE = re.compile(r"(TOKEN|SECRET|PASS|KEY|CRED)", re.I)

TOOLS = ["ip", "nft", "ethtool", "wg", "conntrack", "tcpdump", "nmap", "ncat", "nc", "dig", "curl",
         "iperf3", "dhcpcd", "dhclient", "arping", "ping", "ss", "bridge", "tc", "birdc", "bird",
         "kea-dhcp4", "kresd", "keepalived", "conntrackd", "ansible", "ansible-playbook", "git",
         "python3", "systemctl", "networkctl", "resolvectl", "timedatectl", "journalctl",
         "pacman", "hping3", "nping", "unshare", "qemu-ga", "forgejo-runner", "act_runner",
         "tshark", "tcpreplay", "chronyc", "socat", "mtr", "traceroute", "jq", "strace", "lsof"]
PACKAGES = ["nftables", "iproute2", "systemd", "ethtool", "wireguard-tools", "conntrack-tools",
            "kea", "knot-resolver", "keepalived", "bird", "python", "python-yaml", "python-scapy",
            "ansible-core", "ansible", "tcpdump", "nmap", "bind", "curl", "iperf3", "dhcpcd",
            "git", "chrony", "linux", "linux-lts", "networkmanager", "netctl", "openssh"]
MODULES = ["wireguard", "nf_conntrack", "nf_nat", "nft_log", "nfnetlink_log", "nft_masq", "veth",
           "bonding", "8021q", "bridge", "br_netfilter", "sit", "tun", "macvlan", "dummy",
           "vrf", "nft_flow_offload", "nf_flow_table"]
SYSCTLS = ["net.ipv4.ip_forward", "net.ipv4.conf.all.rp_filter", "net.ipv6.conf.all.disable_ipv6",
           "net.netfilter.nf_conntrack_max", "net.netfilter.nf_conntrack_acct",
           "kernel.unprivileged_userns_clone", "user.max_user_namespaces", "net.core.default_qdisc"]
UNITS = ["systemd-networkd", "NetworkManager", "dhcpcd", "netctl", "systemd-resolved", "nftables",
         "iptables", "firewalld", "ufw", "sshd", "systemd-timesyncd", "chronyd", "ntpd",
         "kea-dhcp4", "kresd@1", "keepalived", "bird", "conntrackd", "qemu-guest-agent",
         "docker", "docker.socket", "containerd"]


# ------------------------------------------------------------------ helpers ---
def run(cmd, timeout=15):
    """-> (returncode, stdout+stderr stripped). Never raises."""
    try:
        cp = subprocess.run(cmd if isinstance(cmd, list) else cmd, shell=isinstance(cmd, str),
                            capture_output=True, text=True, errors="replace", timeout=timeout)
        out = (cp.stdout or "") + (("\n" + cp.stderr) if cp.stderr.strip() and cp.returncode else "")
        return cp.returncode, out.strip()
    except FileNotFoundError:
        return 127, "not found"
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except Exception as ex:                                    # noqa: BLE001
        return 1, str(ex)


def jrun(cmd, timeout=15):
    rc, out = run(cmd, timeout)
    if rc != 0:
        return None
    try:
        return json.loads(out)
    except ValueError:
        return None


def read(path, default=None):
    try:
        with open(path, errors="replace") as fh:        # lease files hold binary option bytes
            return fh.read().strip()
    except OSError:
        return default


def sysfs(iface, name):
    return read(f"/sys/class/net/{iface}/{name}")


# ----------------------------------------------------------------- sections ---
def in_container():
    """Name of the container runtime if this process runs in one (the rig needs the real host), else None."""
    if os.path.exists("/.dockerenv"):
        return "docker"
    if os.path.exists("/run/.containerenv"):
        return "podman"
    cg = read("/proc/1/cgroup", "") or ""
    for k in ("docker", "containerd", "kubepods", "lxc"):
        if k in cg:
            return k
    return None


def sec_identity(ctx):
    osr = {}
    for line in (read("/etc/os-release", "") or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            osr[k] = v.strip('"')
    mid = read("/etc/machine-id", "")
    return {"node": ctx["node"], "hostname": socket.gethostname(), "fqdn": socket.getfqdn(),
            "machine_id_hash": hashlib.sha256(mid.encode()).hexdigest()[:12] if mid else None,
            "os": osr.get("PRETTY_NAME"), "os_id": osr.get("ID"), "kernel": platform.release(),
            "arch": platform.machine(), "python": platform.python_version(),
            "uptime_s": float((read("/proc/uptime", "0 0") or "0").split()[0]),
            "user": os.environ.get("USER") or str(os.geteuid()), "euid": os.geteuid(),
            "virt": run("systemd-detect-virt")[1], "container": in_container(), "collected_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}


def sec_hardware(ctx):
    cpu = read("/proc/cpuinfo", "") or ""
    model = re.search(r"model name\s*:\s*(.+)", cpu)
    mem = re.search(r"MemTotal:\s+(\d+)", read("/proc/meminfo", "") or "")
    return {"cpus": os.cpu_count(), "cpu_model": model.group(1) if model else None,
            "mem_mb": int(mem.group(1)) // 1024 if mem else None,
            "disk": run("df -hP / /var 2>/dev/null")[1],
            "dmi_product": read("/sys/class/dmi/id/product_name"),
            "dmi_vendor": read("/sys/class/dmi/id/sys_vendor")}


def sec_time(ctx):
    rc, out = run("timedatectl show -p Timezone -p NTPSynchronized -p TimeUSec")
    d = {"timedatectl": out, "epoch": time.time()}
    if shutil.which("chronyc"):                    # the time service (R-TIME-13, tests/rig/TIME): what chronyd is synchronised to, read only
        d["chronyc_tracking"] = run("chronyc -c tracking", timeout=10)[1]
        d["chronyc_sources"] = run("chronyc -n -c sources", timeout=10)[1]
    return d


def sec_runner(ctx):
    env = {k: v for k, v in os.environ.items()
           if re.match(r"(GITHUB_|GITEA_|FORGEJO_|RUNNER_|CI$|ACT_)", k) and not SECRET_RE.search(k)}
    procs = run("ps -eo pid,user,args | grep -Ei 'forgejo-runner|act_runner|actions.runner' | grep -v grep")[1]
    units = run("systemctl list-units --type=service --all --no-legend --plain 2>/dev/null | "
                "grep -Ei 'runner'")[1]
    return {"env": env, "processes": procs, "units": units, "cwd": os.getcwd(),
            "is_root": os.geteuid() == 0}


def sec_nics(ctx):
    links = jrun("ip -j -d link show") or []
    addrs = {a["ifname"]: a for a in (jrun("ip -j addr show") or [])}
    nics = {}
    for lk in links:
        name = lk.get("ifname")
        if name == "lo":
            continue
        info = {
            "mac": lk.get("address"), "state": lk.get("operstate"), "flags": lk.get("flags"),
            "mtu": lk.get("mtu"), "kind": (lk.get("linkinfo") or {}).get("info_kind", "ethernet"),
            "carrier": sysfs(name, "carrier"), "speed": sysfs(name, "speed"),
            "duplex": sysfs(name, "duplex"), "ifindex": lk.get("ifindex"),
            "master": lk.get("master"), "altnames": lk.get("altnames"),
            "num_queues": (lk.get("num_rx_queues"), lk.get("num_tx_queues")),
            "ipv4": [f"{a['local']}/{a['prefixlen']}" for a in addrs.get(name, {}).get("addr_info", [])
                     if a.get("family") == "inet"],
            "ipv6": [f"{a['local']}/{a['prefixlen']}" for a in addrs.get(name, {}).get("addr_info", [])
                     if a.get("family") == "inet6" and a.get("scope") == "global"],
            "pci": os.path.basename(os.path.realpath(f"/sys/class/net/{name}/device"))
            if os.path.exists(f"/sys/class/net/{name}/device") else None,
            "driver": os.path.basename(os.path.realpath(f"/sys/class/net/{name}/device/driver"))
            if os.path.exists(f"/sys/class/net/{name}/device/driver") else None,
        }
        if shutil.which("ethtool") and info["kind"] == "ethernet":
            info["ethtool_channels"] = run(["ethtool", "-l", name])[1][:300]
            feats = run(["ethtool", "-k", name])[1]
            info["offloads"] = {m.group(1): m.group(2) for m in re.finditer(
                r"^(rx-udp-gro-forwarding|generic-receive-offload|tcp-segmentation-offload|"
                r"generic-segmentation-offload|rx-checksumming|tx-checksumming|hw-tc-offload|"
                r"rx-vlan-offload|tx-vlan-offload): (\w+)", feats, re.M)}
        nics[name] = info
    return nics


def sec_routes(ctx):
    return {"routes4": jrun("ip -j -4 route show table all") or [],
            "rules4": jrun("ip -j -4 rule show") or [], "routes6": jrun("ip -j -6 route show") or [],
            "neighbors": jrun("ip -j neigh show") or [],
            "netns": run("ip netns list")[1]}


def sec_dns_dhcp(ctx):
    out = {"resolv_conf": read("/etc/resolv.conf"), "resolvectl": run("resolvectl status --no-pager")[1][:2000]
           if shutil.which("resolvectl") else None}
    nets = {}
    if shutil.which("networkctl"):
        for n in ctx["nic_names"]:
            nets[n] = run(["networkctl", "status", "--no-pager", "-n", "0", n])[1][:1500]
    out["networkctl"] = nets
    # what resolved will really use, for the "internal DNS only" rule (docs/ci/TEST-PLAN.md 1.7)
    rc, dns_out = run("resolvectl dns --no-pager") if shutil.which("resolvectl") else (127, "")
    rc2, fb = run("resolvectl status --no-pager | grep -i 'fallback dns'") if shutil.which("resolvectl") else (127, "")
    out["resolved"] = {"dns": dns_out, "fallback": fb,
                       "dropin": read("/etc/systemd/resolved.conf.d/10-rig-dns.conf"),
                       "servers": sorted(set(re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", dns_out)))}
    leases = {}
    for p in glob.glob("/run/systemd/netif/leases/*") + glob.glob("/var/lib/dhcpcd/*.lease*") + \
            glob.glob("/var/lib/NetworkManager/*.lease"):
        leases[p] = read(p, "")[:1500]
    out["dhcp_leases"] = leases
    # who configures the links where it is not networkd (rig-deb, Q-PKG-9: ifupdown and its DHCP client): the files and each client's unit
    out["ifupdown"] = {p: read(p, "")[:2000] for p in ["/etc/network/interfaces"] + sorted(glob.glob("/etc/network/interfaces.d/*"))
                       if os.path.exists(p)}
    out["dhcp_clients"] = run("ps -eo pid,unit,args | grep -E '[d]hcpcd|[d]hclient|[u]dhcpc'")[1]
    out["netplan"] = sorted(glob.glob("/etc/netplan/*"))
    return out


def sec_services(ctx):
    st = {}
    for u in UNITS:
        rc, out = run(["systemctl", "is-active", u])
        en = run(["systemctl", "is-enabled", u])[1]
        if out != "inactive" or en not in ("", "not-found", "disabled"):
            st[u] = {"active": out, "enabled": en}
    return {"units": st, "failed": run("systemctl --failed --no-legend --plain")[1],
            "listeners": run("ss -H -tulpn")[1]}


def sec_firewall(ctx):
    return {"nft_tables": run("nft list tables")[1], "nft_ruleset_lines":
            len(run("nft list ruleset")[1].splitlines()),
            "iptables": run("iptables-save 2>/dev/null | head -20")[1],
            "dmz_table_present": "inet dmz" in run("nft list tables")[1]}


def sec_software(ctx):
    tools = {t: (shutil.which(t) or None) for t in TOOLS}
    pkgs = {}
    if shutil.which("pacman"):
        for p in PACKAGES:
            rc, out = run(["pacman", "-Q", p])
            pkgs[p] = out.split()[1] if rc == 0 and len(out.split()) > 1 else None
    pymods = {}
    for m in ("yaml", "scapy"):
        pymods[m] = run([sys.executable, "-c", f"import {m}"])[0] == 0
    return {"tools": tools, "packages": pkgs, "python_modules": pymods,
            "dmz_installed": os.path.exists("/usr/lib/dmz") or os.path.exists("/etc/dmz")}


def sec_kernel(ctx):
    loaded = (read("/proc/modules", "") or "")
    mods = {}
    for m in MODULES:
        is_loaded = bool(re.search(rf"^{m}\s", loaded, re.M))
        avail = is_loaded or run(["modinfo", m])[0] == 0
        mods[m] = "loaded" if is_loaded else ("available" if avail else "missing")
    sc = {}
    for k in SYSCTLS:
        v = read("/proc/sys/" + k.replace(".", "/"))
        if v is not None:
            sc[k] = v
    return {"modules": mods, "sysctl": sc, "cmdline": read("/proc/cmdline"),
            "userns": run("unshare -Urn true")[0] == 0}


def sec_ssh(ctx):
    cfg = run("sshd -T 2>/dev/null | grep -Ei '^(permitrootlogin|passwordauthentication|port|pubkeyauthentication) '")[1]
    return {"sshd": cfg, "root_authorized_keys": len((read("/root/.ssh/authorized_keys", "") or "").splitlines())}


def sec_connectivity(ctx):
    nics = ctx["data"].get("nics", {})
    res = {}
    gw = None
    for r in ctx["data"].get("routes", {}).get("routes4", []):
        if r.get("dst") == "default" and r.get("gateway"):
            gw = (r["gateway"], r.get("dev"))
            break
    res["default_gateway"] = gw
    if ctx["active"] and gw:
        res["ping_gateway"] = run(["ping", "-c", "2", "-W", "1", gw[0]])[0] == 0
        res["dns_lookup"] = run("getent hosts archlinux.org")[0] == 0
        rc, out = run("curl -sS -m 6 -o /dev/null -w '%{http_code}' https://archlinux.org")
        res["https_archlinux"] = out if rc == 0 else f"fail rc={rc}"
        res["ping_1.1.1.1"] = run(["ping", "-c", "2", "-W", "2", "1.1.1.1"])[0] == 0
    return res


# --------------------------------------------------------------- L2 beacon ---
def l2_probe(ctx, seconds, align):
    if os.geteuid() != 0:
        return {"skipped": "needs root (AF_PACKET)"}
    nics = ctx["data"]["nics"]
    ifaces = [n for n, i in nics.items() if i["kind"] in ("ethernet", "veth") and i["mac"]]
    raised = []
    for n in ifaces:
        if nics[n]["state"] != "UP" and "UP" not in (nics[n]["flags"] or []):
            run(["ip", "link", "set", "dev", n, "up"])
            raised.append(n)
    socks, heard = {}, {n: {} for n in ifaces}
    try:
        for n in ifaces:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_BEACON))
            s.bind((n, 0))
            s.setblocking(False)
            socks[n] = s
        if align:
            now = time.time()
            wait = align - (now % align)
            log.info("L2: aligning to the next %ds boundary (%.0fs)", align, wait)
            time.sleep(wait)
        end = time.time() + seconds
        log.info("L2: beacons on %s for %ds", ", ".join(ifaces), seconds)
        next_send = 0
        seq = 0
        while time.time() < end:
            if time.time() >= next_send:
                seq += 1
                for n, s in socks.items():
                    mac = bytes.fromhex(nics[n]["mac"].replace(":", ""))
                    body = json.dumps({"run": ctx["run_id"], "node": ctx["node"], "iface": n,
                                       "mac": nics[n]["mac"], "seq": seq}).encode()
                    frame = b"\xff" * 6 + mac + struct.pack("!H", ETH_P_BEACON) + body.ljust(46, b" ")
                    try:
                        s.send(frame)
                    except OSError as ex:
                        heard[n].setdefault("_send_error", str(ex))
                next_send = time.time() + 2
            rl, _, _ = select.select(list(socks.values()), [], [], 0.5)
            for s in rl:
                n = [k for k, v in socks.items() if v is s][0]
                try:
                    data, addr = s.recvfrom(2048)
                except OSError:
                    continue
                if addr[2] == socket.PACKET_OUTGOING or len(data) < 15:
                    continue
                try:
                    msg = json.loads(data[14:].decode(errors="ignore").strip())
                except ValueError:
                    continue
                if msg.get("run") != ctx["run_id"] or msg.get("node") == ctx["node"]:
                    continue
                key = f"{msg['node']}:{msg['iface']}"
                e = heard[n].setdefault(key, {"mac": msg.get("mac"), "count": 0})
                e["count"] += 1
        return {"seconds": seconds, "heard": heard, "raised": raised}
    finally:
        for s in socks.values():
            s.close()
        for n in raised:
            run(["ip", "link", "set", "dev", n, "down"])


# ----------------------------------------------------------------- findings ---
def findings(ctx):
    rig = ctx["rig"].get("nodes", {}).get(ctx["node"])
    out = []

    def add(level, msg, tid=None):
        f = {"level": level, "msg": msg}
        if tid:
            f["id"] = tid
        out.append(f)

    d = ctx["data"]
    box = d.get("identity", {}).get("container")
    if box:
        add("fail", f"runner executes inside a {box} container: the rig needs a host-mode runner "
                    f"(label '{ctx['node']}:host'), or NICs, kernel and firewall are not the node's", "A0")
    if not rig:
        add("warn", f"node '{ctx['node']}' is not in rig.json")
        return out
    nics = d["nics"]
    expected = rig["nics"]
    for n, net in expected.items():
        i = nics.get(n)
        if not i:
            add("fail", f"{n} ({net}) is missing", "A1")
            continue
        if net == "clients" and not i["ipv4"]:
            add("fail", f"{n} (clients) has no IPv4 address (expected DHCP)", "A2")
        planned = ctx["netplan"].get(ctx["node"], {}).get(n)
        if net in ("isonet1", "isonet2", "isomesh") and i["ipv4"] != ([planned] if planned else []):
            add("warn", f"{n} ({net}) has IPv4 {i['ipv4']}; expected {[planned] if planned else 'none'} (network.json)", "A1")
        if net == "clients" and planned and planned not in i["ipv4"]:
            add("warn", f"{n} (clients) has {i['ipv4']}; network.json says {planned}", "A2")
        if i["carrier"] == "0":
            add("fail", f"{n} ({net}) has no carrier", "A1")
        if i["kind"] != "ethernet" and n != "docker0":
            add("warn", f"{n} is {i['kind']}, not a plain NIC", "A1")
    for n, m in mtucheck.over_limit(nics):          # a WARN, never a failure (owner 2026-11-13: 1500 max; fix: rig-network)
        add("warn", f"WARN mtu: {n} has MTU {m}, above {mtucheck.LIMIT}", "A9")
    for n in nics:
        if n not in expected and n != "docker0":      # docker0 has its own finding (A7)
            add("warn", f"unexpected NIC {n} ({nics[n]['mac']})", "A1")
    if rig["role"] == "dut" and d["identity"]["os_id"] != "arch":
        add("fail", f"os is {d['identity']['os']}; the formula supports Arch Linux only", "A5")
    if os.geteuid() != 0:
        add("warn", "not running as root")
    internal = set(ctx["netcfg"].get("dns", []))
    rs = (d.get("dns_dhcp") or {}).get("resolved")
    if internal and rs is not None:
        outside = [x for x in rs["servers"] if x not in internal]
        if outside:
            add("fail", f"DNS servers outside the internal set in use: {outside} (internal: {sorted(internal)})", "A2")
        if re.search(r"fallback dns servers?:\s*\S", rs.get("fallback") or "", re.I):
            add("fail", f"resolved has a public fallback: {rs['fallback'].strip()[:100]}", "A2")
        if not rs.get("dropin"):
            add("fail", "resolved drop-in 10-rig-dns.conf is missing: internal DNS is not enforced", "A2")
    sw = d.get("software", {})
    for t in ("nft", "ip", "ethtool", "tcpdump", "tshark", "nmap", "ncat", "dig", "curl", "iperf3", "hping3",
              "socat", "conntrack", "wg", "python3"):
        if not sw.get("tools", {}).get(t):
            add("warn", f"tool missing: {t}", "A5")
    conn = d.get("connectivity", {})
    if ctx["active"]:
        for k in ("ping_gateway", "dns_lookup", "ping_1.1.1.1"):
            if conn.get(k) is False:
                add("fail", f"connectivity check failed: {k}", "A2")
        if str(conn.get("https_archlinux", "")).startswith("fail"):
            add("warn", f"https check failed: {conn['https_archlinux']}", "A2")
    for m, st in d.get("kernel", {}).get("modules", {}).items():
        if st == "missing" and m in ("wireguard", "nf_conntrack", "nf_nat", "veth"):
            add("fail", f"kernel module missing: {m}", "A5")
    svc = d.get("services", {}).get("units", {})
    # a docker0 NIC and docker's own rules are ignored (owner, 2026-10-29: the new nodes carry docker0, down); so are the docker, docker.socket and containerd services
    for bad in ("NetworkManager", "dhcpcd", "netctl"):
        if svc.get(bad, {}).get("active") == "active":
            add("warn", f"{bad} is active (the role requires systemd-networkd to own the network)", "A7")
    if not d.get("time", {}).get("timedatectl", "").count("NTPSynchronized=yes"):
        add("warn", "clock is not NTP-synchronised", "A6")
    if d.get("firewall", {}).get("dmz_table_present"):
        add("info", "table inet dmz is already loaded")
    if not out:
        add("info", "all expectations met")
    return out


# -------------------------------------------------------------------- main ---
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--node", default=socket.gethostname().split(".")[0])
    ap.add_argument("--out", default="rig-inventory")
    ap.add_argument("--rig", default=os.path.join(HERE, "rig.json"))
    ap.add_argument("--net", default=os.path.join(HERE, "network.json"), help="the addressing plan (a profile's network.json)")
    ap.add_argument("--no-active", action="store_true", help="skip ping/DNS/HTTPS checks")
    ap.add_argument("--no-l2", action="store_true", help="skip the L2 beacon exchange")
    ap.add_argument("--l2-seconds", type=int, default=90)
    ap.add_argument("--l2-align", type=int, default=60, help="start the L2 window on this epoch boundary (s)")
    ap.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID") or os.environ.get("GITEA_RUN_ID")
                    or "manual")
    ap.add_argument("--quiet-json", action="store_true", help="do not print the RIGJSON lines to stdout")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    logfile = os.path.join(args.out, f"{args.node}.log")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-5s %(message)s",
                        handlers=[logging.StreamHandler(sys.stdout), logging.FileHandler(logfile, "w")])
    try:
        rig = json.load(open(args.rig))
    except (OSError, ValueError) as ex:
        log.warning("cannot read %s: %s", args.rig, ex)
        rig = {}
    try:
        netplan = json.load(open(args.net)).get("nodes", {})
    except (OSError, ValueError):
        netplan = {}
    try:
        netcfg = json.load(open(args.net)).get("client_net", {})
    except (OSError, ValueError):
        netcfg = {}
    ctx = {"node": args.node, "active": not args.no_active, "rig": rig, "data": {}, "nic_names": [],
           "run_id": args.run_id, "netplan": netplan, "netcfg": netcfg}
    log.info("rig inventory: node=%s run=%s root=%s", args.node, args.run_id, os.geteuid() == 0)

    for name, fn in [("identity", sec_identity), ("hardware", sec_hardware), ("time", sec_time),
                     ("runner", sec_runner), ("nics", sec_nics), ("routes", sec_routes)]:
        _section(ctx, name, fn)
        if name == "nics":
            ctx["nic_names"] = list(ctx["data"].get("nics", {}))
    for name, fn in [("dns_dhcp", sec_dns_dhcp), ("services", sec_services), ("firewall", sec_firewall),
                     ("software", sec_software), ("kernel", sec_kernel), ("ssh", sec_ssh),
                     ("connectivity", sec_connectivity)]:
        _section(ctx, name, fn)
    if not args.no_l2:
        _section(ctx, "l2", lambda c: l2_probe(c, args.l2_seconds, args.l2_align))
    ctx["data"]["findings"] = findings(ctx)
    for f in ctx["data"]["findings"]:
        getattr(log, {"fail": "error", "warn": "warning"}.get(f["level"], "info"))("FINDING %s: %s",
                                                                                   f["level"], f["msg"])
    ctx["data"]["meta"] = {"format": 1, "run_id": args.run_id, "l2_seconds": 0 if args.no_l2 else args.l2_seconds,
                           "active": ctx["active"]}
    ctx["data"]["fingerprint"] = rigjson.fingerprint(ctx["data"])
    log.info("fingerprint %s", ctx["data"]["fingerprint"]["id"])
    path = os.path.join(args.out, f"{args.node}.json")
    with open(path, "w") as fh:
        json.dump(ctx["data"], fh, indent=2, sort_keys=True)
    if not args.quiet_json:
        lines = rigjson.encode(args.node, ctx["data"])
        print(f"::group::RIGJSON {args.node} ({len(lines)} lines)")
        print("\n".join(lines), flush=True)
        print("::endgroup::")
    log.info("wrote %s and %s", path, logfile)
    return 1 if any(f["level"] == "fail" for f in ctx["data"]["findings"]) else 0


def _section(ctx, name, fn):
    print(f"::group::{name}")
    t0 = time.time()
    try:
        ctx["data"][name] = fn(ctx)
        log.info("%s: ok (%.1fs)", name, time.time() - t0)
        text = json.dumps(ctx["data"][name], indent=1, sort_keys=True, default=str)
        print(text if len(text) < 6000 else text[:6000] + "\n... (truncated in the log; full data in the JSON)")
    except Exception as ex:                                    # noqa: BLE001
        ctx["data"][name] = {"error": f"{type(ex).__name__}: {ex}"}
        log.error("%s: %s", name, ex)
    print("::endgroup::")


if __name__ == "__main__":
    sys.exit(main())
