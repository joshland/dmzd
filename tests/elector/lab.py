#!/usr/bin/env python3
"""The HA failover lab: keepalived and keepalive-dmzd (tests/elector/labd, the elector core on real sockets) through the same failures, on real packets in
network namespaces, no root (it re-executes itself under `unshare -Urnm`). Stdlib only. docs/dev/ELECTOR-LAB.md.

    lab.py run [--impl keepalived dmzd] [--scenario NAME ...] [--reps 3] [--out DIR] [--profile voice]
    lab.py list

Topology (all in namespaces): a switch `sw` with two bridges, LAN and WAN, MAC learning on; a direct HA link n1 <-> n2.
    lan0 (10.77.0.0/24): n1 .11  n2 .12  cli .50, the VIP 10.77.0.1 is cli's default gateway
    wan0 (10.77.2.0/24): n1 .11  n2 .12  srv .50, the VIP 10.77.2.1 is srv's route back to the LAN;   ha0: n1 10.77.1.1  n2 10.77.1.2  /30
The nodes forward; `srv` runs an irtt server that is always up, `cli` sends a fixed-rate two-way UDP stream to it through whichever node holds the VIPs
(irtt keeps a session on its server, so the server cannot be on the failing node). n1 is the primary (priority 150), n2 the secondary (100). The
failover gap is the longest outage of that stream; a second holder shows in the 30 ms sampler of who holds the LAN VIP.
"""
import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "rig"))
import irttflow as F  # noqa: E402

VIP = "10.77.0.1"        # the LAN gateway, cli's default route
WVIP = "10.77.2.1"       # the WAN-side address srv routes the LAN back through
NS = ["sw", "n1", "n2", "cli", "srv"]
LAN = {"n1": "10.77.0.11", "n2": "10.77.0.12", "cli": "10.77.0.50"}
WAN = {"n1": "10.77.2.11", "n2": "10.77.2.12", "srv": "10.77.2.50"}
HA = {"n1": "10.77.1.1", "n2": "10.77.1.2"}
PRIO = {"n1": 150, "n2": 100}
FAULT_AT = 10.0          # seconds after the probe starts
RUN_FOR = 40             # probe seconds


def sh(cmd, ns=None, check=True, timeout=60, **kw):
    argv = (["ip", "netns", "exec", ns] if ns else []) + (cmd if isinstance(cmd, list) else cmd.split())
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, **kw)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)}: {p.stderr.strip() or p.stdout.strip()}")
    return p


def ip(ns, *a, check=True):
    return sh(["ip", "-n", ns, *a], check=check) if ns else sh(["ip", *a], check=check)


class Lab:
    def __init__(self, impl, scenario, work, profile="voice"):
        self.impl, self.sc, self.work, self.profile = impl, scenario, work, profile
        self.procs = {}          # name -> Popen
        self.logs = {}
        self.samples = []
        self.sampling = False
        self.fault_ns = None

    # ------------------------------------------------------------ network
    def build(self):
        for n in NS:
            ip(None, "netns", "add", n)
        for br in ("br0", "br1"):
            ip("sw", "link", "add", br, "type", "bridge", "stp_state", "0")
            ip("sw", "link", "set", br, "up")
        for br, dev, who, addr in (("br0", "lan0", ("n1", "n2", "cli"), LAN), ("br1", "wan0", ("n1", "n2", "srv"), WAN)):
            for x in who:
                ip(None, "link", "add", f"{x}-{dev}", "type", "veth", "peer", "name", f"sw-{x}-{dev}")
                ip(None, "link", "set", f"{x}-{dev}", "netns", x, "name", dev)
                ip(None, "link", "set", f"sw-{x}-{dev}", "netns", "sw")
                ip("sw", "link", "set", f"sw-{x}-{dev}", "master", br)
                ip("sw", "link", "set", f"sw-{x}-{dev}", "up")
                ip(x, "addr", "add", f"{addr[x]}/24", "dev", dev)
                ip(x, "link", "set", dev, "up")
        for x in NS[1:]:
            ip(x, "link", "set", "lo", "up")
        ip("cli", "route", "add", "default", "via", VIP)
        ip("srv", "route", "add", "10.77.0.0/24", "via", WVIP)
        if self.sc.get("direct_ha"):                  # a cable between the nodes: the carrier of one end follows the other
            ip(None, "link", "add", "n1-ha", "type", "veth", "peer", "name", "n2-ha")
            for x in ("n1", "n2"):
                ip(None, "link", "set", f"{x}-ha", "netns", x, "name", "ha0")
        else:                                         # as on the rig: the HA link is a port on a bridge, the peer's carrier does not follow
            ip("sw", "link", "add", "br2", "type", "bridge", "stp_state", "0")
            ip("sw", "link", "set", "br2", "up")
            for x in ("n1", "n2"):
                ip(None, "link", "add", f"{x}-ha", "type", "veth", "peer", "name", f"sw-{x}-ha")
                ip(None, "link", "set", f"{x}-ha", "netns", x, "name", "ha0")
                ip(None, "link", "set", f"sw-{x}-ha", "netns", "sw")
                ip("sw", "link", "set", f"sw-{x}-ha", "master", "br2")
                ip("sw", "link", "set", f"sw-{x}-ha", "up")
        for x in ("n1", "n2"):
            ip(x, "addr", "add", f"{HA[x]}/30", "dev", "ha0")
            ip(x, "link", "set", "ha0", "up")
            sh("sysctl -qw net.ipv4.ip_forward=1", ns=x)
        time.sleep(2)            # DAD of the link-local addresses

    def teardown(self):
        self.sampling = False
        for p in list(self.procs.values()):
            try:
                os.killpg(p.pid, signal.SIGCONT)
                os.killpg(p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        for p in self.procs.values():
            try:
                p.wait(timeout=5)
            except Exception:  # noqa: BLE001
                pass
        self.procs.clear()
        for n in NS:
            ip(None, "netns", "del", n, check=False)

    # ------------------------------------------------------------ nodes
    def spawn(self, name, argv, ns, logfile):
        fh = open(os.path.join(self.work, logfile), "ab")
        p = subprocess.Popen(["ip", "netns", "exec", ns] + argv, stdout=fh, stderr=subprocess.STDOUT, start_new_session=True)
        self.procs[name] = p
        return p

    def node_dir(self, n):
        d = os.path.join(self.work, n)
        os.makedirs(d, exist_ok=True)
        return d

    def start_node(self, n, preempt=None, grace=None):
        pre = self.sc.get("preempt", False) if preempt is None else preempt
        other = "n2" if n == "n1" else "n1"
        d = self.node_dir(n)
        if self.impl == "dmzd":
            hb = self.sc.get("hb", "ha0")
            argv = [os.path.join(self.work, "labd"), "-id", n, "-peers", other, "-prio", str(PRIO[n]), f"-preempt={'true' if pre else 'false'}",
                    "-vips", f"{VIP}/24@lan0,{WVIP}/24@wan0", "-hb", hb, "-dir", d, "-grace", grace or self.sc.get("grace", "3s")]
            self.spawn(f"elect-{n}", argv, n, f"{n}.elect.log")
        else:
            notify = os.path.join(d, "notify.sh")
            with open(notify, "w") as fh:
                fh.write(f"#!/bin/sh\necho \"$(date +%s%N) {n} state $1\" >> {d}/keepalived.state\n")
            os.chmod(notify, 0o755)
            maint = os.path.join(d, "maint")
            open(maint, "w").write("0\n")
            conf = os.path.join(d, "keepalived.conf")
            with open(conf, "w") as fh:
                fh.write(f"""global_defs {{
  router_id {n}
  vrrp_check_unicast_src
}}
vrrp_track_file maint {{
  file {maint}
  weight -80
  init_file 0
}}
vrrp_instance DMZ {{
  state BACKUP
  interface ha0
  virtual_router_id 51
  priority {PRIO[n]}
  advert_int 1
{'' if pre else '  nopreempt'}
  unicast_src_ip {HA[n]}
  unicast_peer {{ {HA[other]} }}
  authentication {{
    auth_type PASS
    auth_pass labsecret
  }}
  virtual_ipaddress {{
    {VIP}/24 dev lan0
    {WVIP}/24 dev wan0
  }}
  track_interface {{
    lan0
    wan0
  }}
  track_file {{
    maint
  }}
  notify_master "{notify} MASTER"
  notify_backup "{notify} BACKUP"
  notify_fault "{notify} FAULT"
  notify_stop "{notify} STOP"
}}
""")
            argv = ["keepalived", "--vrrp", "--dont-fork", "--log-console", "--log-detail", "-f", conf, "-p", os.path.join(d, "ka.pid"),
                    "-r", os.path.join(d, "vrrp.pid"), "-b", os.path.join(d, "bfd.pid"), "-c", os.path.join(d, "checkers.pid")]
            self.spawn(f"elect-{n}", argv, n, f"{n}.keepalived.log")

    def stop_node(self, n, sig, group=False):
        """Signal the node's HA daemon: the process, or its whole process group (keepalived is a parent and a VRRP child: a kill of the parent alone is a
        graceful stop, the child sees it and removes the VIPs; a crash of the unit, `systemctl kill -s KILL`, takes both)."""
        p = self.procs.get(f"elect-{n}")
        if p and p.poll() is None:
            (os.killpg if group else os.kill)(p.pid, sig)

    def servers(self):
        self.spawn("irtt-srv", [F.binary(), "server", "-b", f"{WAN['srv']}:{F.PORT}"], "srv", "srv.irtt.log")
        time.sleep(1)

    # ------------------------------------------------------------ observation
    def holders(self):
        out = []
        for n in ("n1", "n2"):
            p = ip(n, "-4", "-o", "addr", "show", "dev", "lan0", "up", check=False)     # a node whose LAN link is down answers nobody
            if f" {VIP}/" in p.stdout:
                out.append(n)
        return out

    def sampler(self):
        def run():
            while self.sampling:
                t = time.time_ns()
                self.samples.append((t, tuple(self.holders())))
                time.sleep(0.03)
        self.sampling = True
        threading.Thread(target=run, daemon=True).start()

    def wait_stable(self, want, seconds=3, timeout=60):
        end = time.time() + timeout
        since = None
        while time.time() < end:
            h = self.holders()
            if h == [want]:
                since = since or time.time()
                if time.time() - since >= seconds:
                    return True
            else:
                since = None
            time.sleep(0.25)
        return False

    def events(self):
        """[(ns, node, what)] the implementations' own transition records: keepalived's notify script, labd's log."""
        out = []
        for n in ("n1", "n2"):
            f = os.path.join(self.work, n, "keepalived.state")
            if os.path.exists(f):
                for ln in open(f):
                    p = ln.split()
                    if len(p) >= 4:
                        out.append((int(p[0]), p[1], p[3]))
            f = os.path.join(self.work, f"{n}.elect.log")
            if os.path.exists(f):
                for ln in open(f, errors="replace"):
                    p = ln.split(None, 3)
                    if len(p) >= 3 and p[0].isdigit() and p[2] in ("state", "vip-add", "vip-del"):
                        out.append((int(p[0]), p[1], p[2] + ":" + (p[3].split()[0] if len(p) > 3 and p[2] == "state" else "")))
        return sorted(out)

    # ------------------------------------------------------------ one run
    def run(self):
        sc = self.sc
        self.build()
        try:
            self.servers()
            if sc.get("cold"):
                return self.cold_start()
            self.start_node("n1")
            self.start_node("n2")
            if not self.wait_stable("n1", 3, 90):
                return {"error": f"n1 never became the only holder (holders {self.holders()})"}
            sh(["ping", "-c", "2", "-W", "1", WAN["srv"]], ns="cli", check=False)
            out = os.path.join(self.work, "probe.json")
            probe = subprocess.Popen(["ip", "netns", "exec", "cli"] + F.client_cmd(WAN["srv"], self.profile, RUN_FOR, out), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.sampler()
            t_probe = time.time_ns()
            time.sleep(FAULT_AT)
            self.fault_ns = time.time_ns()
            note = sc["inject"](self) or ""
            sc.get("after", lambda lab: None)(self)
            probe.wait(timeout=RUN_FOR + 30)
            self.sampling = False
            return self.measure(out, t_probe, note)
        finally:
            self.teardown()

    def cold_start(self):
        """Both nodes start together on a fresh segment: how long until a node holds the VIPs (the gap is that time: no gateway until then), and is there
        ever a second holder. No stream: irtt cannot open a session while nothing answers."""
        self.sampler()
        t0 = time.time_ns()
        self.fault_ns = t0
        self.start_node("n1")
        self.start_node("n2")
        time.sleep(40)
        self.sampling = False
        first = next(((t - t0) / 1e6 for t, h in self.samples if h), None)
        dual = 0.0
        prev = None
        for t, h in self.samples:
            if prev is not None and len(prev[1]) >= 2:
                dual += (t - prev[0]) / 1e6
            prev = (t, h)
        if first is None:
            return {"error": "no node ever held the VIPs"}
        return {"gap_ms": first, "outages": [], "loss_pct": 0, "dup": 0, "late": 0, "dual_ms": round(dual), "takeover_ms": first,
                "holders_end": self.holders(), "rtt_p99": None, "note": "cold start: time to the first holder"}

    def measure(self, out, t_probe, note):
        res = F.analyze(F.load(out) or {}, self.profile)
        if "error" in res:
            return {"error": res["error"], "note": note}
        dual_ms = 0.0
        prev = None
        for t, h in self.samples:
            if prev is not None and len(prev[1]) >= 2:
                dual_ms += (t - prev[0]) / 1e6
            prev = (t, h)
        takeover = next(((t - self.fault_ns) / 1e6 for t, h in self.samples if t >= self.fault_ns and "n2" in h), None)   # the node holds the LAN VIP
        # the longest outage after the fault: the gap (before it only a cold start has one)
        gaps = [o for o in res["outages"] if o["start_s"] >= (0 if self.sc.get("cold") else FAULT_AT - 1)]
        return {"gap_ms": max((o["ms"] for o in gaps), default=0.0), "outages": [(o["start_s"], o["ms"]) for o in res["outages"]],
                "loss_pct": res["loss_pct"], "dup": res["dup"], "late": res["late"], "dual_ms": round(dual_ms), "takeover_ms": takeover,
                "holders_end": self.holders(), "rtt_p99": res["rtt_ms"]["p99"], "note": note}


# ====================================================================== scenarios
def kill9(lab):
    lab.stop_node("n1", signal.SIGKILL, group=True)
    return "kill -9 of the master's whole HA unit (its kernel addresses stay: nothing runs to remove them)"


def power_off(lab):
    lab.stop_node("n1", signal.SIGKILL, group=True)
    for d in ("lan0", "wan0", "ha0"):
        ip("n1", "link", "set", d, "down")
    return "the master node dies: daemon, services and links"


def stop(lab):
    lab.stop_node("n1", signal.SIGTERM, group=True)
    return "a clean stop of the master's HA unit"


def freeze(lab):
    lab.stop_node("n1", signal.SIGSTOP, group=True)
    time.sleep(12)
    lab.stop_node("n1", signal.SIGCONT, group=True)
    return "the master's HA daemon frozen for 12 s, then resumed"


def wan_down(lab):
    ip("n1", "link", "set", "wan0", "down")
    time.sleep(8)
    ip("n1", "link", "set", "wan0", "up")
    return "the master's WAN carrier down for 8 s"


def ha_down(lab):
    ip("n1", "link", "set", "ha0", "down")
    time.sleep(15)
    ip("n1", "link", "set", "ha0", "up")
    return "the HA link down for 15 s (both nodes healthy)"


def lan_down(lab):
    ip("n1", "link", "set", "lan0", "down")
    time.sleep(8)
    ip("n1", "link", "set", "lan0", "up")
    return "the master's LAN carrier down for 8 s"


def oneway(lab):
    sh(["nft", "add", "table", "inet", "t"], ns="n2")
    sh(["nft", "add", "chain", "inet", "t", "i", "{ type filter hook input priority 0; }"], ns="n2")
    sh(["nft", "add", "rule", "inet", "t", "i", "iifname", "ha0", "drop"], ns="n2")
    time.sleep(20)
    sh(["nft", "flush", "ruleset"], ns="n2")
    return "the secondary hears nothing from the primary for 20 s (one-way loss on the HA link)"


def loss50(lab):
    for n in ("n1", "n2"):
        sh(["tc", "qdisc", "add", "dev", "ha0", "root", "netem", "loss", "50%"], ns=n)
    time.sleep(20)
    for n in ("n1", "n2"):
        sh(["tc", "qdisc", "del", "dev", "ha0", "root"], ns=n, check=False)
    return "50% loss both ways on the HA link for 20 s"


def maint(lab):
    open(os.path.join(lab.work, "n1", "maint"), "w").write("1\n")
    return "maintenance on the master (preempt on)"


def preempt_return(lab):
    lab.stop_node("n1", signal.SIGTERM, group=True)
    time.sleep(12)
    lab.procs.pop("elect-n1", None)
    lab.start_node("n1", preempt=True, grace="3s")
    return "the primary stops, the secondary takes over, the primary comes back and preempts"


SCENARIOS = {
    "cold-start": {"cold": True, "inject": lambda lab: None, "doc": "both nodes start together"},
    "kill9": {"inject": kill9},
    "power-off": {"inject": power_off},
    "power-off-direct": {"inject": power_off, "direct_ha": True},
    "stop": {"inject": stop},
    "freeze": {"inject": freeze},
    "ha-down": {"inject": ha_down},
    "ha-down-segment": {"inject": ha_down, "hb": "ha0,lan0", "dmzd_only": True},
    "lan-down": {"inject": lan_down},
    "wan-down": {"inject": wan_down},
    "oneway": {"inject": oneway},
    "loss50": {"inject": loss50},
    "maint": {"inject": maint, "preempt": True},
    "preempt-return": {"inject": preempt_return, "preempt": True},
}


def summarize(rows):
    def med(v):
        v = sorted(x for x in v if x is not None)
        return v[len(v) // 2] if v else None
    lines = [f"{'scenario':16} {'impl':11} {'runs':>4} {'gap ms (min/med/max)':>24} {'takeover ms (med)':>18} {'dual ms (med/max)':>18} {'dup':>5} {'holders at end'}"]
    keys = []
    for r in rows:
        k = (r["scenario"], r["impl"])
        if k not in keys:
            keys.append(k)
    for sc, impl in keys:
        rs = [r for r in rows if r["scenario"] == sc and r["impl"] == impl]
        ok = [r for r in rs if "error" not in r]
        if not ok:
            lines.append(f"{sc:16} {impl:11} {len(rs):4} ERROR {rs[0].get('error')}")
            continue
        g = [r["gap_ms"] for r in ok]
        d = [r["dual_ms"] for r in ok]
        t = med([r["takeover_ms"] for r in ok])
        ends = sorted({",".join(r["holders_end"]) or "none" for r in ok})
        lines.append(f"{sc:16} {impl:11} {len(ok):4} {min(g):8.0f}/{med(g):7.0f}/{max(g):7.0f} {('-' if t is None else f'{t:.0f}'):>18} {med(d):8}/{max(d):7} {sum(r['dup'] for r in ok):5} {' '.join(ends)}")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    r = sub.add_parser("run")
    r.add_argument("--impl", nargs="+", default=["keepalived", "dmzd"], choices=["keepalived", "dmzd"])
    r.add_argument("--scenario", nargs="+", default=list(SCENARIOS))
    r.add_argument("--reps", type=int, default=3)
    r.add_argument("--out", default=None)
    r.add_argument("--profile", default="voice", choices=sorted(F.PROFILES))
    args = ap.parse_args()
    if args.cmd == "list":
        for k, v in SCENARIOS.items():
            print(f"{k:16} {(v['inject'].__doc__ or '').strip() or v.get('doc', '')}")
        return 0
    if os.environ.get("LAB_INNER") != "1":
        os.execvpe("unshare", ["unshare", "-Urnm", sys.executable, os.path.realpath(__file__)] + sys.argv[1:], dict(os.environ, LAB_INNER="1"))
    for tool in ("keepalived", "arping", "nft", "tc"):
        if not shutil.which(tool):
            print(f"lab: {tool} is not installed", file=sys.stderr)
            return 77
    if not F.binary():
        print("lab: no irtt binary ($IRTT or PATH)", file=sys.stderr)
        return 77
    out = args.out or tempfile.mkdtemp(prefix="elector-lab-")
    os.makedirs(out, exist_ok=True)
    sh(["mount", "-t", "tmpfs", "t", "/run"])
    sh(["go", "build", "-o", os.path.join(out, "labd"), "./tests/elector/labd"], cwd=ROOT) if not os.path.exists(os.path.join(out, "labd")) else None
    rows = []
    with open(os.path.join(out, "results.jsonl"), "a") as fh:
        for sc in args.scenario:
            for impl in args.impl:
                if impl == "keepalived" and SCENARIOS[sc].get("dmzd_only"):
                    continue
                for i in range(args.reps):
                    work = os.path.join(out, f"{sc}-{impl}-{i}")
                    os.makedirs(work, exist_ok=True)
                    shutil.copy(os.path.join(out, "labd"), os.path.join(work, "labd"))
                    try:
                        res = Lab(impl, SCENARIOS[sc], work, args.profile).run()
                    except Exception as e:  # noqa: BLE001
                        res = {"error": f"{type(e).__name__}: {e}"}
                    res.update(scenario=sc, impl=impl, rep=i)
                    rows.append(res)
                    fh.write(json.dumps(res) + "\n")
                    fh.flush()
                    print(f"{sc:16} {impl:11} #{i} " + (res.get("error") or f"gap {res['gap_ms']:.0f} ms, takeover {res['takeover_ms']}, dual {res['dual_ms']} ms, dup {res['dup']}, end {res['holders_end']}"), flush=True)
    print()
    print(summarize(rows))
    print(f"\nresults: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
