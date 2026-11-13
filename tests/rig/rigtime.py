#!/usr/bin/env python3
"""The rig's time: the coordinators are the time sources (docs/spec/time.md R-TIME-15, Q-TIME-1, tests/rig/TIME). Stdlib only.

The rig has no guaranteed internet on its nodes, so no rig node syncs from the pool. Every schema 2 document the suites build lists the coordinator(s) as
`time.servers` (rigcfg.time_servers), and the coordinators run chrony as a plain source of the rig:

    setup()       on a coordinator (cliw of rig-1, clic of rig-2, sa-isp of rig-sa), from `suite.py coord-start`: install chrony when missing, write
                  /etc/chrony.conf (the host's own upstream lines kept, so its clock still comes from its own sync; then `local stratum 8`, `allow` for
                  the rig networks, `makestep 1 3`) and (re)start chronyd. Idempotent: the host's original file and unit state are saved once.
    teardown()    from `suite.py coord-stop`: the original file back, chronyd as it was (stopped if it was not running, systemd-timesyncd started again
                  if it was running before).

The pure helpers (parse_tracking, parse_sources, ntp_request/ntp_reply, sntp_query) are what the TM blocks of tests/rig/suite_tm.py judge with.

    python3 tests/rig/rigtime.py setup|teardown|status
"""
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import time

STATE = "/var/lib/dmz-rig"
CONF = "/etc/chrony.conf"
SAVED = f"{STATE}/chrony.conf.orig"          # the host's own file, kept once
PREV = f"{STATE}/chrony-prev.json"           # what the host ran before the rig touched it
# The networks the coordinators serve: the rig's client nets (10.77.5.0/24, 10.77.9.0/24), the fake ISP's CGNAT range (100.64.0.0/10, phase W: the shared-WAN
# pair may reach sa-isp from its wan0 address), the lab ranges. The rig hosts are dedicated to dmzd (CLAUDE.md), nothing else reaches them.
ALLOW = ["10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16"]
LOCAL_STRATUM = 8
LOCAL_REFID = "7F7F0101"                      # chrony's reference id while it serves its own clock (`local`, R-TIME-13)
# the host's lines worth keeping: its own upstream and its own paths (so "the clock itself comes from the host's own sync")
KEEP = ("server", "pool", "peer", "refclock", "sourcedir", "driftfile", "ntsdumpdir", "rtcsync", "leapsectz", "keyfile")


def _run(cmd, timeout=60):
    """-> (rc, output); never raises."""
    try:
        cp = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {timeout}s: {cmd}"
    except FileNotFoundError as ex:
        return 127, str(ex)
    return cp.returncode, ((cp.stdout or "") + (cp.stderr or "")).strip()


# ------------------------------------------------------------------ the coordinator's chrony.conf
def render_conf(orig_text=""):
    """The coordinator's chrony.conf from the host's own file (text, or ""): the host's upstream and path lines are kept, its own `allow`, `deny`, `port`, `local`,
    `makestep` and bind lines are dropped, and the rig's serving lines follow. With no upstream at all the node serves its own clock (`local stratum 8`)."""
    kept = []
    for ln in (orig_text or "").splitlines():
        word = ln.split("#", 1)[0].split(None, 1)
        if word and word[0].lower() in KEEP:
            kept.append(ln.rstrip())
    out = ["# Written by tests/rig/rigtime.py (Q-TIME-1, R-TIME-15): the rig's time source. The host's own upstream lines are kept (its clock still comes",
           "# from its own sync); `local stratum` is the fallback that makes the node serve its own clock when it has none."]
    out += kept
    out += [f"local stratum {LOCAL_STRATUM}", "makestep 1 3"]
    out += [f"allow {n}" for n in ALLOW]
    return "\n".join(out) + "\n"


def setup(run=_run, conf=CONF, saved=SAVED, prev=PREV, state=STATE):
    """-> (ok, detail). Install chrony when missing, keep the host's original file and unit state once, write the rig's file, restart chronyd."""
    os.makedirs(state, exist_ok=True)
    notes = []
    if run("command -v chronyd")[0] != 0 and not os.path.exists("/usr/bin/chronyd") and not os.path.exists("/usr/sbin/chronyd"):
        rc, out = run("pacman -S --needed --noconfirm chrony", timeout=400)
        if rc:
            return False, f"chrony is not installed and pacman failed: {out[-200:]}"
        notes.append("chrony installed")
    if not os.path.exists(prev):
        before = {"active": run("systemctl is-active chronyd.service")[1] == "active",
                  "enabled": run("systemctl is-enabled chronyd.service")[1] == "enabled",
                  "timesyncd": run("systemctl is-active systemd-timesyncd.service")[1] == "active",
                  "had_conf": os.path.exists(conf)}
        with open(prev, "w") as fh:
            json.dump(before, fh)
    if not os.path.exists(saved):
        if os.path.exists(conf):
            shutil.copyfile(conf, saved)
        else:
            open(saved, "w").close()
    with open(saved) as fh:
        text = render_conf(fh.read())
    with open(conf, "w") as fh:
        fh.write(text)
    rc, out = run("systemctl restart chronyd.service", timeout=60)
    if rc:
        return False, f"chronyd did not start: {out[-200:]}"
    for _ in range(10):
        if run(["chronyc", "-c", "tracking"])[0] == 0:
            return True, "; ".join(notes + [f"chronyd serves the rig (local stratum {LOCAL_STRATUM}, allow {', '.join(ALLOW)})"])
        time.sleep(1)
    return False, "chronyd is up but chronyc cannot talk to it"


def teardown(run=_run, conf=CONF, saved=SAVED, prev=PREV, state=STATE):
    """-> (ok, detail). The host's own file back and chronyd and systemd-timesyncd as they were; nothing to do when setup never ran."""
    if not os.path.exists(prev):
        return True, "no rig chrony state: nothing to undo"
    with open(prev) as fh:
        before = json.load(fh)
    if os.path.exists(saved):
        if before.get("had_conf", True):
            shutil.copyfile(saved, conf)
        else:
            try:
                os.remove(conf)
            except OSError:
                pass
    if before.get("active"):
        run("systemctl restart chronyd.service")
    else:
        run("systemctl stop chronyd.service")
        if before.get("timesyncd"):
            run("systemctl start systemd-timesyncd.service")
    if not before.get("enabled"):
        run("systemctl disable chronyd.service")
    for p in (prev, saved):
        try:
            os.remove(p)
        except OSError:
            pass
    return True, "the host's own chrony state is back"


# ------------------------------------------------------------------ what chronyc says
def parse_tracking(text):
    """`chronyc -c tracking` -> {refid, name, stratum, offset, leap, synced, local}. Fields: refid, name, stratum, ref time, system time offset (seconds, signed),
    last offset, rms offset, frequency, residual freq, skew, root delay, root dispersion, update interval, leap status. None when the text is not that line."""
    f = (text or "").strip().splitlines()[-1].split(",") if (text or "").strip() else []
    if len(f) < 14:
        return None
    try:
        stratum = int(f[2])
        offset = float(f[4])
    except ValueError:
        return None
    leap = f[13].strip()
    refid = f[0].strip().upper()
    return {"refid": refid, "name": f[1].strip(), "stratum": stratum, "offset": offset, "leap": leap,
            "synced": stratum > 0 and leap.lower() != "not synchronised", "local": refid == LOCAL_REFID}


def parse_sources(text):
    """`chronyc -n -c sources` -> [{mode, state, addr, stratum, reach}]. Fields: mode (^ server, = peer), state (* selected, + combined, - not combined, ? , x, ~),
    name, stratum, poll, reach (the octal register, as digits), last rx, offset, ..."""
    rows = []
    for ln in (text or "").splitlines():
        f = ln.strip().split(",")
        if len(f) < 6 or f[0] not in ("^", "="):
            continue
        try:
            stratum, reach = int(f[3]), int(f[5], 8)
        except ValueError:
            continue
        rows.append({"mode": f[0], "state": f[1], "addr": f[2], "stratum": stratum, "reach": reach})
    return rows


def source_addrs(rows):
    return [r["addr"] for r in rows]


def reachable_to(rows, addrs):
    """The rows of `addrs` that answered at least once recently (reach != 0)."""
    return [r for r in rows if r["addr"] in addrs and r["reach"]]


def refid_of(addr):
    """chrony's 8-hex-digit reference id of an IPv4 source: its address bytes."""
    return socket.inet_aton(addr).hex().upper()


def wait_sync(run=_run, timeout=45, every=2, sleep=time.sleep, clock=time.time):
    """Wait (bounded) until chronyd reports a real synchronisation: not `Not synchronised`, not its own clock (the orphan fallback). A burst is asked for once
    so a chronyd that has only just started does not wait out its back-off. -> (ok, seconds, tracking); (False, 0, None) at once when chronyd does not run."""
    t0 = clock()
    rc, out = run(["chronyc", "-c", "tracking"], timeout=10)
    if rc != 0:
        return False, 0.0, None
    run(["chronyc", "burst", "4/4"], timeout=10)
    while True:
        tr = parse_tracking(out)
        if tr and tr["synced"] and not tr["local"]:
            return True, clock() - t0, tr
        if clock() - t0 >= timeout:
            return False, clock() - t0, tr
        sleep(every)
        rc, out = run(["chronyc", "-c", "tracking"], timeout=10)


# ------------------------------------------------------------------ a tiny SNTP client (no ntpdate on the rig clients)
NTP_EPOCH = 2208988800      # seconds from 1900 to 1970


def ntp_request(now=None):
    """48 bytes: LI 0, VN 4, mode 3 (client), the transmit timestamp set to `now` (so the reply's originate field can be matched)."""
    now = time.time() if now is None else now
    sec = int(now) + NTP_EPOCH
    frac = int((now - int(now)) * (1 << 32))
    return struct.pack("!B", (0 << 6) | (4 << 3) | 3) + b"\0" * 39 + struct.pack("!II", sec, frac)


def ntp_reply(data, received=None):
    """A 48-byte server reply -> {stratum, leap, mode, refid, offset} (offset: the server's transmit time minus `received`, seconds); None when it is not one."""
    if len(data) < 48:
        return None
    li_vn_mode, stratum = data[0], data[1]
    mode = li_vn_mode & 7
    if mode not in (4, 5):
        return None
    sec, frac = struct.unpack("!II", data[40:48])
    server = sec - NTP_EPOCH + frac / float(1 << 32)
    received = time.time() if received is None else received
    refid = data[12:16].hex().upper() if stratum >= 2 else data[12:16].decode("ascii", "replace").strip("\0")
    return {"stratum": stratum, "leap": li_vn_mode >> 6, "mode": mode, "refid": refid, "offset": server - received}


def sntp_query(host, timeout=2.0, tries=3, port=123):
    """One SNTP exchange from this namespace (callers enter the client's namespace with suitelib.in_ns). -> ntp_reply dict, or None when nothing answered."""
    for _ in range(tries):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(ntp_request(), (host, port))
            data, _addr = s.recvfrom(512)
            r = ntp_reply(data)
            if r:
                return r
        except OSError:
            pass
        finally:
            s.close()
    return None


def main(argv):
    if os.geteuid() != 0 and (argv[1:2] or [""])[0] != "status":
        print("rigtime: must run as root", file=sys.stderr)
        return 2
    cmd = (argv[1:2] or ["status"])[0]
    if cmd == "setup":
        ok, detail = setup()
    elif cmd == "teardown":
        ok, detail = teardown()
    elif cmd == "status":
        rc, out = _run(["chronyc", "-c", "tracking"])
        tr = parse_tracking(out)
        ok, detail = rc == 0 and bool(tr), json.dumps(tr) if tr else out
    else:
        print(__doc__)
        return 2
    print(f"{cmd}: {'ok' if ok else 'FAILED'}: {detail}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
