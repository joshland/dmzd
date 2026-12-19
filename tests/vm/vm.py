#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Local KVM test bed for the takeover (no rig, no root): qemu from ~/.local/qemu, an Arch cloud image, two NICs (tests/vm/README.md).

    vm.py start NAME [--base IMG] [--fresh]   boot NAME.qcow2 (an overlay of IMG; --fresh recreates it)
    vm.py exec NAME [--timeout S] -- CMD...   run a command in the guest through the guest agent (works without guest network)
    vm.py sh NAME [--timeout S] 'SCRIPT'      the same, through /bin/sh -c
    vm.py put NAME LOCAL REMOTE               copy a file into the guest through the guest agent
    vm.py stop NAME                           power off
NIC 1 (WAN): qemu user net 10.0.2.0/24, gateway 10.0.2.2 (the host). NIC 2 (LAN): a socket hub, nothing else on it unless a second VM joins.
The serial console is logged to NAME.console.
"""
import base64
import json
import os
import socket
import subprocess
import sys
import time

HERE = os.environ.get("DMZVM_DIR") or os.path.expanduser("~/.local/dmzvm")  # images, sockets, consoles: never in the repository
Q = os.path.expanduser("~/.local/qemu")
ENV = dict(os.environ, LD_LIBRARY_PATH=Q + "/usr/lib")


def p(name, ext):
    return os.path.join(HERE, f"{name}.{ext}")


def start(name, base, fresh, http_port=8765, mem="2048", idx=1, hostfwd=(), lans=(12345,), wan=True, host_mtu=0, uplink=False):
    img = p(name, "qcow2")
    if fresh and os.path.exists(img):
        os.remove(img)
    if not os.path.exists(img):
        subprocess.run([Q + "/usr/bin/qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", os.path.abspath(base), img, "12G"], env=ENV, check=True)
    for ext in ("qga", "qmp"):
        try:
            os.remove(p(name, ext))
        except OSError:
            pass
    cmd = [Q + "/usr/bin/qemu-system-x86_64", "-L", Q + "/usr/share/qemu", "-enable-kvm", "-cpu", "host", "-m", mem, "-smp", "2",
           "-name", name, "-daemonize", "-pidfile", p(name, "pid"), "-display", "none",
           "-drive", f"file={img},if=virtio,format=qcow2",
           *nics(idx, hostfwd, lans, wan, host_mtu, uplink),
           "-chardev", f"socket,path={p(name, 'qga')},server=on,wait=off,id=qga0", "-device", "virtio-serial",
           "-device", "virtserialport,chardev=qga0,name=org.qemu.guest_agent.0",
           "-qmp", f"unix:{p(name, 'qmp')},server=on,wait=off",
           "-serial", f"file:{p(name, 'console')}",
           "-smbios", f"type=1,serial=ds=nocloud;s=http://10.0.2.2:{http_port}/"]
    subprocess.run(cmd, env=ENV, check=True)
    print(f"{name}: started (console {p(name, 'console')})")


def nics(idx, hostfwd, lans, wan, host_mtu=0, uplink=False):
    """NIC 1: the WAN, qemu user networking (hostfwd: "tcp:127.0.0.1:HOSTPORT-:GUESTPORT" entries), or with wan=False a hub like the others; then one
    NIC per LAN hub (a multicast socket per port: guests with the same port share a segment). MACs: 52:54:00:aa:00:IDX for the first NIC, then bb, cc...
    uplink=True adds a last NIC on a second user network (10.0.3.0/24, MAC 52:54:00:ff:00:IDX), a second provider for multi-WAN (R-MWAN-9). The netdev
    ids are wan and wan1: qmp(name, "set_link", name="wan1", up=False) takes the NIC's carrier away."""
    out = []
    off = int(os.environ.get("DMZVM_HUB_OFFSET", "0"))  # every hub's port moves by this: away from the guests another session left on the default ones
    if wan:
        fwd = "".join(",hostfwd=" + h for h in hostfwd)
        mtu = f",host_mtu={host_mtu}" if host_mtu else ""  # the NIC's default MTU, as a hypervisor with jumbo frames hands it (the rig: 9100)
        out += ["-netdev", "user,id=wan,net=10.0.2.0/24" + fwd, "-device", "virtio-net-pci,netdev=wan,mac=52:54:00:aa:00:%02x" % idx + mtu]
    for i, port in enumerate(lans):
        mac = "52:54:00:%s:00:%02x" % (["aa", "bb", "cc", "dd", "ee"][i + (1 if wan else 0)], idx)
        out += ["-netdev", f"socket,id=lan{i},mcast=230.0.0.1:{port + off},localaddr=127.0.0.1", "-device", f"virtio-net-pci,netdev=lan{i},mac={mac}"]
    if uplink:
        out += ["-netdev", "user,id=wan1,net=10.0.3.0/24", "-device", "virtio-net-pci,netdev=wan1,mac=52:54:00:ff:00:%02x" % idx]
    return out


class QGA:
    def __init__(self, name, timeout=10):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.settimeout(timeout)
        self.s.connect(p(name, "qga"))
        self.f = self.s.makefile("rwb")
        sid = int(time.time() * 1000) % 1000000
        self.f.write(json.dumps({"execute": "guest-sync", "arguments": {"id": sid}}).encode() + b"\n")
        self.f.flush()
        while json.loads(self.f.readline()).get("return") != sid:  # a reply left over from an earlier client is skipped
            pass

    def close(self):
        try:
            self.f.close()
            self.s.close()
        except OSError:
            pass

    def call(self, cmd, **args):
        self.f.write(json.dumps({"execute": cmd, "arguments": args}).encode() + b"\n")
        self.f.flush()
        r = json.loads(self.f.readline())
        if "error" in r:
            raise RuntimeError(r["error"])
        return r["return"]


def wait_agent(name, timeout):
    end = time.time() + timeout
    while time.time() < end:
        try:
            g = QGA(name, 5)
            g.call("guest-ping")
            g.close()
            return True
        except (OSError, ValueError, RuntimeError, socket.timeout):
            time.sleep(3)
    return False


def run(name, argv, timeout=600):
    g = QGA(name)
    pid = g.call("guest-exec", path=argv[0], arg=argv[1:], **{"capture-output": True})["pid"]
    end = time.time() + timeout
    while True:
        try:
            st = g.call("guest-exec-status", pid=pid)
        except (OSError, ValueError):
            g.close()
            time.sleep(2)
            g = QGA(name)
            st = {"exited": False}
        if st.get("exited"):
            out = base64.b64decode(st.get("out-data", "")).decode(errors="replace")
            err = base64.b64decode(st.get("err-data", "")).decode(errors="replace")
            g.close()
            return st.get("exitcode", -1), out, err
        if time.time() > end:
            return 124, "", f"timeout after {timeout}s"
        time.sleep(1)


def cat(name, remote, tail=16384):
    """A guest file's last `tail` bytes through the guest agent's own file calls: no process is started in the guest, so a file on tmpfs can
    be read while the guest's disk hangs and its page cache is cold (tests/vm V27)."""
    g = QGA(name, 20)
    try:
        h = g.call("guest-file-open", path=remote, mode="r")
    except RuntimeError as e:
        g.close()
        return f"<{e}>"
    out = b""
    while True:
        r = g.call("guest-file-read", handle=h, count=65536)
        out += base64.b64decode(r.get("buf-b64", ""))
        if r.get("eof") or not r.get("count"):
            break
    g.call("guest-file-close", handle=h)
    g.close()
    return out[-tail:].decode(errors="replace")


def read_at(name, remote, offset, count):
    """count bytes of a guest file from offset (a process's memory in /proc/PID/mem): the guest agent's file calls only."""
    g = QGA(name, 20)
    try:
        h = g.call("guest-file-open", path=remote, mode="r")
        g.call("guest-file-seek", handle=h, offset=offset, whence=0)
        r = g.call("guest-file-read", handle=h, count=count)
        g.call("guest-file-close", handle=h)
        return base64.b64decode(r.get("buf-b64", ""))
    except RuntimeError as e:
        return f"<{e}>".encode()
    finally:
        g.close()


def put(name, local, remote):
    g = QGA(name, 60)
    h = g.call("guest-file-open", path=remote, mode="wb")
    with open(local, "rb") as fh:
        while chunk := fh.read(1 << 20):
            g.call("guest-file-write", handle=h, **{"buf-b64": base64.b64encode(chunk).decode()})
    g.call("guest-file-close", handle=h)
    g.close()


def qmp(vmname, cmd, **args):
    """One QMP command on a guest's monitor; returns its "return" value (raises on an error reply). Events before the reply are skipped."""
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(p(vmname, "qmp"))
    f = s.makefile("rwb")
    f.readline()
    try:
        for c, a in (("qmp_capabilities", {}), (cmd, args)):
            f.write(json.dumps({"execute": c, "arguments": a}).encode() + b"\n")
            f.flush()
            while True:
                r = json.loads(f.readline())
                if "event" in r:
                    continue
                if "error" in r:
                    raise RuntimeError(f"qmp {c}: {r['error']}")
                break
        return r.get("return")
    finally:
        s.close()


def stop(name):
    try:
        s = socket.socket(socket.AF_UNIX)
        s.connect(p(name, "qmp"))
        f = s.makefile("rwb")
        f.readline()
        for c in ("qmp_capabilities", "quit"):
            f.write(json.dumps({"execute": c}).encode() + b"\n")
            f.flush()
            f.readline()
    except OSError:
        pass


def main(a):
    if len(a) < 3:
        print(__doc__)
        return 2
    op, name, rest = a[1], a[2], a[3:]
    if op == "start":
        base = rest[rest.index("--base") + 1] if "--base" in rest else os.path.join(HERE, "Arch-Linux-x86_64-cloudimg.qcow2")
        port = int(rest[rest.index("--http") + 1]) if "--http" in rest else 8765  # the seed server's port (another setup may hold 8765)
        start(name, base, "--fresh" in rest, http_port=port)
        return 0
    if op == "wait":
        return 0 if wait_agent(name, int(rest[0]) if rest else 600) else 1
    if op in ("exec", "sh"):
        t = 600
        if rest and rest[0] == "--timeout":
            t, rest = int(rest[1]), rest[2:]
        if rest and rest[0] == "--":
            rest = rest[1:]
        argv = ["/bin/sh", "-c", rest[0]] if op == "sh" else rest
        rc, out, err = run(name, argv, t)
        sys.stdout.write(out)
        sys.stderr.write(err)
        return rc
    if op == "put":
        put(name, rest[0], rest[1])
        return 0
    if op == "stop":
        stop(name)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
