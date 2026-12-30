# Local KVM test bed

The takeover-first bring-up (Q-CLI-18, [docs/install/FIELD-RUNBOOK.md](../../docs/install/FIELD-RUNBOOK.md)) on throw-away Arch guests on this machine: no rig, no root,
no ssh. It exists because a takeover changes the network of the box it runs on, and on a rig node a bad one loses the node until someone is at its
console (report-42, rig 1b 2026-11-22). Here the guest is controlled through the qemu guest agent, which keeps working when the guest's network is
gone, and every run starts from a fresh overlay.

| File | What |
|---|---|
| `setup.sh` | once per machine: qemu unpacked from the Arch packages into `~/.local/qemu`, the Arch cloud image (SHA256 checked), and `base.qcow2` built from it with `dmzd-all` from the dmzd-testing registry (the runbook's step 1) |
| `setup-fedora.sh` | optional, after `setup.sh`: the newest Fedora Cloud Base image (SHA256 checked) as `base-fedora.qcow2`, guest agent and ssh installed, SELinux off as on the rig-fedora nodes; used with `vm.py start NAME --base ~/.local/dmzvm/base-fedora.qcow2` or `DMZVM_BASE=base-fedora.qcow2` (the V1 to V22 scenarios are Arch scenarios). The rehearsal of the NetworkManager to networkd move is in [FEDORA-PLAN.md](../../docs/dev/FEDORA-PLAN.md) section 9 |
| `setup-debian.sh` | optional, after `setup.sh`: Debian 13's generic cloud image (SHA512 checked) as `base-debian.qcow2`, guest agent and ssh installed. Its seed server listens on its own port (8767, `DMZVM_DEBIAN_SEED_PORT`): a server left on 8765 hands a guest the Arch seed |
| `tz.py` | R-TIME-17 on Arch, Fedora and Debian (`python3 tests/vm/tz.py [arch] [fedora] [debian]`): the system TZ files from the golden, a reboot, then TZ in systemd's DefaultEnvironment, services, ssh logins, `su -l`, `runuser -l`, `login -f` on a pty and a user's systemd, for UTC0 and America/Los_Angeles; `/etc/localtime` unchanged. About 8 minutes a distro |
| `vm.py` | start, stop, run a command in a guest (`vm.py sh NAME 'SCRIPT'`), copy a file in |
| `flow.py` | the scenarios V1 to V24, S1 (split-ha, R-SPLIT) and S2 (`firewall.publish` on that pair, R-FW-47 to R-FW-49) with the binaries of this checkout; V36 (Debian 13) and V37 (Fedora 45) install the packages of `DMZVM_PKG_DIR` instead (a release run's `pkg-debian/`, `pkg-fedora/`; needs setup-debian.sh, setup-fedora.sh); `TEST <id> PASS/FAIL` lines, exit 1 on a failure |

    tests/vm/setup.sh                 # about 5 minutes the first time
    python3 tests/vm/flow.py          # V1 to V22, about 3 hours
    python3 tests/vm/flow.py --keep V2   # one scenario; the guest stays up: python3 tests/vm/vm.py sh v2 'journalctl -b'

The guest: 2 GB, 2 vCPUs, `eth0` is the WAN (qemu user networking, DHCP 10.0.2.15/24, gateway 10.0.2.2, which is also the host), `eth1` the management
LAN (a socket hub with nothing else on it). The serial console is logged to `$DMZVM_DIR/<name>.console`. Images, sockets and logs live in `$DMZVM_DIR`
(default `~/.local/dmzvm`), never in the repository. Needs an Arch host with `/dev/kvm` usable by the user, `curl`, `bsdtar`, Go and Python 3.

`DMZVM_HUB_OFFSET=1000` moves every hub's port, so a run does not share its LAN with guests that are still up (a second DHCP server on hub 12345
fails V5's lease checks: 2026-12-16, guest `deb6`).

V5 boots a second guest on the LAN hub as a client (DHCP lease, the box as its resolver, NAT to the internet). What it does not cover: real NIC drivers
and link carrier, a browser session against webbs (it is fetched from inside the guest), the rig's runner and
log shipper, HA. The rig and the field unit remain the proof of those; this bed is where a takeover change is tried first.

Found here first (2026-11-22, all fixed in 1.40.78): the boot hang after timesyncd was replaced (systemd-time-wait-sync), a rolled-back box left
forwarding with no firewall and without IPv6, provisioning lost after a reboot, and the console output cut before the confirm.
