# Contract: the HA state and maintenance files

**Status:** built (R-HA-6, R-HA-9, R-HA-10, R-HA-35). Component spec: [../spec/ha.md](../spec/ha.md).

## 1. Parties and direction

| File | Written by | Read by |
|---|---|---|
| `/run/dmz/ha.state` | keepalived's notify script `/usr/lib/dmz/ha/notify.sh <STATE>` (once per VRRP transition) | `dmzctl ha status`, `dmzctl status`, `bird-gate.sh`, conntrackd's start-time role step `/usr/lib/dmz/ha/conntrackd-role.sh` (R-HA-35: MASTER and BACKUP act, every other content or none does nothing), the lease-names daemon ([dns-names](../spec/dns-names.md): a change is a VRRP transition and forces a full reconcile) |
| `/run/dmz/ha.maint` | `dmzctl ha maintenance on\|off`, `dmzctl ha failover`; created with `0` at install | keepalived, as a `track_file` (`dmz_maint`) |

Both are on tmpfs (`/run`): a reboot clears them. The shared-WAN guard's own files (`/run/dmz/ha.guard`, `ha.pivot`, ...) are part of the shared-WAN area: [../spec/shared-wan.md](../spec/shared-wan.md) and the contract [ha-guard](ha-guard.md).

## 2. Transport and authority

Plain files in `/run/dmz`, root-owned; a reader needs only read access. The notify script runs as root (keepalived's `script_user root`).

## 3. Messages

- `ha.state`: one line, `MASTER`, `BACKUP`, `FAULT` or `STOP`, then a newline. In split-ha ([split-ha.md](../spec/split-ha.md) R-SPLIT-4) it is the **aggregate** over the node's slices: `MASTER` while the node carries any slice, `FAULT` when it carries none and a slice is in `FAULT`, else `BACKUP`; every reader above keeps its meaning.
- `ha.slice.<name>` (split-ha only): one line, the state of that slice's VRRP instance on this node (`MASTER`, `BACKUP`, `FAULT` or `STOP`). Written by the notify script (`notify.sh <slice> <STATE>`) with the same temp-file-and-rename, read by `dmzctl ha status`. The role history (`ha.history`) has a `slice` field on every line of a split-ha node.
- `ha.maint`: one integer. `0` is normal; any other integer is maintenance (keepalived's weight applies: -80 with static VIPs, 0 with a shared WAN, where the hold file does the work).
- The notify script's order (R-HA-9): write the state file (atomically), log it (`logger -t dmz-ha "VRRP state: <STATE>"`), the shared-WAN pivot, conntrackd, `ipv6.sh`, `bird-gate.sh`, `exit 0`.

## 4. Semantics

- **Atomic:** the state file is written to `ha.state.<pid>` and renamed, so a reader sees the old or the new content, never half.
- **Last state only:** there is no history and no timestamp; keepalived runs the script on a transition only. For this reason the role runs `ipv6.sh` once more after every apply with the state in the file (R-HA-11).
- **Missing file:** no transition since boot. `dmzctl ha status` then infers the state from whether the VIPs are on the node and says so; `bird-gate.sh` treats it as BACKUP.
- **Maintenance:** `dmzctl ha failover` writes `1` on a MASTER and waits up to `--wait` seconds for the state to leave MASTER; maintenance stays on afterwards until `maintenance off`. A node left in maintenance is in FAULT and does not take the addresses back.

## 5. Failure behaviour

A failing step of the notify script is logged and does not stop it (`exit 0`), so the state file is already right when a later step fails. A reader that sees an unexpected or empty content treats the state as unknown, not as BACKUP, except `bird-gate.sh`.

## 6. Versioning

A new state would be a new word in the file; readers that match exact words ignore it. The file names are fixed by the golden `notify.sh` and `keepalived.conf` (byte for byte).

## 7. Tests

TestHA_RHA7_Dropin, TestHA_RHA9_QHA6_SiteGate, TestHA_RHA11_Ipv6ScriptFollowsVrrpState, TestHA_RHA35_RoleStepFollowsTheState; goldens `gateway-ha-vpn`, `gateway-bird-ha` (`notify.sh`); rig B (L.state, R1, R2), the names daemon's N4.
