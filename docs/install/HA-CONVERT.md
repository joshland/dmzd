# Converting a standalone box to an A/B pair

> `gateway.yml` below is the legacy one-file form, read for one more release; `dmzctl migrate split` splits it into `node.yml` and `dmzd.yml` ([TWO-FILES.md](TWO-FILES.md)).

**For the shared-WAN shape with a free NIC for the HA cable, use [HA-ADD.md](HA-ADD.md) instead** (`dmzctl ha add`, one command: NICs matched by the
wire, secrets and pairing done for you, both boxes undo it by themselves if it fails). This page stays the manual path, and the only one for the VIP
shape and an HA VLAN.

**The undo of step 8 renames the NICs back** (report-66, fixed in 2.1.82): when the restore point names the NICs differently from the live configuration, `dmzctl restore` says so and applies with `dmz_rename_links`, in-process and without the daemon's rollback window, as `-e` always does; run it from the console, each link drops briefly.

Requirement: R-CLI-66 ([cli](../spec/cli.md)). The command is `dmzctl ha convert`. It writes **two new files** and never touches the live `gateway.yml`; everything else is
the procedure below, which you run by hand. Background: [HA-SETUP.md](HA-SETUP.md) (what a pair is), [BOOTSTRAP.md](BOOTSTRAP.md) (`bootstrap`, `--join`, pairing),
[shared-wan.md](../spec/shared-wan.md) (the shared shape).

Statements marked *(not run on a rig)* are read from the spec, the rendered goldens or the code; no rig has run this conversion end to end yet.

## Choose the shape

| Shape | The pair has | You need first |
|---|---|---|
| `vip` | one shared WAN address (`ha.vip.wan`, the box's old WAN address) and one shared LAN address (`ha.vip.lan`, the old LAN address) | **three** WAN addresses: one for each node and the shared one. The old address becomes the shared one, so you give two more of the same network (`--primary-wan`, `--secondary-wan`) |
| `shared` | one WAN address by DHCP that the active node holds (R-SW-1) | a WAN on DHCP. A static WAN is refused unless you give `--wan-dhcp`, which **changes how the box gets its WAN address** (the static address and gateway are dropped) |

If the ISP gives you one static address, only `shared` is possible and only if the ISP can hand it out by DHCP. `performance.flowtable: true`, a bird WAN and a
file that has HA already are refused (R-HA-2).

Either way the LAN clients keep their gateway and DNS: the old LAN address becomes the shared LAN address; each node gets an own address next to it (default: the next free host
addresses above it, outside the DHCP range and not used elsewhere in the file).

- **IPv6 on the LAN:** the old IPv6 gateway address (`lan.ipv6.address`, else the prefix's `::1`) becomes the shared `ha.vip.lan6`; each node gets the next free addresses
  of the prefix as its own.
- **Several zones:** every zone after the first keeps its old address as its shared address (`ha.vip.zones.<zone>`) and each node gets an own address the same way. A zone
  after the first with IPv6, and `--ha-vlan` with several zones, are refused (give the HA link its own NIC).
- **BGP:** the peers must add both nodes' own addresses ([FIELD-OPERATIONS.md](../admin/FIELD-OPERATIONS.md) section 4b).

`convert` prints each of these as a `note:` line.

## What you need first

1. The **HA link** on both boxes: a NIC of its own (`--ha-nic MAC`, the MAC on this node) or a VLAN on the LAN NIC (`--ha-vlan ID`; the switch must carry it). Default network
   `192.168.255.0/30`: primary `.1`, secondary `.2` (`--ha-net` to change it).
2. The **backup box**: installed with dmzd, `dmzctl host check` clean, its NICs known (the MACs of its WAN, LAN and HA NIC: `ip -br link`).
3. A way to the **console** of the primary (not only ssh): the change moves the LAN address.
4. Root ssh from the backup to the primary for `bootstrap --join` (see [BOOTSTRAP.md](BOOTSTRAP.md)).
5. A restore point: `dmzctl backup create` (step 6).

On a box that Terraform manages, `convert` still works (it writes new files only), but the change must be carried by Terraform; do not copy the file over the live one by hand.

## The commands, in order

### 1. Generate the two files (on the primary)

    dmzctl ha convert --shape vip --ha-nic aa:bb:cc:dd:ee:03 \
        --primary-wan 203.0.113.3/29 --secondary-wan 203.0.113.4/29 \
        --secondary-wan-mac ... --secondary-lan-mac ... --secondary-ha-mac ...
    # or, for the shared shape:
    dmzctl ha convert --shape shared --ha-nic aa:bb:cc:dd:ee:03 [--witness 10.10.0.5] [--takeback-delay 300] [--wan-dhcp]

It reads `/etc/dmz/gateway.yml` (or `-c FILE`), writes `gateway.primary.yml` and `gateway.secondary.yml` next to it (`--out-dir DIR`; `--force` to overwrite earlier ones),
validates both and prints the same order as this page. Comments of the source are not kept. Other flags: `--secondary-hostname` (default `<hostname>-b`), `--vrid` (10),
`--no-preempt`, `--primary-lan`, `--secondary-lan`. The files name the secret files only (`/etc/dmz/ha/vrrp.secret`, `/etc/dmz/ha/sync.key`); no secret is made or printed here.

Read the two files. The primary's `ha:` block is what `dmzctl setup` and webbs write for the same shape.

### 2. Fill in the backup's MACs

A MAC you did not give is written as `FILL-IN-MAC-OF-<dev>` (the migrator's spelling). Replace each with the real MAC of the backup box's NIC. Until then the secondary file does
**not** validate; `convert` checked everything else with dummy MACs.

### 3. Validate both

    dmzctl validate gateway.primary.yml
    dmzctl validate gateway.secondary.yml --peer gateway.primary.yml

The second also refuses when the shared zone keys of the two differ (Q-HA-11).

### 4. Put the secondary on the backup box

Copy `gateway.secondary.yml` to the backup box as `/etc/dmz/gateway.yml` (root, mode 0644) and run `dmzctl validate` there. Do **not** apply it yet.

### 5. Check that the LAN will stay up

Before the primary changes, read the plan: `dmzctl apply --check` with the primary file installed (step 7) shows every file that changes. Have the console of the primary at hand
and do not run the apply over a link it changes (the LAN address, the WAN address on the `shared` shape with `--wan-dhcp`).

### 6. Back up the primary

    dmzctl backup create

### 7. Install the primary file and make the secrets

On the primary:

    cp /etc/dmz/gateway.yml /etc/dmz/gateway.yml.standalone      # your own copy
    cp gateway.primary.yml /etc/dmz/gateway.yml
    dmzctl validate
    dmzctl bootstrap --dry-run                                   # read the plan first

The apply fills the VRRP secret into keepalived from `ha.auth_pass_file`, so the secret must exist before the apply. `dmzctl bootstrap` creates it (and the sync key) on the
primary if missing, issues the pairing token and never prints a secret ([BOOTSTRAP.md](BOOTSTRAP.md), steps `secrets` and `pairing`). Run `dmzctl bootstrap`. Its `takeover` step is
skipped when the takeover is done already, and `--no-takeover` leaves the network alone; the plan from `--dry-run` says which steps run. Keep the token it prints (30 minutes).
*(not run on a rig: whether `bootstrap` on a box that is taken over already runs the apply itself is not shown in the spec; if it does not, step 8 does it)*

### 8. Apply on the primary, under the rollback window

From the console:

    dmzctl apply --check
    dmzctl apply -e dmz_rename_links=true

The pair file adds NICs (the HA link `ha0`; on the shared shape the WAN becomes `wan0p` with the shared `wan0` on top) and the apply refuses until they
carry those names: `-e dmz_rename_links=true` renames them now (each link drops briefly: the console, not an ssh session over one of them). With
`-e` the apply runs at once, **without the daemon's rollback timer**; if the box is not right afterwards, `dmzctl restore --last-good` puts back the
standalone state of step 6 (local KVM test V13, 2026-11-22: a plain `dmzctl apply` here stops with "These interfaces are not named as configured yet").

### 9. Join the backup

On the backup box, with its file in place (step 4):

    dmzctl bootstrap --join TOKEN

It pulls the secret and the keys from the primary over ssh (host key pinned, nothing secret in the token) and checks both nodes hold identical content. The backup must reach the
primary before its own apply: give its HA NIC an address by hand (`ip addr add 192.168.255.2/30 dev <ha nic>; ip link set <ha nic> up`) or use `--primary ADDR`.
Then apply on the backup the same way (`dmzctl apply`, `dmzctl confirm`).

### 10. Pair the link-local link

Every pair is link-local (R-SW-44): both nodes pin each other's key and the overlay starts after that. What is required: the sync key on both nodes (step 7 and 9) and
`dmzctl ha pair` run on **both** nodes at about the same time, with the six-digit codes equal on both consoles before you answer `y`. `dmzctl bootstrap` runs this itself in its
`linkpair` step; run `dmzctl ha pair` by hand only when that step did not (it needs `dmz-ha-guard` stopped meanwhile, [BOOTSTRAP.md](BOOTSTRAP.md)).

### 11. Check

    dmzctl ha status        # on both: "failover ready"; one node MASTER, the other BACKUP
    dmzctl doctor
    dmzctl converged        # exit 0 only when nothing waits and the VRRP state is MASTER or BACKUP

## Rolling back each step

| After | Undo with |
|---|---|
| 1 to 4 | nothing changed on any box; delete the generated files |
| 7 (secrets made) | the files stay and are harmless; `/etc/dmz/gateway.yml.standalone` is your own copy, `cp` it back |
| 8 | `dmzctl restore --last-good` (the state before, taken by step 6 and at every confirm), from the console: the NICs are renamed back, without a rollback window (report-66); then check the box. A restore is refused on a Terraform-managed box |
| 9, 10 | on the backup: put its own file back and `dmzctl restore --last-good`; `dmzctl ha pair` again re-pairs (the change is logged in `/var/lib/dmz/ha/pair.log`) |

## If the secondary is not available

You may change the primary first. What happens, from the spec, the goldens and the code:

- **A dead peer does not stop the primary.** The guard's startup table (shared shape, [shared-wan.md](../spec/shared-wan.md)): after a 3 s listen with the peer silent, the primary
  releases and becomes active ("cold start or a dead peer"); with a witness configured and silent it waits 30 s (the secondary 40 s). A lone survivor never stays dark (R-SW-7, R-SW-8).
- **It is alarmed, not refused** (Q-HA-12, R-HA-18): an unreachable peer is recorded with its cause in `/var/lib/dmz/ha-sync.json`, shown by `dmzctl ha status` and `dmzctl doctor`,
  and raises AL-HA-16 (the last sync failed). Nothing is refused because the peer is away.
- **`dmzctl ha status` says `failover     NOT ready`** and lists `the peer is not reachable on <ha link>` (and, on the shared shape, the guard's reason while it is not ready).
- **`dmzctl converged` exits 1 until the VRRP state is known**: with HA configured it needs the state file to say MASTER or BACKUP, and says `HA has no state yet` or
  `HA is not settled` otherwise. A lone primary that keepalived has made MASTER converges, with `HA MASTER`.
- **Static VIP shape:** the primary's rendered keepalived has `state MASTER`, priority 150, the peer as `unicast_peer` and the shared addresses (`ha.vip.wan` and `ha.vip.lan`) under
  `virtual_ipaddress`; `track_file dmz_hold` starts held (`init_file 1`) until `dmz-ha-guard` releases it, and the guard of a VIP pair runs the same state machine (R-HA-33). So the
  shared addresses come up on the primary once the guard releases it, a few seconds after the apply. *(not run on a rig: the time to release with no peer on a VIP pair is not stated in the spec)*
- **Not shown anywhere:** that the secondary's file, applied alone later, joins without a flap. Expect the primary to keep the role (preempt) and the secondary to start as standby.

What to do first, in the order that keeps the LAN up: back up (step 6); from the console, install the primary file and run `dmzctl apply --check`; apply with a 10 minute window;
check from a LAN client that the gateway (the old LAN address, now the shared one) answers and the internet works; only then `dmzctl confirm`. Leave the secondary for later:
do steps 4, 9 and 10 when it is ready. Until then `dmzctl ha status` stays NOT ready; that is the expected state, not a fault.

## Do not

- Do not copy `gateway.primary.yml` over the live file before the secrets exist (`dmzctl secret check`): the apply fills the VRRP secret from the file.
- Do not run the apply over the ssh link whose address changes; use the console and the rollback window.
- Do not `dmzctl confirm` before a client on the LAN has reached the internet through the shared address.
- Do not give the backup a MAC of the primary (`convert` refuses it) or leave a `FILL-IN-MAC-OF-` value in the file.
- Do not put a secret in `gateway.yml`, in the token or on a command line; the files hold paths only.
- Do not edit one node's shared sections (firewall, dns, dhcp, zones) without the other; `dmzctl validate --peer` and `dmzctl doctor` compare them (Q-HA-11).
- Do not use `--wan-dhcp` unless the ISP hands out a DHCP address on that line: the box would lose its WAN.
