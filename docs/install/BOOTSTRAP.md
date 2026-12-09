# dmzctl bootstrap

For a first field unit (a single box), follow [FIELD-RUNBOOK.md](FIELD-RUNBOOK.md); this page is background.

`dmzctl bootstrap` takes a base-installed Arch box, or both boxes of an HA pair, up to the first apply. It sits on top of `dmzctl host check|adopt|takeover|confirm`
([INSTALL.md](INSTALL.md)) and adds what an HA pair needs before the first apply: the VRRP secret, the shared tunnel keys and the pairing of the two nodes
(decisions [Q-CLI-12](../decision/Q-CLI-12.md) and [Q-CLI-13](../decision/Q-CLI-13.md)).

Three promises:

- **Idempotent.** Every step looks first and says `ok` (already done), `changed`, `would change` (a plan) or `refused`. A second run changes nothing and runs nothing that changes the machine.
- **Repeatable.** A run that stopped half-way continues on the next run. There is no hidden state: only the config, the secret and key files, and the files under `/var/lib/dmz/bootstrap`.
- **Safe.** `--dry-run` writes nothing, the plan is shown and asked about before anything happens, only one run at a time, every write is atomic, every replaced file is copied to `/var/lib/dmz/backup` first, and a secret or key is never replaced unless you ask.

## The steps

| Step | What it checks or does | Refuses when |
|---|---|---|
| `preflight` | the read-only checks of `dmzctl host check` | not Arch, a missing tool (`nft ip wg conntrack ethtool`), netctl active |
| `config` | `node.yml` and `dmzd.yml` exist (a box with only the legacy one-file `gateway.yml` is split first, `dmzctl migrate split`). If not, writes a draft from the running network (`host adopt`) and **stops** so you can review it | never overwrites an existing file |
| `validate` | the config validates; `--role` agrees with it; this node's own HA address is not `ha.peer` | an invalid config, a role mismatch |
| `secrets` | primary: creates the HA secret (and, with a shared WAN, the HA sync key) if missing. Secondary: needs `--join` (below) or a secret already in place | a secret file readable by others or not owned by root, a secret that is not 1 to 8 characters (sync key: at least 32) |
| `takeover` | `dmzctl host takeover` (NetworkManager off, systemd-networkd on, config applied, a dead-man timer) unless a takeover was confirmed on this box (`/var/lib/dmz/takeover-status.json` says `confirmed`; systemd-networkd running without NetworkManager is not enough, report-51) or `--no-takeover` | the takeover fails (it rolls back by itself) |
| `pairing` | HA primary: issues a pairing token | no ed25519 SSH host key |
| `linkpair` | every HA pair is link-local (R-SW-44): runs `dmzctl ha pair` (below) unless the peer is pinned already; skipped, with the reason, when `node.yml` names no `ha.sync_key_file` (Q-HA-26) | the HA link (`ha0`) does not exist (the NICs were not renamed), the code is not confirmed, no peer answers |

The tunnel keys (`/etc/dmz/wg/<tunnel>/`) are made by the first apply on the primary (R-APPLY-35), which the takeover runs. Bootstrap does not make them; it carries them to the
secondary before the secondary's own first apply, so that both nodes hold the same key.

The join (and `dmzctl ha add`) also carries every other common secret the secondary's configuration names: the dynamic DNS credentials, the HE update
password, OSPF keys (R-SEC-47). Per-node secrets stay on their node: the API certificate and key, the admin overlay keys, the HA pair and overlay keys and
`admin.peer.api_token_file`. A secret the primary does not have is named in the output; set it with `dmzctl secret set` on both nodes.

`dmzctl host confirm` stays yours. Bootstrap tells you when it is due and never confirms for you.

## Going back now

Do not wait for the timer. While a takeover waits for its confirm:

    dmzctl bootstrap rollback          # or: dmzctl host rollback

It runs the rollback at once (the network manager comes back, and the addresses and routes the box had before are put back: R-CLI-53, R-CLI-64), cancels the timer and says whether it worked: the script is run to its end first and the default route and static addresses are then checked against the snapshot taken before the takeover; if they are not back it prints `THE NETWORK WAS NOT RESTORED` with the commands to run at the console (R-CLI-52 F2). The takeover step of bootstrap refuses before changing anything when a secret file the apply needs is missing or the new config would cut your ssh session (R-CLI-52 F1).
What bootstrap made (the config, the secrets) stays, so `dmzctl bootstrap` resumes after you fix the cause. With nothing waiting it says so. A takeover you already confirmed is not undone by it: that is what a restore point is for (R-CLI-55, R-CLI-56). dmzd takes one before the takeover and at every confirm:

    dmzctl backup list                 # the points: name, time, reason
    dmzctl restore --last-good         # the newest confirmed state; or: dmzctl restore POINT

A restore shows what changes, asks, takes a `pre-restore` point and applies the point's configuration (`node.yml` and `dmzd.yml`) under the rollback window (`dmzctl confirm` keeps it). Secret files are never in a point: it lists
the ones to supply again (`dmzctl secret check`). On a box Terraform manages a restore is refused; Terraform state is the recovery there. `dmzctl help dr` has the short version.

## One node

    dmzctl bootstrap --dry-run         # the plan; nothing is written
    dmzctl bootstrap                   # shows the plan, asks, does it
    dmzctl host confirm                # within 10 minutes, once you can still reach the box

With no `/etc/dmz/node.yml` and `dmzd.yml` the first run writes a draft pair and stops. Edit it, then run the same command again. Run it a third time and it says `nothing to do`.

## An HA pair

Prepare both `node.yml` files (and the shared `dmzd.yml`) first ([HA-SETUP.md](HA-SETUP.md)): the same `vrid`, `vip` and `peer`/`interface` addresses mirrored, `role: primary` on one and `role: secondary` on the other.

On the primary:

    dmzctl bootstrap
    dmzctl host confirm

It creates `ha.auth_pass_file`, takes over, applies (which makes the tunnel keys) and prints a pairing token valid for 30 minutes (`--ttl`). The token holds the primary's HA address, the
SHA-256 fingerprint of its SSH host key, an expiry and a random nonce. **No secret is in it.**

On the secondary:

    dmzctl bootstrap --join dmzpair1.…

`--join` connects over SSH to the primary, with the host key **pinned** to the fingerprint in the token (a different key is a hard refusal, there is never a prompt), asks for the secret
and the keys through a fixed command on the primary (`dmzctl bootstrap --export-pairing`; the nonce goes on stdin), writes them with the rules above, and then verifies:

- both nodes hold identical content (sha256 compared; the contents are never printed);
- the two nodes do not share a machine-id (Q-HA-9): the token carries a salted SHA-256 of the primary's `/etc/machine-id` (never the id) and its HA interface name; a cloned image gives both nodes the same stable-privacy link-local address, so the join refuses and says to run `rm /etc/machine-id && systemd-machine-id-setup` or set an explicit EUI-64 address. The interface-name check (needed by link-local HA) waits for `ha.link.mode`;
- the token's `vrid` and `vip.lan` match this node's config, and its address is this node's `ha.peer`;
- the HA link answers (`ping`), and, once the takeover is done, `dmzctl ha status` is shown.

### Pairing the link-local link (Q-HA-10)

In every HA pair (the link-local transport is the only one, R-SW-44) the two nodes also pin each other's key, after the join has put the sync key on both. Run on both nodes at about the same time:

    dmzctl ha pair

Each node makes a key pair for the pair (`/var/lib/dmz/ha/pair.key`, mode 0600), finds the peer by its link-local hello, and prints the peer's key fingerprint and a six-digit code derived (SHA-256) from both public keys.
**Check that both consoles show the same code**, then answer `y` on both; a wrong host on the link shows a different code. The peer's key is stored as the pin in `/var/lib/dmz/ha/peer.json` and `systemctl reload dmz-ha-guard` applies it.
`--yes` skips the question and is for tests and automation only. `--show-key` prints this node's public key; put it in the peer's `ha.peer_key` to pin without the compare step, which wins over a stored pin and refuses a peer that advertises another key.
Running `dmzctl ha pair` again is the re-pair (new NIC, new keys): it warns that it replaces the pin, and every pair, re-pair and refusal is a line in `/var/lib/dmz/ha/pair.log`.
Until a peer is pinned the heartbeat still works (sync key), but key-bearing state is refused; once pinned, the next apply renders the WireGuard overlay `wgha0` over the link-local link ([design](../dev/design/ha-linklocal.md)); once pinned, a hello with another key is dropped and logged as `SECURITY:` by the guard. `dmzctl ha status` shows `key unpinned|pinned|mismatch` per path.
The pair command uses the heartbeat's UDP port. `dmzctl bootstrap` does all of this itself in its `linkpair` step (after the takeover, before the overlay): it stops `dmz-ha-guard` if it runs, runs `dmzctl ha pair` (the code compare stays yours; run bootstrap on both nodes at about the same time), starts the guard again even when the pairing fails, and says `ok` once a pin or `ha.peer_key` exists. A hand-over through the guard's control socket (no stop) is still open. By hand, `dmzctl ha pair` on its own needs the guard stopped meanwhile.

Then it carries on with the takeover. `dmzctl host confirm` here too, and `dmzctl ha status` on both.

What it needs: root on the secondary (run it with sudo), and on the primary an account of yours that may use sudo. The join logs in as the account you ran
sudo from (`--ssh-user USER` for another), with your key or your ssh password, and asks for the sudo password on the primary once when it needs one (kept
in memory only). Root does not have to be able to log in. `--ssh-identity FILE` picks a key. The secondary must reach the primary before its own takeover, when the HA NIC may not have its address yet: either give it
an address by hand (`ip addr add 192.168.255.2/30 dev <ha nic>; ip link set <ha nic> up`) or use `--primary ADDR` to connect to the primary's management address (the host key is pinned all the same).

Once the primary heard `done`, the token is spent. A rerun of the same `--join` command says `ok` and does not contact the primary, as long as the files are as the join wrote them.

## The seal on the primary (R-HA-52, R-HA-53)

When the pairing step pins the peer, `bootstrap` seals the node whose `node.yml` says `role: primary` (`dmzctl ha add` does the same once the pair is up). The seal is a flag on that node's disk
(`/var/lib/dmz/ha/seal.json`), not a lock on the pair as a whole: the secondary is not sealed, and a failover never moves it. While it is on, `bootstrap --join`, `bootstrap --rotate-ha-secret`,
`secret set|generate` on `ha.auth_pass_file` and `ha.sync_key_file`, `ha pair` replacing an existing pin and `ha add --force` refuse and name `dmzctl ha seal off`. Apply, failover, maintenance and
status are not affected. `dmzctl ha seal status` shows the flag; `dmzctl ha seal off` asks you to type the host name and writes a line to `/var/lib/dmz/ha/pair.log`; `dmzctl ha seal on` locks it again.

## Flags

| Flag | Meaning |
|---|---|
| `--dry-run` | the plan only; nothing is written or run (not even the lock file) |
| `--yes`, `-y` | do not ask before applying the plan |
| `--role standalone\|primary\|secondary` | checked against `node.yml`; default is what it says |
| `--no-takeover` | leave NetworkManager and the interfaces alone (the apply will refuse until `host takeover`) |
| `--window MIN` | minutes the takeover waits for `host confirm` (1 to 60, default 10) |
| `--keep UNIT` | repeatable: the takeover does not stop this unit; if it holds a port dmzd needs, the takeover refuses (R-CLI-68) |
| `--rename-links` | the takeover renames the NICs to the config's names now (R-CLI-52 F7; use the console) |
| `--join TOKEN` | secondary: pull the secret and the keys from the primary |
| `--primary ADDR` | with `--join`: connect to this address instead of the token's HA address |
| `--ssh-user USER`, `--ssh-identity FILE` | with `--join`: your account on the primary (default: the one you ran sudo from; key or password, then sudo there) and its key |
| `--rotate-ha-secret` | replace the HA secret (on the primary, a new one; with `--join`, the secondary takes the primary's); the old file is backed up. On the primary it also voids the old token. [KEY-ROTATION.md](../admin/KEY-ROTATION.md) |
| `--replace-keys` | with `--join`: replace tunnel keys and common secret files (R-SEC-47: ddns, HE, OSPF) here that differ from the primary's; the old files are backed up |
| `--new-token`, `--ttl MIN` | primary: issue another token (after one was used, or to pair another node); how long it lives (1 to 1440 minutes, default 30) |
| `-c FILE` | the configuration, read merged (before `bootstrap`: `dmzctl -c FILE bootstrap`) |

## Re-running and recovering

- Stopped half-way, for any reason: fix the cause (the message says what) and run the same command again. Steps already done say `ok`.
- A takeover that was not confirmed rolls back by itself (`dmz-takeover-rollback`); run bootstrap again to take over again.
- The takeover runs as a systemd unit (`dmz-takeover-run`), so a dropped ssh session does not stop it (R-CLI-54). Over ssh it warns that the connection will be lost and goes on. Reconnect on the new address and read the result with `dmzctl host status` (or `dmzctl bootstrap --status`): state (running, done, failed, rolled-back), the new addresses, the confirm deadline and the log in `/var/log/dmz/`. Then `dmzctl host confirm`.
- Before Terraform: `dmzctl host check --tf-ready [--from CIDR]` lists what is missing (R-CLI-62).
- Two runs at once: the second is refused (`/run/dmz/bootstrap.lock`; the lock disappears with the process).
- A replaced file is in `/var/lib/dmz/backup/` (directory 0700, copies 0600) as `<dir>-<file>.<UTC time>`.
- A token expired or spent: on the primary `dmzctl bootstrap --new-token`.
- Exit status: 0 for done, nothing to do, or "stopped for you to review the draft"; 1 for a refusal or a failure.
- Every run (not `--dry-run`) keeps what it printed in `/var/log/dmz/bootstrap-<UTC time>.log` (0600, the token redacted), with its options and exit status (R-CLI-114). For a bug report, `sudo dmzctl diag --since 2d --anonymize` on each node carries these logs and the operations journal in one archive.

## What it never does

- Overwrite `node.yml`, `dmzd.yml`, an existing HA secret or an existing tunnel key without the flag that says so.
- Print a secret or key: not in the output, not in the token, not on a command line, not in an error.
- Confirm the takeover, enable the daemon, open the API listener or create API tokens ([INSTALL.md](INSTALL.md) steps 4 and after).
- Change addresses or roles (`node.yml`), or the shared parts of either `dmzd.yml`.
- Apply a pairing whose files differ from the primary's: a hash mismatch is a refusal ("do not apply").
- Guess: a contradiction (peer address equals this node's, `--join` on a primary, `vrid` or `vip.lan` different between the nodes, different tunnels on the two nodes) is a refusal.

## Files

| Path | Written by | Mode |
|---|---|---|
| `/etc/dmz/ha/vrrp.secret` (`ha.auth_pass_file`) | primary: bootstrap; secondary: `--join` | 0600 |
| `ha.sync_key_file` (every pair, Q-HA-27) | the same | 0600 |
| `/etc/dmz/wg/<tunnel>/private.key`, `public.key` | primary: the apply; secondary: `--join` | 0600, 0644 (directories 0700) |
| `/var/lib/dmz/bootstrap/pairing.json` | primary: the token and whether it was used | 0600 (directory 0700) |
| `/var/lib/dmz/bootstrap/joined.json` | secondary: what it was paired with and the hashes of what it wrote | 0600 |
| `/var/lib/dmz/backup/` | any replaced file | 0700 |
| `/run/dmz/bootstrap.lock` | the lock | 0600 |

Not verified on a rig yet: the takeover through bootstrap on real hardware and a pairing over a real HA link. The unit tests run both nodes in process with a fake `ssh`.
