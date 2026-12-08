# Rotating secrets and keys

Every secret or key dmzd uses, where it lives, how to replace it, and what that costs. "Both nodes" means an HA pair ([HA-SETUP.md](../install/HA-SETUP.md)). Commands that change the config keep the usual backup
(`dmzd.yml` copies, R-CLI-6); files bootstrap replaces are copied to `/var/lib/dmz/backup/` first ([BOOTSTRAP.md](../install/BOOTSTRAP.md)).

| Secret or key | Where | Rotate with | Outage |
|---|---|---|---|
| VRRP secret | `ha.auth_pass_file` on both nodes | [below](#the-vrrp-secret) | a short window with two MASTERs |
| HA sync key (shared WAN) | `ha.sync_key_file` on both nodes | [below](#the-ha-sync-key-shared-wan-only) | the guards cannot talk until both match |
| lease witness key (shared WAN, `ha.witness_lease`) | `ha.witness_lease.key_file` on both nodes and the witness | [below](#the-witness-key) | the witness is unreachable for a moment: failover blocked, never a WAN outage |
| server tunnel key | `/etc/dmz/wg/<tunnel>/` | `dmzctl vpn key rotate` | the tunnel, until its peers have the new public key |
| site partner key | `vpn` config, and the partner's | [below](#site-partner-keys) | that tunnel |
| road-warrior client key | the client, and `vpn` config | [below](#road-warrior-clients) | that client |
| API tokens | `/etc/dmz/api-tokens.json` | `dmzd token` | none |
| pairing token | `/var/lib/dmz/bootstrap/pairing.json` | `dmzctl bootstrap --new-token` | none |
| admin overlay key | `/etc/dmz/admin/overlay.key` | not rotated by a command | |
| dnsdist console key | `/etc/dmz/dns-console.key` | not rotated by a command | |

## The VRRP secret

**Sealed pairs (R-HA-52, R-HA-53).** `bootstrap` and `ha add` seal the primary when the pair is made, and a sealed node refuses `bootstrap --rotate-ha-secret`, `bootstrap --join` and `secret set|generate` on the pair's files. Before a rotation
run `dmzctl ha seal off` on the node you rotate on (type the host name; it is logged in `/var/lib/dmz/ha/pair.log`) and `dmzctl ha seal on` when the pair is converged again. The planned `dmzctl ha rotate` (R-HA-26) will lift and restore the seal itself.

1 to 8 characters, root-only 0600, **the same on both nodes**. Two nodes with different secrets do not hear each other (keepalived discards advertisements that fail authentication), so both become MASTER and
hold the VIPs until the secrets match again. That window cannot be avoided, only kept short, so: pick a quiet time, have a console open on both nodes, and do the steps back to back.

1. On the primary: `dmzctl bootstrap --rotate-ha-secret --no-takeover --yes`. It makes a new secret in `ha.auth_pass_file` (the old file is in `/var/lib/dmz/backup/`) and voids the old pairing token. It does not apply.
2. On the secondary: `dmzctl bootstrap --join TOKEN --rotate-ha-secret --no-takeover --yes` (the primary printed a new token; the secondary replaces its secret with the primary's, backed up, and compares hashes).
   By hand instead: write the same trimmed content to `ha.auth_pass_file` on the secondary (`umask 077`, mode 0600, root).
3. `dmzctl apply` on **both**, one after the other. The apply puts the new secret into `keepalived.conf` and restarts keepalived (with a shared WAN: reloads it).
4. `dmzctl ha status` on both: one MASTER, one BACKUP.

If a node stays MASTER on both sides afterwards, the secrets still differ: compare `sha256sum /etc/dmz/ha/vrrp.secret` on both. Not measured on the rig: how long the two-MASTER window lasts.

## The HA sync key (shared WAN only)

At least 32 bytes, root-only 0600, the same on both nodes, never the VRRP secret's file. The guard reads it when it starts and on `systemctl reload dmz-ha-guard`. A new key in the file is **not** noticed by an
apply (the guard's settings file holds the path, not the content), so reload it yourself.

1. Make the key on one node: `umask 077; head -c 48 /dev/urandom | base64 -w0 > /etc/dmz/ha/sync.key`. Copy it to the other node (mode 0600, root) over SSH.
2. `systemctl reload dmz-ha-guard` on both. Until both hold the same key the guards' messages fail their HMAC and they cannot exchange state: do it within seconds and not during a failover. Not measured on the rig.
3. `dmzctl ha status` on both: the guard section shows no errors.

(`dmzctl bootstrap` creates this key on a primary that lacks one and `--join` copies it. On a primary `--rotate-ha-secret` rotates only the VRRP secret; with `--join` it also replaces a sync key that differs from the primary's.)

## Server tunnel keys

    dmzctl vpn key show-public TUNNEL         # the public key and its fingerprint
    dmzctl vpn key rotate TUNNEL              # new key, apply, reload the namespace's tunnel, delete the old private key
    dmzctl vpn key rotate TUNNEL --keep-old   # keep private.key.prev (it holds the old private key)
    dmzctl vpn key rotate TUNNEL --no-apply   # only write the files; apply and reload yourself

`rotate` writes the new `private.key` (0600) and `public.key` (0644) atomically, renames the old private key to `private.key.prev`, applies the `vpn` part and runs
`systemctl reload-or-restart dmz-vpn@<namespace>`. The old key is deleted on success unless `--keep-old` (a rotation usually answers a leak). A failed reload is a warning and exit status 1, and the tunnel keeps the old key.
**Every peer must be given the new server public key** (nothing re-issues it): sites and road warriors cannot connect until they have it. Reaching them is yours; `dmzctl vpn site show NAME --remote` prints what
a site partner must configure.

With HA the command refuses unless `--force`: both nodes need the same key. Do it in this order:

1. On the node you rotate (any; the MASTER keeps its tunnels meanwhile): `dmzctl vpn key rotate TUNNEL --force --no-apply`.
2. Copy `/etc/dmz/wg/TUNNEL/private.key` and `public.key` to the other node (directory 0700, private key 0600, public key 0644), for example `scp -p`.
3. Apply and reload on both: `dmzctl apply --tags vpn` and `systemctl reload-or-restart dmz-vpn@<namespace>`.
4. Give the new public key to every peer. Then delete `private.key.prev` on both nodes.

Check with `dmzctl vpn status` and `dmzctl vpn key show-public TUNNEL` on both nodes: the same key. Syncing keys over the HA channel is decided ([Q-HA-3](../decision/Q-HA-3.md)) and not built; until then `bootstrap --join` is
the safe way to get the first copy and the steps above the way to rotate.

## Site partner keys

A partner's key is its public key in your config; yours is the server key above. To change **their** key (they rotated):

    dmzctl vpn site show NAME                 # note endpoint, prefixes, address, port
    dmzctl vpn site rm NAME
    dmzctl vpn site add NAME --endpoint HOST:PORT --pubkey NEWKEY --remote PREFIXES --address OUR_CIDR --ip THEIR_IP --port PORT

There is no in-place `site rotate`; keep `--address`, `--ip` and `--port` the same so the partner's side stays valid. With HA do it on one node and carry the config to the other (config sync or by hand); both nodes need the
same `vpn` section.

## Road-warrior clients

`dmzctl vpn client rotate NAME --pubkey NEWKEY` replaces the public key the server accepts for a client (apply it, on both HA nodes). The client's tunnel config **embeds its private key** when `dmz-client import` builds it,
so after `dmz-client init --force` a fresh enrolment is the supported way for a `dmz-client` machine: `dmzctl vpn client rm NAME`, then request, approve and import again (`dmz-client request`, `dmzctl vpn request import/approve`,
`dmz-client import`). Use `client rotate` for a device you configure yourself (a phone) once you have put the new private key in it. Not tested here: replacing a key under a running `dmz-client watch`.

## API tokens

    dmzd token list
    dmzd token create NAME read|plan|apply|admin     # the secret is printed once
    dmzd token revoke ID

Only hashes are stored. Rotate by creating the new token, changing the client (WebUI, Terraform), then revoking the old one. A peer's `admin.peer.api_token_file` holds a token made on the peer; make a new one there
and replace the file, or let `dmzctl ha peer setup` do it: revoke the peer token on one node (`dmzd token revoke ID`), run it on the primary, and it makes a
new one there, writes it to the other node's file and revokes the rest ([FIELD-OPERATIONS.md](FIELD-OPERATIONS.md) 11).

## The pairing token

A pairing token holds no secret, expires (30 minutes by default) and is spent when the secondary confirms. `dmzctl bootstrap --new-token` on the primary issues another; `--rotate-ha-secret` voids the old one.

## Not rotated by a command

- **The admin overlay key** (`/etc/dmz/admin/overlay.key`, one per node for every path, R-OVL-2): created once by the apply (or adopted from an older `wgadm-lan.key`) and never regenerated, removed or rolled back, because the peer has been told the public key.
- **The dnsdist console key** (`/etc/dmz/dns-console.key`): created once when missing. Deleting it and applying makes a new one; whether dnsdist picks it up without a restart was not checked.

## The witness key

Its own key (not the sync key), at least 32 bytes, mode 0600, **the same on both nodes and on the witness host** (`ha.witness_lease.key_file`, default `/etc/dmz/ha/witness.key`; ha-lease contract 9.7). `dmzctl bootstrap` makes it on the primary
and carries it to the second node; the witness host gets a copy by hand.

1. Make the new key: `dmzd-witness keygen --key-file /etc/dmz/ha/witness.new` (on the primary).
2. On the witness host, start `dmzd-witness serve` with both keys, the old one first: `--key-file /etc/dmz/ha/witness.key --key-file /etc/dmz/ha/witness.new`. It accepts either and answers each node with the key it used.
3. Put the new key in place of `witness.key` on both nodes and reload the guard (when the guard uses the witness, slice c2).
4. Drop the old key from the witness (restart with the new key only).

A step done in the wrong order only makes the witness unreachable for a moment (failover blocked); it never takes the WAN down.
