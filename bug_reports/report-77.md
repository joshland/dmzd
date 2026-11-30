# report-77: `ha add` carries only the HA secret, the sync key and the tunnel keys; the second box has no ddns, HE or OSPF secrets

- **Status:** fixed in 2.0.34 (field proof pending: doctor on the standby shows no `secrets.unset`)
- **Found:** 2026-11-29, field unit, after a successful `ha add` on 2.0.32
- **Area:** HA (`ha add`, `bootstrap --join`), security (secret files)
- **Requirements:** R-CLI-79, R-SEC-41, R-SEC-47 (new)
- **Severity:** high. The standby looks healthy, but once it takes over, every dynamic DNS update and the HE tunnel endpoint update fail.

## What happens

After `ha add`, the second box's `/etc/dmz/ddns/` and `/etc/dmz/he/` are empty. `dmzctl doctor` on it reports `secrets.unset` for
`wan.ipv6.tunnel.update.password_file` and for every `ddns[].secret_file`. The bundle of R-CLI-79 (the same as `bootstrap --join`'s) carries
the HA secret, the sync key and the tunnel keys and nothing else, although the secondary's document, a copy of the primary's apart from the
node's own addresses, names the same secret files.

## Expected

Owner, 2026-11-29, verbatim: "ha add should transfer secrets."

Owner, 2026-11-29, verbatim: "per-node secrets is a core requirements. Other secrets are common across the units."

The secrets split in two. **Per node**, never copied: the node's own API TLS key and certificate, the admin overlay private keys
(`/etc/dmz/admin/*.key`), the HA pair key (`/var/lib/dmz/ha/pair.key`), the HA overlay node key, and `admin.peer.api_token_file` (a token made on
the peer). **Common**: everything else; the bundle carries every common secret file the secondary's document names (every `*_file` key of
R-SEC-41 but the per-node one: `ddns[].secret_file`, the HE update `password_file`, the OSPF `auth.key_file`, and any later one), compared by sha256
like the rest, written in the directory of its kind (0700) with mode 0600. A secret the primary itself lacks is reported, not invented. A new
secret is common unless the spec lists it as per node.

## Reproduction

A standalone document with `ddns` entries and an HE tunnel with `update.password_file`, the files present; `sudo dmzctl ha add LOGIN@HOST`; on
the second box `ls /etc/dmz/ddns /etc/dmz/he` is empty and `dmzctl doctor` warns `secrets.unset`.

## Where in the code

`internal/ctl/bootstrap/export.go` `collectBundle`, `internal/ctl/bootstrap/join.go` `installBundle` (the shared bundle code of `ha add` and
`bootstrap --join`), `internal/ctl/bootstrap/haadd.go`.

## Fix and test

The bundle (shared by `ha add` and `bootstrap --join`) gets `files`: every common secret file of the secondary's document (`secretfiles.Needed`
less the HA secret and sync key, which have their own fields, and the per-node keys of `secretfiles.PerNode`, today only
`admin.peer.api_token_file`), one per path, hashed as `file/<path>`. The secondary checks each path against R-SEC-41's directory, writes it 0600 in
a 0700 directory, compares its sha256 with the primary's, and names a file the primary did not have (`NOT carried, the primary has none`). Spec:
R-SEC-47 (new, the per-node / common list), R-CLI-79, the ha-add contract. Tests: TestReceive_RCLI79_CarriesEveryCommonSecret (fails on 2.0.33:
nothing is written in `/etc/dmz/ddns/` or `/etc/dmz/he/`), TestPerNode_RSEC47_OnlyThePeerTokenIsPerNode.

## Related decisions

Q-HA-32, Q-CLI-13, Q-SEC-3; Q-SEC-6 (a pair CA, decided, not part of this fix).
