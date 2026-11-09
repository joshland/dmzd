# Alert catalogue: additions made in dmzd

The catalogue of record is `../dmz-formula/docs/PLATFORM-ALERTING.md` section 5. The ids below were created in dmzd (1.14.1) and are not yet in that file. They
belong in its section 5.2 (HA and the shared WAN), in the same columns, once the owner says the formula's copy may change. Until then `dmzctl doctor` is the
only place that raises them.

| id | class | severity | condition | for | handling |
|---|---|---|---|---|---|
| AL-WG-1 | problem | critical | a tunnel's private key is missing (`/etc/dmz/wg/<tunnel>/private.key`): the tunnel cannot come up | 0 | restore the key from the HA peer (`dmzctl bootstrap --join`) or make a new one with `dmzctl vpn key` on the node that owns the tunnel |
| AL-WG-2 | problem | critical | a tunnel's private key is not mode 0600: other users on the node can read it | 0 | `chmod 0600` and `chown root:root` the file, then check nothing else has read it (a key that was readable may be compromised) |
| AL-WG-3 | problem | warning | a tunnel's public key is missing (`public.key`): the peers cannot be given it | 0 | recreate it from the private key (`wg pubkey`) and check it against the peer |
| AL-SYS-1 | problem | critical | a `sysctl.dangerous` key that overrides a core feature (Q-CFG-4 rule 3) is in effect | 0 | remove the key from `sysctl.dangerous`, or accept the risk knowingly; the subject is the key |

The daemon's alert engine raises AL-SYS-1 and AL-WG-1 to 3 on every collection (`internal/api/keys.go` keyRule), so they show in `dmzctl alerts`, the metrics
(`dmz_alert_firing`) and the journal. `dmzctl doctor` runs the same conditions (`internal/alerts/keys.go`): AL-WG-1 and 2 are defects (exit 2), AL-WG-3 and AL-HA-11 are warnings (exit 1).

AL-HA-11 is raised by the engine on an HA node whose peer answers, after its 60 s hold, from the peer's public-key digests (cached for 60 s).

## Severities settled (owner, 2026-11-02)

- **AL-HA-11** is a warning-severity problem with a 60 s hold, in the engine and in `dmzctl doctor` (exit 1). The admin still fixes the key by hand.
- **AL-WG-1 and AL-WG-2** are critical, and `dmzctl doctor` exits 2 for them.
- **AL-WG-3** is a warning (exit 1).

## Configuration drift and failing sync (Q-HA-12, 2026-11-09)

- **AL-HA-15** (warning problem, 3 min hold, `internal/alerts/hasync.go`): a shared section (`firewall`, `vpn`, `dns`, `monitor`, `performance`) differs from the HA peer's. Raised by the engine on an HA node whose peer answers (peer digests cached for 60 s) and by
  `dmzctl doctor` as a defect (`ha.drift <section>`, exit 2). The zone keys inside the `lan` sections keep AL-HA-14 (doctor). The nodes are meant to be entirely compatible; a stepped migration or an A/B test switches sync off first.
- **AL-HA-16** (warning problem, no hold): the last push or key sync failed; the reason is the clear message the failure was recorded with (what this node expected, what happened, what to do). In the engine and in `dmzctl doctor` (`ha.sync <kind>`, defect).
- **While sync is switched off** (`dmzctl ha sync off`) neither is raised: the difference is intended, and the doctor and `dmzctl ha status` say so with who, when and why. Other state that must stay equal can join the same mechanism.

## Still to settle

- **ha.secret and ha.sync-key** are checked by doctor for mode and presence, but have no alert id yet. They need one (a suggestion: AL-HA-14, the same shape as AL-WG-1 and 2).
