# Alert catalogue: additions made in dmzd

The catalogue of record is `../dmz-formula/docs/PLATFORM-ALERTING.md` section 5. The ids below were created in dmzd (1.14.1) and are not yet in that file. They
belong in its section 5.2 (HA and the shared WAN), in the same columns, once the owner says the formula's copy may change. Until then `dmzctl doctor` is the
only place that raises them.

| id | class | severity | condition | for | handling |
|---|---|---|---|---|---|
| AL-WG-1 | problem | critical | a tunnel's private key is missing (`/etc/dmz/wg/<tunnel>/private.key`): the tunnel cannot come up | 0 | restore the key from the HA peer (`dmzctl bootstrap --join`) or make a new one with `dmzctl vpn key` on the node that owns the tunnel |
| AL-WG-2 | problem | critical | a tunnel's private key is not mode 0600: other users on the node can read it | 0 | `chmod 0600` and `chown root:root` the file, then check nothing else has read it (a key that was readable may be compromised) |
| AL-WG-3 | problem | warning | a tunnel's public key is missing (`public.key`): the peers cannot be given it | 0 | recreate it from the private key (`wg pubkey`) and check it against the peer |

The daemon's alert engine raises AL-WG-1 to 3 on every collection (`internal/api/keys.go` keyRule), so they show in `dmzctl alerts`, the metrics
(`dmz_alert_firing`) and the journal. `dmzctl doctor` runs the same conditions (`internal/alerts/keys.go`) and reports them as defects, exit code 2.

AL-HA-11 is raised by the engine on an HA node whose peer answers, after its 60 s hold, from the peer's public-key digests (cached for 60 s).

## Points to settle in the formula's catalogue

- **AL-HA-11** is listed there as a warning-severity problem with a 60 s hold. `dmzctl doctor` (Q-CLI-14) reports a key that differs between the HA nodes as a defect
  and exits 2, because a difference that may be malfeasance or a disaster recovery needs the administrator now. The two should agree: either the catalogue raises the
  severity, or doctor reports this as a warning.
- **ha.secret and ha.sync-key** are checked by doctor for mode and presence, but have no alert id yet. They need one (a suggestion: AL-HA-14, the same shape as AL-WG-1 and 2).
