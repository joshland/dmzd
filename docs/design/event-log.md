# Firewall event log (future plan, not built)

Owner, 2026-11-11: key events (role changes and more) should be kept in a small log that the MCP can read. It works like the kernel
log: a memory-limited ring buffer, small messages in a form that is JSON or converts to JSON, optionally a compressed zram store.
Persistence on the device is the admin's choice; the natural home for history is Loki, through grafana-alloy. dmzd has no Loki or
alloy integration today; that is the owner's plan. A message queue is overkill.

## Shape

- **Store:** a fixed-size ring in memory with a byte cap. Oldest events drop first. Optional zram-backed compression of the ring.
- **Event:** one JSON object per line: `ts` (UTC, seconds), `src` (daemon, ha, apply, dhcp, vpn), `ev` (a short id), `sev`, `msg`
  (short) and a few flat fields. Ids go in the alert/event catalogue, with a test as for `docs/ALERT-CATALOGUE.md`.
- **First events:** HA role change (old, new, inferred cause), apply (plan class, result, rollback), failover readiness change,
  maintenance and monitor switches on and off, peer seen or lost, replication lag over the limit.
- **Persistence:** off by default; an opt-in file under `/var/lib/dmz` with rotation.
- **Shipping:** dmzd exposes the lines (a file or the journal); alloy ships them to Loki. dmzd does not talk to Loki.
- **Reading:** `dmzctl events [--since] [--json]` and the MCP.

## Open points (decision records when this starts)

- The cap (events or bytes) and the default.
- Whether zram is a dmzd feature or a documented host setup.
- Journal or file as the shipping source.
- The cause of a role change is inferred (maintenance flag, tracked interface down, else vrrp); keepalived passes only the state.

Until this exists, role history is a runtime file under `/run/dmz` and does not survive a reboot.
