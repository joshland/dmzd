# Firewall event log (future plan, not built)

Owner, 2026-11-11: key events (role changes and more) should be kept in a small log that the MCP can read. It works like the kernel
log: a memory-limited ring buffer, small messages in a form that is JSON or converts to JSON, optionally a compressed zram store.
Persistence on the device is the admin's choice; the natural home for history is Loki, through grafana-alloy. dmzd has no Loki or
alloy integration today; that is the owner's plan. A message queue is overkill.

## Shape

- **Store:** a fixed-size ring in memory with a byte cap. Oldest events drop first. Optional zram-backed compression of the ring.
- **Event:** one JSON object per line: `ts` (UTC, seconds), `src` (daemon, ha, apply, dhcp, vpn), `ev` (a short id), `sev`, `msg`
  (short) and a few flat fields. Ids go in the alert/event catalogue, with a test as for `docs/admin/ALERT-CATALOGUE.md`.
- **First events:** HA role change (old, new, inferred cause), apply (plan class, result, rollback), failover readiness change,
  maintenance and monitor switches on and off, peer seen or lost, replication lag over the limit.
- **Persistence:** off by default; an opt-in file under `/var/lib/dmz` with rotation.
- **Shipping:** dmzd exposes the lines (a file or the journal); alloy ships them to Loki. dmzd does not talk to Loki.
- **Reading:** `dmzctl events [--since] [--json]` and the MCP.

## Peer events in vip-ha (owner, 2026-11-11)

In vip-ha each node keeps its peer's events as well as its own: "in vip-ha we should have our peers logs as well as our own." After a
failover or a node loss, the surviving node can then show what the other node saw last, which a log held only on the dead node cannot.

- Each event carries the node that wrote it (`node`); the peer's events are held in a second, separately capped ring.
- The copy travels over the HA link, authenticated like the other pair traffic (Q-HA-17), and is best effort: a gap is marked, not
  filled in. The peer's copy is read-only; a node never writes an event in the peer's name.
- `dmzctl events` and the MCP show both rings merged by time, with the node named.
- Shared-WAN pairs are the same question; to be settled with the transport when the work starts.

## Open points (decision records when this starts)

- The cap (events or bytes) and the default, for each of the two rings.
- The transport for the peer's events (the sync channel or a new one), and what happens to the copy when the pair is re-paired.
- Whether zram is a dmzd feature or a documented host setup.
- Journal or file as the shipping source.
- The cause of a role change is inferred (maintenance flag, tracked interface down, else vrrp); keepalived passes only the state.

Until this exists, role history is a runtime file under `/run/dmz` and does not survive a reboot.
