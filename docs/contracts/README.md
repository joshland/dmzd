# Communication contracts

One file per interface between components or nodes of dmzd. A contract is the thing both sides may rely on, written once; the component specs ([../spec/](../spec/)) link here instead of
repeating it. Each file answers, in this order:

1. **Parties and direction** (who sends, who receives).
2. **Transport** (socket, HTTP, process, console) and **authority** (who may talk: file mode, token scope).
3. **Messages**: fields, types, limits, what each means.
4. **Semantics**: ordering, idempotency, what a repeat or a loss does, what the receiver does with a bad message.
5. **Failure behaviour**: timeouts, retries, what the sender believes after a failure, what repairs a loss.
6. **Versioning**: how the contract changes without breaking a running peer.
7. **Tests**: the tests that hold both sides to it.

Status words as in the specs. The contracts of the pilot area: [lease-event](lease-event.md), [names-socket](names-socket.md), [dnsdist-console](dnsdist-console.md), [dns-events-api](dns-events-api.md). Built with named gaps (2026-11-21): [bootstrap-handoff](bootstrap-handoff.md), [emergency-listener](emergency-listener.md).

Built with named gaps (2026-11-26): [ha-add](ha-add.md) (`dmzctl ha add`, the primary driving a fresh second box over the admin's ssh; Q-HA-32).

Built with a named gap (2026-12-19): [firewall-rules-api](firewall-rules-api.md) (the rules and aliases by id, R-FW-60; the web UI does not call it yet).
