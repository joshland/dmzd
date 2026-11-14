# Contract: the lease event

**Status:** built (Q-DNS-6; R-DNSN-4, R-DNSN-7, R-DNSN-9). Component spec: [../spec/dns-names.md](../spec/dns-names.md).

## 1. Parties and direction

An event describes one change of one DHCP lease. It travels from a **source** to a node's **names daemon**:

| From | To | Transport |
|---|---|---|
| this node's Kea (`run_script` hook) | this node's daemon | process (the Zig binary `/usr/share/kea/scripts/kea-leaselink`, started by Kea directly; R-DNSN-13) then the unix socket, [names-socket](names-socket.md) |
| an external DHCP server's hook | the firewall's daemon | HTTP `POST /v1/dns/events`, [dns-events-api](dns-events-api.md) |
| the HA peer's daemon | this node's daemon | the same HTTP call, sent through the peer's own API |
| Kea's lease file (watched, built) | this node's daemon | not an event: a change of the file schedules the count check, [../spec/dns-names.md](../spec/dns-names.md) R-DNSN-4 |

## 2. Authority

The socket is `root:kea 0660`; the HTTP endpoint needs a token of scope `events` (or `apply` and above); the peer uses the admin.peer token. Events from the API reach the daemon marked
**remote**, which keeps them from being forwarded again.

## 3. Message

```json
{"event": "lease4_committed", "address": "192.168.17.50", "hostname": "printer", "mac": "02:00:00:aa:bb:cc", "cltt": 1794000000, "valid_lft": 3600, "state": 0}
```

| Field | Type | Meaning |
|---|---|---|
| `event` | string, required | one of `lease4_committed`, `leases4_committed`, `lease4_renew`, `lease4_release`, `lease4_expire`, `lease4_decline`, `lease4_recover` (the Kea hook points) |
| `address` | string, required | the leased IPv4 address; anything that is not an IP address is refused at the API |
| `hostname` | string, optional | as the client sent it (option 12); at most 255 characters; the zone rules run later |
| `mac` | string, optional | hardware address, at most 64 characters |
| `cltt` | integer, optional | client last transaction time, unix seconds; `0` or a time in the future counts as now |
| `valid_lft` | integer, optional | lease lifetime in seconds; `0` means the daemon's default (1 hour) |
| `state` | integer, optional | Kea's lease state; carried, not interpreted |

The Kea hook binary delivers the single-lease points with `KEA_LEASE4_*` (older Kea `LEASE4_*`) and `leases4_committed` as a batch `KEA_LEASES4_AT<i>_*` with `KEA_LEASES4_SIZE` (at most 4096).
The API takes a list of events, `{"events": [...]}`, at most 2048 per request.

## 4. Semantics

- **Meaning.** `lease4_committed`, `leases4_committed`, `lease4_renew` are a **put** by address: the record becomes (name, address, MAC, seen = `cltt`, expires = `cltt` + `valid_lft` + grace). `lease4_release`, `lease4_expire`,
  `lease4_decline`, `lease4_recover` are a **delete by address**, even without a host name.
- **Idempotent.** Applying an event twice changes nothing the second time, so a duplicate (an external server posting to both firewalls, a retry) is harmless.
- **Ordering.** There are no sequence numbers. The last event to arrive for an address wins. Hook processes run asynchronously, so a release can overtake the commit it follows; the next reconcile repairs it
  (the table is Kea's, the events are a fast path).
- **Renewal without a host name.** A renewal that carries no host name makes Kea store an empty host name, so the lease loses its name at the next reconcile; the daemon follows Kea (rig run 142 found this in the test
  client, not in the daemon). A real client repeats option 12.
- **Bad messages.** At the API an unknown event type, a non-address, an empty list or more than 2048 events is a 400 and nothing reaches the daemon. On the socket a bad request is an error answer.

## 5. Failure behaviour

The hook gives the daemon 2 s and never blocks Kea longer; a daemon that is down loses the event and the next reconcile repairs it. Forwarding to the peer is fire-and-forget through a queue of 256: more than that are dropped and
counted, logged at most once a minute. Nothing in the contract retries. **What repairs a loss:** a reconcile (daemon start, Kea or HA state change, VRRP transition, `dmzctl dns reconcile`, a count mismatch found after a change of Kea's lease file, and,
until the watch is proven, every 10 s and every 15 minutes).

## 6. Versioning

New fields are optional and ignored by an older reader (JSON, unknown fields ignored). A new `event` value is refused by an older API as unknown; add it to the list above and to `dnsEventTypes` together.

## 7. Tests

TestHookEvents, TestHookZig_RDNSN13_MatchesGoChild, TestIntake_RDNSN4_AcceptsAnyRate, TestEngine_RDNSN2_RemovalByAddressOnly, TestHandle_QDNS6_RemoteEventsAreNotForwarded, TestDNSEvents_QDNS6_BadEventsRefused, TestForwarder_QDNS6_BatchesEvents; rig N2 (hook to table), N8.
