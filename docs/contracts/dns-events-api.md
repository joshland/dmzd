# Contract: lease events over the API

**Status:** built (Q-DNS-6; R-DNSN-9). Component spec: [../spec/dns-names.md](../spec/dns-names.md). The message is [lease-event](lease-event.md).

## 1. Parties and direction

| Endpoint | Caller | Effect |
|---|---|---|
| `POST /v1/dns/events` | an external DHCP server's hook, or the HA peer's API service | the events go to this node's names daemon, marked remote |
| `POST /v1/dns/forward` | this node's own names daemon, over the API's root-only unix socket | the events are sent on to the HA peer's `POST /v1/dns/events` |

## 2. Transport and authority

HTTP(S) on the API listener (`dmzd serve`, token listener from the admin overlay) and on the unix socket. `/v1/dns/events` needs a token of scope **`events`**, or `apply` or `admin`; `read` and `plan` are refused.
The scope `events` is outside the read < plan < apply < admin ladder: it can post lease events and nothing else (every other path is refused for it). `/v1/dns/forward` needs `apply`.
The peer is reached by the address, certificate pin (SHA-256 of the leaf certificate) and token file of `admin.peer`.

## 3. Messages

Body of both: `{"events": [ <lease event>, ... ]}`, at most 2048 events and at most 4 MiB. Answers: `200 {"accepted": N}` (events) or `200 {"forwarded": N}` (forward); `400 {"error": ...}` for a body that is not JSON, no events,
too many, an unknown event type, an address that is not an IP address, a host name over 255 or a MAC over 64 characters; `401`/`403` for a missing, unknown or too weak token; `502 {"error": ...}` when the names daemon is not
reachable (events) or no peer is configured or it did not accept them (forward).

## 4. Semantics

Idempotent as the event is; no ordering between requests. Events accepted here are marked remote and are never forwarded, so two firewalls cannot echo each other. An external DHCP server that serves both firewalls posts to both, or to the VIP;
a duplicate changes nothing.

## 5. Failure behaviour

The caller sees the status and decides; the daemon's own forwarding is fire-and-forget (a failure is logged at most once a minute, the batch is not retried). A lost event is repaired by the next reconcile on the receiving node.
Nothing is queued by the API.

## 6. Versioning

`/v1/`; new optional fields in an event are ignored by an older node. The OpenAPI file (`internal/api/openapi.json`) lists both endpoints with their scope.

## 7. Tests

TestDNSEvents_QDNS6_AcceptedAndMarkedRemote, TestDNSEvents_QDNS6_BadEventsRefused, TestDNSEvents_QDNS6_DaemonDownIs502, TestDNSForward_QDNS6_GoesToThePeer, TestScope_QDNS6_EventsTokenCanOnlyPostEvents,
TestForwarder_QDNS6_BatchesEvents, TestForwarder_QDNS6_NoPeerNoCall, TestForwarder_QDNS6_QueueIsBounded; rig N8 (skipped until the rig has the admin overlay).
