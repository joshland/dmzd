# report-05: the guard sync MAC can be reflected

- **Status:** fixed in dmzd 1.32.5 (rig proof: run 197, phases W L N on a shared-WAN pair, 2026-11-10)
- **Found:** 2026-11-09, security review (S-3)
- **Area:** HA guard sync channel (`internal/ha/channel.go`, `internal/haguardd`)
- **Requirements:** R-SW-42 (new), R-SW-18; contract ha-guard 3.1
- **Severity:** medium: a split-brain or flap lever for an attacker on the HA link

## What happens

`SignRequest` signs method, path, time and body only, with one key shared by both nodes. There is no sender, no receiver and no nonce:

1. An on-path attacker without the key records A's `GET /state` and sends it back to A. A's own request has a valid MAC, so A accepts the (empty-body) request, answers
   with its own state and signs it; with a reflected answer path the same holds for A's view of "the peer". A's own state is taken for the peer's.
2. Two identical calls in one second have the same signature, so the replay memory refuses the second.

## Expected

The signed string names the sender and the receiver and carries a random nonce; a receiver refuses a request not addressed to it or not from its peer; the replay memory
is keyed by the nonce; the answer's MAC covers the request's nonce and the responder.

## Reproduction

`TestChannel_RSW42_ReflectedAndSelfClaimedRequestsAreRefused`; `TestChannel_RSW42_TwoIdenticalCallsInOneSecond`.

## Where in the code

`internal/ha/channel.go` (`SignRequest`, `SignResponse`, `Serve`, `PeerCall`); `internal/haguardd/server.go` and `system.go` (the headers).

## Fix and test

Version 2 of the channel (`X-Dmz-Sync: 2`, `X-Dmz-Nonce`, `X-Dmz-From`, `X-Dmz-To`), the node id being the role; contract ha-guard 3.1 rewritten with new worked vectors (checked
with an independent HMAC). **Upgrade note:** a node on 1.32.4 or older and one on 1.32.5 cannot talk until both are upgraded (the guards fall back to their
"peer silent" behaviour meanwhile); there is no version-1 fallback (A-3, Q-HA-19, will give the window). The link-local frames keep their own construction (`ha.SignFrame`).
Rig: a shared-WAN pair, then a takeback.

## Related decisions

Q-HA-19 (the version window).
