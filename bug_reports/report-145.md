# report-145: the witness syncs the disk before it answers a node's first request

**Status:** fixed in 2.5.2 (rig proof: run 1794, WT8.startup.mode on both nodes)
**Found:** 2026-12-16, runs 1788 and 1790 (rig-sa, phase WT, 2.5.1): WT8.startup.mode failed on one node, then on both: "the witness did not answer"; each node's second probe, 1.5 s later, was answered
**Area:** witness (`dmzd-witness`)
**Requirements:** R-SW-29; contract ha-lease section 9.6
**Severity:** medium once the lease is used: a lease is 1 s, and while one node's address is saved no node gets an answer

## What happens

The first valid request from a node, or the first from a new address, made the witness write `peers.json` with an `fsync` before it answered, with its lock held. A disk that takes longer than
the client's timeout (1 s for `probe`) makes that request unanswered, and every other node's request waits as well.

The witness logged no dropped datagram for the lost probes. That the disk of rig-sa-cli took more than a second is inferred from this and from the code; no disk timing was recorded.

## Expected

An answer that changes neither the holder nor the epoch never waits for the disk. (A grant that changes them is saved first, by design.)

## Reproduction

TestServe_RSW29_Report145_AnswersBeforeThePeersWrite: a write that does not return. On the old code both nodes get "the witness did not answer", the rig's message.

## Where in the code

`internal/witness/server.go`: `learn`, `savePeers`.

## Fix and test

While `Serve` runs, one background writer saves the peers file; a stop ends it after a save that was asked for. Test: the one above, which also reads both nodes from the file after the stop.
