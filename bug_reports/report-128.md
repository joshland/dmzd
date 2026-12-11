# report-128: dmzd-webbs answers a pairing search on an interface it was not started on, naming another link's address

**Status:** fixed in 2.1.72 (TestDiscover_RWEB19_NotFoundOnAnInterfaceItWasNotStartedOn)
**Found:** 2026-12-11, by analogy with the elector lab's `flood-hard` (a heartbeat socket queued another interface's frames), then
reproduced on the development machine
**Area:** internal/webbs (pair.go, the search responder)
**Requirements:** R-WEB-19
**Severity:** medium: on a machine with several interfaces with a link-local address, a search can be answered for the wrong link, and the
peer it finds cannot be reached (the pairing fails, or succeeds only on a retry when the right answer comes first)

## What happens

The responder listens with `net.ListenMulticastUDP`, which binds the wildcard `[::]:8445`; IPv6 delivers a group's frames to every socket
on the port that has joined the group, whatever interface it joined on. A node started with `--pair ens18` answered a search sent on
`docker0`, from its ens18 socket, announcing ens18's link-local address: the searcher found `fe80::...%docker0`, an address not on that link.
With several chosen interfaces each socket answers each search, and the searcher keeps whichever answer comes first.

## Expected

R-WEB-19: found "on the chosen interface(s) only", and the address announced is the one on the link the search came from.

## Fix and test

The responder drops a frame whose source zone (the interface it came in on) is not its own interface. SO_BINDTODEVICE would do it in the
kernel but needs CAP_NET_RAW, and webbs runs without root (R-WEB-25). TestDiscover_RWEB19_NotFoundOnAnInterfaceItWasNotStartedOn failed
before the fix (it found the node with ens18's address on docker0) and passes after.
