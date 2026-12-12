# report-131: dmzctl ha sync push does not carry the time section

**Status:** fixed in 2.1.80 (TestPush_RHA18_TimeIsShared, TestSync_RHA18_VersionsKeepWhatTheOtherDoesNotKnow)
**Found:** 2026-12-11, by the owner
**Area:** internal/api (sync), internal/ctl/ha, internal/ctl/doctor
**Requirements:** R-HA-18, R-TIME-17, R-HA-57
**Severity:** medium: the two nodes of a pair keep different time servers and TZ after a push, and nothing says so (the drift alarm compares only
the same five sections)

## What happens

The shared sections are a fixed list, `firewall`, `vpn`, `dns`, `monitor`, `performance` (R-HA-18, written before `time` existed). `time` (R-TIME-1,
R-TIME-17) is a dmzd.yml section, the same on both nodes by intent, but a push leaves it out, the status and the doctor do not compare it, and
AL-HA-15 is never raised for it.

## Expected

`time` is shared like the other dmzd.yml sections that hold the pair's common settings.

## The trap in the obvious fix

The receiver replaces every name of its own list and removes a listed section the request does not carry (config.ReplaceSections). Adding `time`
to the list alone would have let a 2.1.79 node, pushing its five sections to an upgraded peer, delete the peer's `time` section; and an upgraded
node pushing `time` to a 2.1.79 peer would have the whole push refused ("section time is not shared").

## Fix and test

- `time` is a shared section. `GET /v1/sync/shared` and each sync request carry `known`, the sections the node shares (absent from a node before
  2.1.80, which knows the five).
- The push sends and compares only the sections both nodes know; the others are `peer_unknown` in the result, and `dmzctl ha sync push` prints
  "not pushed, the peer's dmzd is older and does not know: time".
- The receiver replaces only the sections the sender knows, so an older sender cannot remove `time`.
- `GET /v1/sync/status` (`peer_unknown`), the alert engine's drift rule and the doctor compare only the common sections.

TestPush_RHA18_TimeIsShared (a push carries time.tz and servers; fails on the old list) and TestSync_RHA18_VersionsKeepWhatTheOtherDoesNotKnow
(an older sender keeps the receiver's time; the common and unknown sections for an older, a current and a future peer).

## Related decisions

Q-HA-11, Q-HA-12, Q-HA-56 (the sync block's categories are the dmzd.yml sections).
