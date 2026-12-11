# report-129: The takeover's NAT heal, WAN shaping's role step and the shared WAN's dhcpcd hook log through logger, which blocks on a stuck journal

**Status:** fixed in 2.1.76 (TestHeal_RHA56_TakeoverLineNeverRunsLogger, TestHA_RHA56_StepsTheScriptsStartNeverCallLogger, TestAppend_RHA56_OneTaggedLine, TestEntry_RHA56_FieldsPerSource)
**Found:** 2026-12-11, while listing every program a VRRP transition runs for Q-HA-55 (the pinned failover files)
**Area:** internal/natleak, internal/ctl/conn (nat-heal), internal/render (shaping.sh, the dhcpcd hook), internal/halog
**Requirements:** R-HA-56, R-NAT-9, R-HA-40
**Severity:** high on a pair with a hung disk or a stuck journald: the MASTER step of notify.sh stops at the NAT heal, before conntrackd's flush, resync and bulk send, the VPN reload and BIRD's gate

## What happens

R-HA-56 moved keepalived and the scripts it runs off the journal, because syslog(3) and `logger` block once journald stops reading (a hung
disk). Three programs those scripts start still called `logger`:

- `dmzctl conn nat-heal --why "VRRP MASTER"` (notify.sh, every MASTER of a pair with LAN NAT) wrote its timing line with `logger -t dmz-nat`,
  whatever it found (Q-HA-47);
- `shaping.sh role MASTER` (notify.sh, R-HA-40) wrote its "shaping ... up" line, and its failures, with `logger -t dmz-shaping`;
- the shared WAN's dhcpcd hook (the takeover's lease) wrote "WAN address changed" with `logger -t dmz-ha` before flushing the old address's
  conntrack entries.

The test of R-HA-56 checked the scripts keepalived runs, not the programs they start.

## Expected

R-HA-56: no failover step waits on the journal.

## Fix and test

- `natleak.HealTimed` and `LogTiming` take a log function; `dmzctl conn nat-heal --why` (the takeover's callers) appends `dmz-nat: <line>` to
  `/run/dmz/keepalived.log` (`halog.Append`, non-blocking, errors ignored). Without `--why` (by hand, the daemon, the apply) it is logger as before.
- shaping.sh has a `log()`: on a pair (`HA=1`) it appends `dmz-shaping: <line>` to the same file, without HA it is logger as before.
- the dhcpcd hook appends its line as `dmz-ha:`.
- The forwarder (R-HA-56 3) keeps each identifier: a line starting with `dmz-nat: ` or `dmz-shaping: ` goes to the journal under that tag.

TestHeal_RHA56_TakeoverLineNeverRunsLogger (found, none, table unreadable: one line to the log function, logger never started) and
TestHA_RHA56_StepsTheScriptsStartNeverCallLogger (shaping.sh of both shaped pairs and the hook of every shared-WAN example; the shaper's log()
run by /bin/sh) fail on the old code. Goldens: the four dhcpcd hooks (`make golden-update`) and the three shaping.sh testdata files
(`UPDATE_GOLDEN=1 go test ./internal/render -run TestShaping_RNET12_Golden`).

## Related decisions

Q-HA-53 (R-HA-56), Q-HA-55 (the pinned failover files: V27 hangs the disk, so journald is stuck too).
