# report-61: the 6in4 update counted HE.net's `good 127.0.0.1` as a success, so the timer never asked again

- **Status:** fixed in 1.40.100
- **Found:** 2026-11-25, owner, on the first field unit: `dmzctl ipv6 tunnel status` showed `broker ... does not answer (ping -6)` and
  `update last 8m57s ago: good 127.0.0.1 (<the WAN address>)`.
- **Area:** IPv6 tunnel broker update (`dmzctl ipv6 tunnel update`)
- **Requirements:** R-HE-6
- **Severity:** high for a DHCP WAN with a tunnel: IPv6 stays down and nothing retries

## What happens

HE.net's update endpoint answers `good 127.0.0.1` when it could not apply the request (a wrong tunnel id, login or update key; the endpoint is
not set). dmzd took any answer whose first word is `good` as success and wrote `ok: true` to `/var/lib/dmz/he-update.json`. The 5-minute timer
runs `update --if-changed`, which skips while the address is unchanged and the state is ok, so it never retried, and `status` showed the answer
without saying it failed.

## Expected

The answer is a failure: exit 1 with a hint about the tunnel id, login and key; `ok: false` so the timer retries; `status` says it was not accepted.

## Fix

`internal/ctl/ipv6/ipv6.go`: `brokerRefused` (second word `127.0.0.1`) makes the answer a failure with a hint; `--if-changed` also retries
when an existing state file holds such an answer with `ok: true` (written by 1.40.99 or older); `status` appends `NOT ACCEPTED` to a failed
or refused last update. Test: TestUpdate_RHE6_Report61_Good127IsAFailure.

The cause of the refused request on the field unit (tunnel id, login or key) is a configuration matter, checked on the unit.

## Related decisions

Q-V6-2, Q-MIG-5.
