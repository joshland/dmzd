# report-176: secret generate made a 64-character VRRP password, and the takeover failed on it

**Status:** fixed in 2.5.25 (TestGenerate_Report176_VRRPSecretFitsThePassLimit)
**Found:** 2026-12-22, the held takeover of a field node replacing an OPNsense secondary
**Issue:** -
**Area:** `dmzctl secret generate` (`internal/ctl/secret`)
**Requirements:** R-AI-4, R-HA-* (the VRRP PASS limit, checked by the apply)
**Severity:** medium: the takeover rolled back cleanly and said why, but the documented step (`dmzctl secret check`, then `secret generate`
for each file it lists) produced a file the takeover refuses

## What happens

`secret generate` writes 32 random bytes as hex (64 characters) for any path. `/etc/dmz/ha/vrrp.secret` is keepalived's `auth_pass`, at most
8 characters; the apply refuses a longer one ("must be 1 to 8 characters"), so the takeover failed at "applying the configuration" and rolled back.

## Fix

For the pair's VRRP password file (the configuration's `ha.auth_pass_file`, or a file named `vrrp.secret` when the configuration cannot be read
yet) the default is 8 characters; a `--bytes` that makes it longer is refused and nothing is written.

Field workaround before 2.5.25: `dmzctl secret generate --bytes 4 --force /etc/dmz/ha/vrrp.secret`.
