# report-130: time.tz accepts an unknown zone name or a broken POSIX rule

**Status:** fixed in 2.1.80 (TestTime_RTIME1_Keys, rows "tz unknown zone" to "tz America")
**Found:** 2026-12-11, by the owner
**Area:** internal/validate (time)
**Requirements:** R-TIME-17, R-HA-58
**Severity:** medium: an invalid value reaches every unit's `TZ` (/etc/environment, system.conf.d, keepalived's drop-in); glibc then falls back to UTC
with no message, so logs and timers run in a zone the admin did not choose

## What happens

`time.tz` is checked only for its characters (no spaces or shell characters, no `..`, the value goes into unit files). `Europe/Berlinn`, `Mars`,
`CET-25` or `CET-1CEST,M13.5.0,M10.5.0/3` all validate and are rendered.

## Expected

R-TIME-17: `time.tz` is a TZ value: a POSIX rule, a zone name or `:/path`. A value that is none of these is a validation error.

## Reproduction

`time: {tz: Europe/Berlinn}` in dmzd.yml; `dmzctl validate` reports nothing.

## Where in the code

internal/validate/time.go, the `tz` case: `failoverTZ.MatchString` alone.

## Fix and test

internal/validate/tz.go: after the character check, a value is accepted when it is a complete POSIX rule (std offset [dst [offset]
[,start[/time],end[/time]]], hours, minutes, months, weeks and days in range, by POSIX.1 section 8.3), or a zone name (also `:Name`) that Go's
embedded IANA database (`time/tzdata`, standard library, so the answer is the same on any machine) loads, or `:/absolute/path` (only its form:
the box's files are not visible to the validator). `Local` is refused. The error names what was wrong: "not a time zone name of the IANA
database" or "not a valid POSIX TZ rule". Sixteen rows of TestTime_RTIME1_Keys; the refusals pass the old check and fail on it.

## Related decisions

Q-HA-55 (R-HA-58, R-TIME-17).
