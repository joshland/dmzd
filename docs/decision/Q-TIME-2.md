---
id: Q-TIME-2
title: "Without time.tz, the TZ is the zone of the box's /etc/localtime"
status: decided
raised: 2026-12-15
decided: 2026-12-15
decider: owner
blocks: []
spec: [time.md R-TIME-17]
related: [Q-HA-55, Q-WEB-16]
superseded_by:
kind:
---

# Q-TIME-2: Without time.tz, the TZ is the zone of the box's /etc/localtime

Decision: Without time.tz, every program's TZ is the zone /etc/localtime names; UTC0 only when it names none.

## Question

Owner, 2026-12-15, on the System tab's time zone: "Is the Timezone is set, the timezone box should default to it. If the localtime has a timezone, the box should default to that."

R-TIME-17 gives every program `TZ=UTC0` when `time.tz` is not set and leaves `/etc/localtime` alone (owner, 2026-12-11: "we should sefault to UTC0 but allow it to be overrideen in dmzd.yml"). A dropdown that showed `/etc/localtime`'s zone would show a zone the box does not use. Does the page propose that zone, does dmzd use it, or is it only shown?

## Options

- A. The page proposes it: the dropdown opens on `/etc/localtime`'s zone as an unsaved change; applying writes `time.tz`. dmzd unchanged.
- B. dmzd uses it: with no `time.tz` the rendered TZ is `/etc/localtime`'s zone, `UTC0` only when it names none. The rendered output depends on the box; two nodes of a pair may differ.
- C. Only shown: the dropdown stays on the default, a line says what `/etc/localtime` holds.

## Recommendation

A (dmzd's output stays a function of the document).

## Decision

Owner (2026-12-15), answering the options put to them: "dmzd uses it".

B. R-TIME-17's default becomes the box's own zone: `/etc/localtime` when it is a link into a zoneinfo directory, else Debian's `/etc/timezone`, a name Go's time package loads; `UTC0` when neither names one. It is host state read when the model is built for a plan or an apply, as the distribution is; `/etc/localtime` is still never written. `time.tz` still wins. The System tab's dropdown opens on `time.tz` when set, else on that zone, with nothing to apply.

## Actions

- [x] Spec R-TIME-17 and build it (on `ui-dev`, 70204aab), with a test that a box whose /etc/localtime names a zone renders it (TestLocalZone_RTIME17_LinkTimezoneFileOrNone).
