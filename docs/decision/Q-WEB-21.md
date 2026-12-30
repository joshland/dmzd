---
id: Q-WEB-21
title: "The web page's wording on a business box: no \"home\""
status: decided
raised: 2026-12-28
decided: 2026-12-28
decider: owner
blocks: []
spec: [api.md R-API-37]
related: [Q-WEB-14, Q-WEB-15]
issues: [dmzd#14]
superseded_by:
kind:
---

# Q-WEB-21: The web page's wording on a business box: no "home"

Decision: B for now: every visible "home" becomes neutral; code names and /v1/home stay. The owner may revisit after consulting Kaleb.

## Question

The web page (Q-WEB-14, "a web interface for home users") speaks of a home everywhere. On a business shared-ha pair, which the owner reviewed in
the demo (issues #12, #13), that reads wrong. Should the page stop talking about a home, and how far? Raised from issue #14 (cliffbot, ui-next).

## Context

- The Bento looks' eyebrow says "Home network" (`internal/api/ui/app.js`, `setLook`; R-API-37).
- The Overview's traffic caption reads "Into the home ↓ and out ↑ now" (`internal/api/ui/index.html`).
- Tab texts: a forward opens a port "to a device at home", Remote Access is for devices "that reach home from anywhere", DDNS keeps a name on
  "the home's internet address". About 8 uses in index.html and 39 in app.js, some only code names (`home`, `/v1/home`).

## Options

- **A. The heading and the caption only.** The eyebrow becomes neutral ("Network", or the host name); the caption "In from the internet ↓ and
  out ↑ now". The tab texts stay.
- **B. All the visible wording.** Every visible "home" becomes neutral ("the network", "a device on a zone", "reach this network from
  anywhere"). Code names and API paths (`/v1/home`) stay.
- **C. By the kind of box.** Home wording on a single box, neutral on a pair (or by a setting): two sets of strings to keep.
- **D. Keep it as it is.**

## Recommendation

B: one voice for every box, text only. The tests that pin the strings (`ui_layout_test.go`, the R-API-37 cases) change with it. ui-next makes
the change on its own branch and opens a request issue, as with #12 and #13.

## Decision

Owner (2026-12-28), verbatim: "q-web-21: I will need to consult with Kaleb, but I think that option B is best for an immediate answer."

B is the answer now: every visible "home" on the page becomes neutral wording ("the network", "a device on a zone", "reach this network from
anywhere"); code names and API paths (`/v1/home`) stay. The owner will consult Kaleb (the page's designer) and may change it; until then B is
what ui-next builds.

## Actions

- [x] R-API-37 (and any requirement quoting the strings) says the wording chosen (Cliff's aa551f01, on master as b8d190af, TestUI_RAPI37_NoHomeWording).
- [x] ui-next branch with the change; taken onto master (branch ui-web21, issue #15, master b8d190af).
- [ ] The owner's consultation with Kaleb: a change, if any, amends this record.
