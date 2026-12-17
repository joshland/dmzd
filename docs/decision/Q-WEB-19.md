---
id: Q-WEB-19
title: "The web page's look and layout"
status: decided
raised: 2026-12-16
decided: 2026-12-16
decider: owner
blocks: []
spec: [spec/api.md]
related: [Q-WEB-14, Q-WEB-15, Q-WEB-16, Q-WEB-17, Q-WEB-18]
superseded_by:
kind:
---

# Q-WEB-19: The web page's look and layout

Decision: A visual design for the page: navigation at the side, grouped by area, the same features and the same API.

## Question

Owner (2026-12-16), verbatim: "ok, this was merged into master, let's update, get a fresh branch from master and proceed with updating the overall ui"

## Context

- The page (`/ui/`) has ten tabs in one row (Overview, Port forwards, Between networks, Devices, DNS names, Dynamic DNS, VPN, Node, System, Advanced) and a plain stylesheet of 63 lines.
- R-API-7 holds: DOM calls only, no inline script or style, CSP `script-src 'self'; style-src 'self'`, so no web font or framework from elsewhere.

## Options and answers

Asked in the session as a choice, with a recommendation:

1. **Look and layout** (recommended): a visual design, side navigation grouped by area (network, firewall, VPN, system), cards, consistent forms and buttons, light and dark, usable on a phone; the same features and the same API. **Chosen.**
2. Navigation and flow: keep the look; regroup the tabs, one edit, plan and apply bar on every screen, clearer errors.
3. Both, in stages.
4. Something specific.

## Decision

As option 1. Nothing the page can do changes, and no API route changes.

## Actions

- [ ] Spec and build: the page's layout (R-API-35).
