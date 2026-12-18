---
id: Q-WEB-19
title: "The web page's look and layout: the dmzd design, the classic look kept"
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

Decision: Navigation at the side, grouped by area; the dmzd design system of dmzd-webbs as the default look, the first new look kept as Classic; the same features and the same API.

## Question

Owner (2026-12-16), verbatim: "ok, this was merged into master, let's update, get a fresh branch from master and proceed with updating the overall ui"

Owner (2026-12-16), verbatim, after the first layout: "ok, there is a visual theme difference between dmzd-webbs. Can you confirm our current theme to be similar to dmzd?" and then "THe current theme is really nice.  Don't completely throw it away."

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

As option 1. Nothing the page can do changes, and no API route changes. After the first layout (2d86398a), the owner asked for the look of dmzd-webbs and to keep the new look: the page takes the dmzd design system (the same `tokens.css` and `dmzd-ui.css` as webbs, with a layer that keeps its rules) as the default, and the first look stays as **Classic**, chosen in the top strip and kept in the browser.

## Actions

- [x] Spec and build: the page's layout (R-API-35, 2d86398a).
- [x] Spec and build: the dmzd design as the default look, Classic kept (R-API-35).
- [x] The shield as the browser tab's icon. Owner (2026-12-16), verbatim: "Let's incorporate the little sheild sigil as the favicon".
