---
id: Q-WEB-14
title: "A web interface for home users on a running box: where it runs, how they log in, secrets, reach, and the API it needs"
status: decided
raised: 2026-12-14
decided: 2026-12-14
decider: owner
blocks: []
spec: [spec/api.md, spec/webbs.md, spec/security.md]
related: [Q-API-1, Q-API-2, Q-WEB-4, Q-WEB-7, Q-WEB-12, Q-SEC-8]
superseded_by:
kind:
---

# Q-WEB-14: A web interface for home users on a running box

Decision: 1 A (grow /ui/ on the API), 2 web-only users, 3 A, 4 WAN listener allowed only with an IP or CIDR allow-list, 5 A.

## Question

Owner, 2026-12-13, verbatim: "we need to work on a web-interface. Webbs has a basic theme, I will try to get one from kaleb who worked on it. Let's start with the categories of configuration that the firewall permits. We expect people to use CLI and Terraform to manage the firewall, but I want to enable a web-user to operate simple firewalls at home."

The categories are drafted in [web-home.md](../dev/design/web-home.md): tier 1 everyday (overview, devices and reservations, port forwards, internet access per network, local names and blocking, DynDNS), tier 2 set up once (WAN, networks, WireGuard remote access, IPv6, access to the router, time and name, backup), tier 3 CLI and Terraform only (HA, links, BIRD, IPsec, SNAT, logging, ...). Five points decide how it is built.

## Context

Two pages exist, neither for this user. `dmzd-webbs` has the feature boxes and editors (R-WEB-67 to R-WEB-72) but serves first configuration only (Q-API-2). `/ui/` on the API (R-API-4, R-API-7) runs on a live box with plan, apply, confirm and rollback, but edits raw YAML and takes a pasted API token.

## Options

1. **Where it runs.**
   - A: grow `/ui/` on dmzd's API listener; webbs's boxes and editors become a shared library. One editor code base; the apply path with its rollback window is already there.
   - B: let `dmzd-webbs` run past provisioning. Amends Q-API-2; webbs then needs its own path to a live box's apply.
   - C: a new program. A third page to keep in step.
2. **Login.**
   - A: user name and password, a session cookie (HttpOnly, Secure, SameSite=Strict), a CSRF token, a lockout after failed tries; the password hash root-owned under `/etc/dmz`. New R-SEC requirements.
   - B: keep the API token, pasted once and kept in the browser. Unfriendly for a home user.
3. **Secrets in the browser.**
   - A: the box generates what it can (a WireGuard peer's key pair, shown once as a config file and a QR code, never stored in the page); a secret the user must type (the DynDNS password, the HE tunnel key) is write-only through `PUT /v1/secrets` (Q-SEC-4), never echoed. Amends Q-WEB-4 for this page.
   - B: no secret in the page; it shows the `dmzctl secret set` command (Q-WEB-4 as it is). The VPN and DynDNS boxes then cannot be finished from the page.
4. **Reach.**
   - A: LAN only, through the `api` service (R-API-8, tcp 8443), refused on the WAN (as R-API-8 now); dmzd's self-signed certificate until Let's Encrypt (R-ACME-5).
   - B: also an opt-in WAN listener. Exposes the login to the internet.
5. **The API it needs.** A read of the DHCP leases (the Devices page) and the WAN state for the overview.
   - A: add `GET /v1/leases` and a WAN block in `/v1/status`, read-only, scope `read`.
   - B: the page shows only configured reservations, no live devices.

A box marked `managed_by: terraform` (Q-WEB-7) gets the overview only under every option.

## Recommendation

1 A, 2 A, 3 A, 4 A, 5 A. One editor code base on the path that already applies safely; a login a home user can use; WireGuard peers without typing a key; nothing new on the WAN.

## Decision

Numbering: this record was raised in a local branch as Q-WEB-13 while another session raised its own Q-WEB-13 (NIC placeholders by device name) on the pushed master; it became Q-WEB-14 when the branches were joined, so the owner's words below say "q-web-13".

Owner (2026-12-14), verbatim: "q-web-13: 1. ok; 2. yes we want users which are dedicated to the web; 3. correct; 4. the admin shouold be allowed to add WAN listening.  Require an IP or CIDR if it's listening on WAN.; 5. yes, we want to have this information presentable."

1. **A.** The home pages grow from `/ui/` on dmzd's API listener; webbs's boxes and editors become a shared library.
2. **A, with web-only users.** The page logs in with a user name and password and a session cookie. These users exist only for the web: they are not Linux accounts and not API tokens, and they cannot log in over ssh or at the console.
3. **A.** The box generates what it can (a WireGuard peer's keys, shown once as a file and a QR code); a secret the user must type is write-only through `PUT /v1/secrets`, never echoed. This amends Q-WEB-4 for this page.
4. **A, plus an opt-in WAN listener.** LAN by default (R-API-8). The admin may add listening on the WAN, and such a listener requires an allow-list of IP addresses or CIDRs: the ruleset opens the port on the WAN only from those sources, and the validator refuses a WAN listener without one.
5. **A.** `GET /v1/leases` and the WAN state in `/v1/status`, read-only, scope `read`, presented on the overview and the Devices page.

## Actions

- [ ] Spec: requirements in api.md (the home pages, leases, WAN state, the WAN listener and its allow-list), security.md (web-only users, sessions, lockout) and webbs.md (the shared editors).
- [ ] The validator refuses a WAN listener without an allow-list; a golden test for the rendered WAN rule.
- [ ] Build on the `ui-dev` branch, with the demo server over `examples/` for the owner's review.
