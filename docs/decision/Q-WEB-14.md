---
id: Q-WEB-14
title: "A web interface for home users on a running box: where it runs, how they log in, secrets, reach, and the API it needs"
status: open
raised: 2026-12-14
decided:
decider: owner
blocks: []
spec: [spec/api.md, spec/webbs.md, spec/security.md]
related: [Q-API-1, Q-API-2, Q-WEB-4, Q-WEB-7, Q-WEB-12, Q-SEC-8]
superseded_by:
kind:
---

# Q-WEB-14: A web interface for home users on a running box

Decision: Not decided.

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

Not decided.

## Actions

- [ ] Spec: the requirements in api.md, webbs.md and security.md for the chosen options.
- [ ] Build on the `ui-dev` branch, with the demo server over `examples/` for the owner's review.
