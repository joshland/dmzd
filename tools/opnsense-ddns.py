#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Print `dmzctl ddns add` commands for the dynamic DNS entries of an OPNsense (or pfSense) config.xml.

    umask 077; tools/opnsense-ddns.py config.xml > ddns.sh
    less ddns.sh; sudo sh ddns.sh; shred -u ddns.sh

Reads both lists: the DynDNS plugin's accounts (OPNsense/DynDNS/accounts/account) and the legacy list (dyndnses/dyndns, which also
holds zoneid and ttl; a name in both lists is added once, from the first). Every enabled Route53 (service aws or route53) and Cloudflare entry becomes one `dmzctl ddns add ... --no-apply`
per host name, with the zone and TTL the export holds; one `dmzctl apply` closes the script, so the set is one change with one
rollback window. Each entry gets its own secret file in /etc/dmz/ddns/ (<provider>-<first label of the name>.secret), because each
OPNsense entry keeps its own key. When the export holds the entry's credentials (Route53: username and password, written as
ACCESS_KEY_ID:SECRET_ACCESS_KEY; Cloudflare: the password as the API token), the script writes the file itself (mode 0600, umask 077);
when it does not, a `dmzctl secret set` line asks for the key when the script runs. The HE tunnel update is dmzd's 6in4 `update`
(not here); every other provider is printed as a comment. The gateway.yml needs schema_version: 2 (docs/admin/DDNS.md).

The script then holds credentials: keep it mode 0600 and delete it after use. --no-secrets never copies a credential and asks for every
key instead. Stdlib only; reads the file, changes nothing.
"""
import base64
import binascii
import re
import shlex
import sys
import xml.etree.ElementTree as ET

ROUTE53_ZONE = re.compile(r"^(/hostedzone/)?[A-Z0-9]{1,32}$")
CLOUDFLARE_ZONE = re.compile(r"^[0-9a-f]{32}$")


def text(el, tag):
    c = el.find(tag)
    return (c.text or "").strip() if c is not None else ""


def provider(service):
    if service == "aws" or service.startswith("route53"):
        return "route53"
    if service == "cloudflare":
        return "cloudflare"
    return ""


def legacy_password(p):
    """The legacy list may keep the password base64-encoded; take the decoded form only when it is printable text."""
    try:
        d = base64.b64decode(p, validate=True).decode("ascii")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return p
    return d if d and d.isprintable() else p


def entries(root):
    """Yield dicts: service, hosts, descr, zone, ttl, user, password, where."""
    for a in root.findall("./OPNsense/DynDNS/accounts/account"):
        if text(a, "enabled") == "1":
            yield {"service": text(a, "service"), "hosts": text(a, "hostnames"), "descr": text(a, "description"), "zone": "",
                   "ttl": "", "user": text(a, "username"), "password": text(a, "password"), "where": "plugin"}
    for d in root.findall("./dyndnses/dyndns"):
        if d.find("enable") is not None:
            yield {"service": text(d, "type"), "hosts": text(d, "host"), "descr": text(d, "descr"), "zone": text(d, "zoneid"),
                   "ttl": text(d, "ttl"), "user": text(d, "username"), "password": legacy_password(text(d, "password")), "where": "legacy"}


def secret_name(prov, host, used):
    label = re.sub(r"[^a-z0-9-]", "-", host.split(".")[0].lower()).strip("-") or "name"
    base = f"{prov}-{label}"
    name, n = base, 1
    while name in used:
        n += 1
        name = f"{base}-{n}"
    used.add(name)
    return f"/etc/dmz/ddns/{name}.secret"


def main(argv):
    args = [a for a in argv[1:] if a != "--no-secrets"]
    with_secrets = "--no-secrets" not in argv[1:]
    if len(args) != 1:
        print(__doc__.strip().split("\n\n")[1], file=sys.stderr)
        return 2
    try:
        root = ET.parse(args[0]).getroot()
    except (OSError, ET.ParseError) as e:
        print(f"cannot read {args[0]}: {e}", file=sys.stderr)
        return 2
    out = ["#!/bin/sh", f"# dmzd ddns entries from {args[0]} (tools/opnsense-ddns.py). Review, then: sudo sh <this file>", "set -e"]
    if with_secrets:
        out += ["umask 077", "install -d -m 0700 /etc/dmz/ddns"]
    used, adds, written = set(), 0, 0
    seen = {}  # name -> where it was first added: a name in both lists (the plugin and the legacy one) is added once, the first wins
    for e in entries(root):
        if e["service"].startswith("he-net-tunnel"):
            continue
        hosts = [h for h in re.split(r"[,\s]+", e["hosts"]) if h]
        dup = [h for h in hosts if h.lower().rstrip(".") in seen]
        for h in dup:
            out.append(f"# {h}: also in the {e['where']} list ({e['service']}); already added from the {seen[h.lower().rstrip('.')]} list above, so skipped here")
        hosts = [h for h in hosts if h not in dup]
        if not hosts and dup:
            continue
        label = f"{e['service']}: {', '.join(hosts) or '(no host name)'}" + (f" ({e['descr']})" if e["descr"] else "")
        prov = provider(e["service"])
        if not prov:
            out.append(f"# NOT KEPT by dmzd yet, keep updating it another way: {label}")
            continue
        out.append(f"\n# {label} [{e['where']} list]")
        sf = secret_name(prov, hosts[0] if hosts else "name", used)
        zone = e["zone"]
        ok_zone = zone and (ROUTE53_ZONE.match(zone) if prov == "route53" else CLOUDFLARE_ZONE.match(zone))
        if zone and not ok_zone:
            out.append(f"# zone {zone!r} is not a {prov} zone id: left out (looked up from the name)")
        ttl = ""
        if e["ttl"]:
            lo = 60 if prov == "cloudflare" else 30
            if e["ttl"].isdigit() and lo <= int(e["ttl"]) <= 86400:
                ttl = e["ttl"]
            else:
                out.append(f"# ttl {e['ttl']!r} is outside {lo} to 86400: left out (300)")
        for h in hosts:
            seen[h.lower().rstrip(".")] = e["where"]
            cmd = ["dmzctl", "ddns", "add", h, "--provider", prov, "--secret-file", sf]
            if ok_zone:
                cmd += ["--zone", zone]
            if ttl and ttl != "300":
                cmd += ["--ttl", ttl]
            out.append(shlex.join(cmd + ["--no-apply"]))
            adds += 1
        if prov == "cloudflare" and e["user"]:
            out.append("# this entry uses an email and a global API key; dmzd needs an API token (Zone:Read, DNS:Edit): make one in the dashboard")
        cred = f"{e['user']}:{e['password']}" if prov == "route53" else e["password"]
        if with_secrets and e["password"] and (prov == "route53" and e["user"] or prov == "cloudflare" and not e["user"]):
            out.append(f"printf '%s\\n' {shlex.quote(cred)} > {sf}   # from the export")
            out.append(f"chmod 600 {sf}")
            written += 1
        else:
            what = "ACCESS_KEY_ID:SECRET_ACCESS_KEY" if prov == "route53" else "the API token"
            out.append(f"echo 'paste {what} for {sf}'")
            out.append(f"dmzctl secret set {sf}")
    if adds:
        out.append("\ndmzctl apply")
        out.append("dmzctl ddns update")
        out.append("dmzctl ddns status")
    else:
        out.append("# no Route53 or Cloudflare entry in the export: nothing to add")
    print("\n".join(out))
    if written:
        print(f"warning: the script holds {written} credential(s) from the export; keep it mode 0600 and delete it after use "
              "(--no-secrets asks for them instead)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
