#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Print `dmzctl dhcp reserve` commands for the host reservations in a Kea DHCPv4 config.

    tools/kea-reservations.py [/etc/kea/kea-dhcp4.conf] > reserve.sh
    less reserve.sh; sudo sh reserve.sh

Reads global reservations and those under subnet4[] and shared-networks[].subnet4[]. Every
command gets --no-apply and one `dmzctl apply` closes the script, so the whole set is one change
with one rollback window. A reservation without hw-address (client-id, duid, circuit-id only) or
without ip-address cannot be expressed and is printed as a comment. A missing hostname becomes
host-<a>-<b>-<c>-<d>. `dmzctl dhcp reserve` refuses duplicates and works on the mapping form of
`lan:` only (docs/spec/cli.md). Kea's comments (#, //, /* */) are allowed; <?include?> is not followed.
Stdlib only; reads the file, changes nothing.
"""
import json
import re
import shlex
import sys


def strip_comments(text):
    """Drop #, // and /* */ comments outside JSON strings (Kea accepts all three)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c == "#" or text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out)


def reservations(conf):
    """Yield (where, reservation) for every reservation in the Dhcp4 section."""
    d4 = conf.get("Dhcp4", conf)
    for r in d4.get("reservations", []):
        yield "global", r
    subnets = list(d4.get("subnet4", []))
    for net in d4.get("shared-networks", []):
        subnets += net.get("subnet4", [])
    for s in subnets:
        where = f"subnet {s.get('subnet', '?')} (id {s.get('id', '?')})"
        for r in s.get("reservations", []):
            yield where, r


HOST_OK = re.compile(r"[^a-z0-9-]+")


def hostname(r, ip):
    h = (r.get("hostname") or "").strip().lower().split(".")[0]
    h = HOST_OK.sub("-", h).strip("-")
    return h or "host-" + ip.replace(".", "-")


def main(argv):
    path = argv[1] if len(argv) > 1 else "/etc/kea/kea-dhcp4.conf"
    try:
        with open(path, encoding="utf-8") as f:
            conf = json.loads(strip_comments(f.read()))
    except (OSError, ValueError) as e:
        print(f"kea-reservations: {path}: {e}", file=sys.stderr)
        return 1
    print(f"#!/bin/sh\n# from {path}: review, then run with sudo\nset -e")
    made = skipped = 0
    last = None
    for where, r in reservations(conf):
        if where != last:
            print(f"\n# {where}")
            last = where
        mac, ip = r.get("hw-address"), r.get("ip-address")
        if not mac or not ip:
            ident = {k: v for k, v in r.items() if k in ("hostname", "hw-address", "client-id", "duid", "circuit-id", "flex-id", "ip-address")}
            print(f"# skipped (needs hw-address and ip-address): {json.dumps(ident)}")
            skipped += 1
            continue
        host = hostname(r, ip)
        print("dmzctl dhcp reserve --no-apply --host {} --mac {} --ip {}".format(*map(shlex.quote, (host, mac.lower(), ip))))
        made += 1
    if made:
        print("\ndmzctl apply")
    print(f"kea-reservations: {made} commands, {skipped} skipped", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
