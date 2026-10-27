#!/usr/bin/env python3
"""Resolve many configs with the formula's model.resolve in one process (oracle of internal/model's differential test).

  pymodel.py [--formula DIR] FILE...   one JSON line per file: {"file": F, "model": {...}} or {"file": F, "invalid": true} or {"file": F, "crash": "<exception>"}

The model is every dataclass field plus the derived properties the renderers use; addresses and networks are text, tuples lists.
DIR defaults to $FORMULA, then ../dmz-formula.
"""
import dataclasses
import ipaddress
import json
import os
import sys

args = sys.argv[1:]
formula = os.environ.get("FORMULA") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "dmz-formula")
if args[:1] == ["--formula"]:
    formula, args = args[1], args[2:]
sys.path.insert(0, os.path.abspath(formula))
import yaml  # noqa: E402
from dmz import model as M  # noqa: E402
from dmz import schema  # noqa: E402

# Properties of the formula's classes that renderers read (R-CFG-29 to R-CFG-45).
PROPS = {
    "Lan": ["service_ip", "networks"],
    "Dns": ["retain_hours"],
    "Ha": ["is_primary"],
    "Policy": ["has_internet", "internet_full"],
    "Peer": ["site", "networks"],
    "Tunnel": ["key_dir", "networks"],
    "Namespace": ["host_ip", "ns_ip", "veth_host", "unit"],
}


def conv(o):
    if dataclasses.is_dataclass(o) and not isinstance(o, type):
        out = {}
        for f in dataclasses.fields(o):
            if f.name == "raw":
                continue
            out[f.name] = conv(getattr(o, f.name))
        for p in PROPS.get(type(o).__name__, []):
            out[p] = conv(getattr(o, p))
        if isinstance(o, M.Wan):
            out["tunnel_name"] = M.tunnel_name(o)
        if isinstance(o, M.Rule):
            out["describe"] = o.describe()
        if isinstance(o, M.Model):
            out["lan_networks"] = conv(o.lan_networks)
            out["ipv6_on"] = o.ipv6_on
            out["dhcp_lans"] = [l.zone for l in o.dhcp_lans()]
            out["wan_addresses"] = conv(o.wan_addresses)
            out["nat_source"] = conv(o.nat_source)
            out["uses_bird"] = o.uses_bird
        return out
    if isinstance(o, (list, tuple)):
        return [conv(x) for x in o]
    if isinstance(o, (ipaddress.IPv4Address, ipaddress.IPv6Address, ipaddress.IPv4Network, ipaddress.IPv6Network,
                      ipaddress.IPv4Interface, ipaddress.IPv6Interface)):
        return str(o)
    return o


for path in args:
    with open(path) as fh:
        cfg = yaml.safe_load(fh)
    if schema.validate(cfg):
        print(json.dumps({"file": path, "invalid": True}))
        continue
    try:
        print(json.dumps({"file": path, "model": conv(M.resolve(cfg))}))
    except Exception as ex:  # a validated config the formula cannot resolve
        import traceback
        tb = traceback.extract_tb(ex.__traceback__)[-1]
        print(json.dumps({"file": path, "crash": f"{type(ex).__name__}: {ex} ({os.path.basename(tb.filename)}:{tb.lineno})"}))
