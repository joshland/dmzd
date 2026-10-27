# report-02: `wan.dns` (and similar iterated keys) given as a number or boolean crashes `validate`

- **Status:** fixed (2026-10-27, formula)
- **Found:** 2026-10-27, while building the differential tests of dmzd (the formula's `tools/pyrender.py` died for a whole batch)
- **Area:** validation (02)
- **Requirements:** R-VAL-16 (inputs on which the formula raises; "not built"), R-VAL-78, R-VAL-120, R-VAL-270, R-VAL-369, R-VAL-209
- **Severity:** medium: `dmzctl validate` and the apply print a traceback instead of the error list, on a plain typing mistake

## What happens

`validate` iterates some keys with `for x in d.get(key) or []`. A string iterates its characters and a mapping its keys (the documented quirk, 02
section 6.1), but a number or a boolean is not iterable, so Python raises:

```
wan:
  dns: 12345        # or: true
```

```
TypeError: 'int' object is not iterable          (dmz/schema.py:1417)
TypeError: 'bool' object is not iterable
```

The same happens for `lan.dns.forwarders`, a tunnel's `dns`, `firewall.port_forwards`, `lan.dhcp.reservations` and `ha.vip.secondary` with
`ha.wan.shared` (R-VAL-16 lists the numbers; a boolean `true` behaves the same). Nothing is reported to the user but the traceback.

## Expected

`validate` returns an error list and never raises (R-VAL-16: "a reimplementation shall return at least one error"). Expected text, the same
as the neighbouring list keys use: `<path>: must be a list`, for example

```
wan.dns: must be a list
lan.dns.forwarders: must be a list
firewall.port_forwards: must be a list
```

Strings and mappings keep their documented character-by-character and key-by-key behaviour only until that quirk is removed; this report does not
change it. The owner may prefer to refuse strings and mappings with the same text at the same time (then R-VAL-78 and the six rows of 6.1 change).

## Reproduction

```
python3 - <<'PY'
import sys, yaml; sys.path.insert(0, '.')
from dmz import schema
cfg = yaml.safe_load(open('examples/gateway-standalone.yml'))
cfg['wan']['dns'] = 12345
schema.validate(cfg)        # TypeError: 'int' object is not iterable
PY
```

## Where in the code

`dmz/schema.py` line 1417 (`for i, d in enumerate(wan.get("dns") or [])`) and the same idiom for `lan.dns.forwarders`, a tunnel's `dns`, the
reservations, the port forwards and `ha.vip.secondary` (in `check_ha_shared`). Also unhashable values in `to_local`, a vlan `parent`, a member
`link`, `wan.link`, `lan.link`, and the `dns:` check's tunnel scan (`peer.get` on a non-mapping), listed in R-VAL-16.

## Fix and test

1. One helper `iterate(path, value)` in `schema.py` that returns the entries of a list (or, while the quirk stays, a string's characters or a
   mapping's keys) and records `<path>: must be a list` for anything else; use it at every site above.
2. Error goldens: `wan.dns: 12345`, `wan.dns: true`, a forwarders number, a port-forwards number, reservations number, `ha.vip.secondary` number.
3. A test that feeds `validate` the mutation set of `tests/test_json_schema.py` with odd values at every key and requires "returns a list, no
   exception".
4. Move R-VAL-16 from "not built" to built, with the goldens as evidence.

## dmzd meanwhile

dmzd already returns at least one error for these inputs (`internal/validate`, `TestNoCrash_RVAL16`), currently `<path>: must be a list` for
the iterated keys and a generic `config: unsupported value (...)` from the panic guard for the unhashable cases. Once the formula's texts are
fixed, dmzd follows through a `reference/` sync; its differential tests today send the formula only configs that dmzd accepts, because one
crash aborts the whole `pyrender.py` batch.

## Related decisions

Q-CFG-3 (type strictness), Q-PAR-1, Q-SCOPE-2.
