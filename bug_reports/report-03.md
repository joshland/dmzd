# report-03: `firewall.wan_to_local: null` and `lan_to_local: null` validate, then `resolve` crashes

- **Status:** fixed (2026-10-27, formula)
- **Found:** 2026-10-27, differential test of dmzd's model against `model.resolve`
- **Area:** model (01 section 4), validation (02)
- **Requirements:** R-CFG-3 (null values), R-CFG-45 (firewall values), R-VAL-349 to R-VAL-351
- **Severity:** low to medium: a null list is easy to write (an empty `wan_to_local:` line); the apply fails with a traceback after validation said OK

## What happens

```
firewall:
  wan_to_local:        # null
```

`validate` accepts it: R-VAL-349 only refuses a non-null non-list, and the service loops see no entries. `model.resolve` then evaluates
`list(f.get("wan_to_local", ["icmp"]))` (`dmz/model.py:645`, and `lan_to_local` at line 646). The key is present, so the default is not used,
and `list(None)` raises

```
TypeError: 'NoneType' object is not iterable
```

after `validate` reported no problem. R-CFG-3 describes null for many keys but does not list these two.

## Expected

Q-CFG-2 (decided 2026-10-27): "A null value is an error at every key, in the formula and in dmzd." So both keys given as null are refused at validation
with the key's list error, the same text as any other wrong type:

```
firewall.wan_to_local: must be a list
firewall.lan_to_local: must be a list
```

(R-VAL-349's condition changes from "not null and not a list" to "present and not a list".) `resolve` then never sees a null there. If the owner
prefers "null means absent" for these two keys instead, say so in Q-CFG-2's record and R-CFG-3; `resolve` must then use the default.

## Reproduction

```
python3 - <<'PY'
import sys, yaml; sys.path.insert(0, '.')
from dmz import schema, model
cfg = yaml.safe_load(open('examples/gateway-standalone.yml'))
cfg.setdefault('firewall', {})['wan_to_local'] = None
print(schema.validate(cfg))     # []
model.resolve(cfg)              # TypeError: 'NoneType' object is not iterable
PY
```

## Where in the code

`dmz/schema.py` (the `for key, allowed in (("wan_to_local", ...), ("lan_to_local", ...))` loop: `if v is None: continue`); `dmz/model.py`
lines 645 and 646.

## Fix and test

1. Spec: change R-VAL-349 (and R-CFG-3's list of keys) to match Q-CFG-2.
2. `schema.py`: treat a present null like any other non-list for these two keys (Q-CFG-2 does this for every key; this report is one instance of
   it, so the fix can ride on the general null change).
3. Error goldens: `fw-wan-to-local-null`, `fw-lan-to-local-null`.
4. Add both keys to the mutation tests that require "valid means resolvable".

## dmzd meanwhile

dmzd's `Resolve` reads a null in either key as absent (the default applies) so that it never crashes; the differential test skips those cases
(it logs "formula resolve crashes (N configs)"). When Q-CFG-2 is implemented in dmzd's validator, null is refused there and the special case in
`internal/model/resolve.go` goes away.

## Related decisions

Q-CFG-2 (decided), Q-PAR-1, Q-SCOPE-2.
