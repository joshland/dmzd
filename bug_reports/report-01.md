# report-01: Numbers and booleans accepted in string fields reach the output with their YAML type

- **Status:** fixed (2026-10-27, formula)
- **Found:** 2026-10-27, while porting the renderers to Go (differential tests of dmzd against the formula)
- **Area:** validation (02), model (01 section 4), renderers kea (05) and vpn (08)
- **Requirements:** R-CFG-4 (types: "an address, network, MAC, name or path key is converted with `str()` before it is checked"), R-VAL-5, Q-CFG-3
- **Severity:** low for real configs (a name that is only digits is unusual); it makes output depend on how a value was quoted

## What happens

Keys that are names or text are checked after `str()`. A YAML integer or boolean therefore passes where its text passes the pattern
(`hostname: 123`, `lan.domain: 12345`, a reservation `hostname: 12345`, a peer `name: 12345`). The model then keeps the value with its YAML
type and renderers write it as it is:

- `lan.domain: 12345` and a reservation `hostname: 12345` give `"data": 12345` (a JSON number) in `/etc/kea/kea-dhcp4.conf`; written as `"12345"`
  in the config, the same value gives `"data": "12345"`.
- a peer `name: 12345` gives a JSON number in `/etc/dmz/vpn/<ns>.json`.
- `ha.auth_pass_file: true` and similar reach the model as a boolean.

Quoted and unquoted spellings of the same text give different files. Kea and the consumers of the VPN JSON expect strings.

## Expected

Q-CFG-3 (decided 2026-10-27): "String keys accept only strings; boolean keys accept only true and false." So `lan.domain: 12345` is an error at
validation, with the key's usual type error, and never reaches a renderer. The JSON Schema already says so (R-CFG-46 notes that it is stricter
than the formula "in two points only: null and non-string scalars").

The error text for a non-string in a string key has to be fixed in the spec first (suggested: `must be a string`, one row for all such keys,
or the key's existing text), with an error golden per distinct key family (hostname, domain, name, path, MAC, address).

## Reproduction

```
python3 - <<'PY'
import sys, yaml; sys.path.insert(0, '.')
from dmz import schema, model
from dmz.render import kea
cfg = yaml.safe_load(open('examples/gateway-dns-site.yml'))
cfg['lan']['domain'] = 12345
print(schema.validate(cfg))             # []
m = model.resolve(cfg)
print(repr(m.lan.domain))               # 12345 (int)
PY
```

## Where in the code

`dmz/schema.py` string checks use `str(value)` (for example `DOMAIN_RE.match(str(lan_domain))`, `HOSTNAME_RE.match(str(h))`); `dmz/model.py`
`resolve` copies the raw value; `dmz/render/kea.py` and `dmz/render/vpn.py` serialise it with `json.dumps`.

## Fix and test

1. Spec: state the rule once in 01 R-CFG-4 and 02 (a string key given a non-string is refused), per Q-CFG-3.
2. `schema.py`: refuse non-strings in every key the spec lists as a string; keep the `str()` conversion only for parsing.
3. Tests: error goldens for the families above; `tests/test_json_schema.py` already expects the stricter behaviour, so make both agree.
4. Regenerate goldens only if an example uses a non-string (none does).

## dmzd meanwhile

dmzd stores these values as strings (`internal/model`) and therefore writes `"12345"`. Its differential tests skip exactly these mutations
(`dnsTypedStringGap` in `internal/render/dns_diff_test.go`, a regular expression in `internal/render/vpn_diff_test.go`). When the formula
refuses them, the skips are removed and the refusal is checked by the error goldens. dmzd's validator will refuse them as part of the Q-CFG-3
deviation (see `docs/dev/DEVIATIONS.md` when it is written) if the formula is not fixed first.

## Related decisions

Q-CFG-3 (decided), Q-PAR-1, Q-SCOPE-2.
