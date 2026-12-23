# report-181: a declared ethernet link's `match.name` took any text

**Status:** fixed in 2.5.31 (TestText_RSEC57_Report181_LinkMatchName)
**Found:** 2026-12-23, while the link snippets were moved to node.yml (Q-CFG-17) and changed to match the NIC by name
**Issue:** -
**Area:** validation (`internal/validate/links.go`)
**Requirements:** R-SEC-57, R-LINK-1
**Severity:** medium: the text reaches the rendered `.link` file; the migrator writes this key for every `--nic` (R-MIG-26)

## What happens

R-SEC-57 gives `match.name` a character class (1 to 15 letters, digits, `-`, `_`, `.`, `:`). The WAN's, a LAN's, an uplink's and a bond or bridge
member's `match.name` were checked against it. A declared `kind: ethernet` link's `match.name` was not: `links: [{name: trunk0, match: {name: "ens16$(x)"}}]`
validated. No example and no snippet matched a link by name, so the injection test never tried the field.

## Fix

The ethernet link's `match.name` is checked like the others (`links[0].match.name: must be an interface name: ...`). The snippets now match links by name,
so TestSnippets_RCFG63_AllValidate tries the field too.
