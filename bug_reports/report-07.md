# report-07: matched LAN zones 2..n are not in the expected-NIC list, so they are neither renamed nor name-checked

- **Status:** fixed on feature/next-release (ExtrasFromModel lists every LAN zone; TestLink_RLINK4_AllMatchedLanZones); no rig proof needed beyond phase D1
- **Found:** 2026-11-11, spec review (docs/old-docs/fable-spec difference report, 6.3) of R-LINK-4's own text
- **Area:** apply, links (R-LINK-4, R-LINK-5, R-LINK-6)
- **Requirements:** R-LINK-4 (now `built, gap`), R-LINK-5 (rename step), the name check of the network step
- **Severity:** low to medium: a second or later LAN zone that is matched by MAC (or kernel name) keeps its kernel name when the rename step runs, and the
  "these interfaces are not present" check never covers it; the networkd files for it are rendered and then match nothing, or the wrong NIC, on a box whose names differ.

## What happens

`internal/apply/options.go:99` builds the list with `add(m.Lan0().Link, m.Lan0().Name)` only. A document with several LAN zones (`lan:` as a list, R-VAL-389) that
matches zones 2..n by `mac` or `name` gets no `{name, mac, match_name}` entry for them. R-LINK-5 (rename) and the name check read this list, so for those zones
nothing is renamed and nothing is checked. The list is the same one the apply engine inherited, so the behaviour is also in the formula.

Not yet run as a failing test: found by reading the code and the spec. The first step of the fix is to write the test below and watch it fail.

## Expected

R-LINK-4 lists every matched LAN zone, in zone order, after the first (the text of the old spec said a reimplementation "should add matched LAN zones 2..n").
A zone that rides a declared link (`via`) is not listed, as for zone 1.

## Reproduction

`reference/examples/gateway-multi-lan.yml` with its second zone changed from a declared link to `match: {mac: "aa:bb:cc:dd:ee:04"}`: `extrasOf(...).Links`
has the WAN, zone 1 and the declared ethernet links, and no entry for zone 2.

## Where in the code

`internal/apply/options.go` lines 80 to 110 (`add(m.Lan0()...)`); `m.Lans` holds the other zones.

## Fix and test

Loop over `m.Lans` (after zone 1, before the HA interface or after it: keep the order the spec fixes, WAN, LAN zones, HA, declared links, and say so in R-LINK-4).
Test first: `TestLink_RLINK4_AllMatchedLanZones` in `internal/apply/req_link_test.go`, with the multi-LAN document above; it fails on the old list. The `links` key of
`plan.json` in the golden of any example with a matched second zone changes: regenerate, log it in docs/dev/GOLDEN-CHANGES.md and docs/dev/DEVIATIONS.md. Move R-LINK-4 to `built`.

## Related decisions

None yet; the order of the new entries is the only choice (the spec says WAN, first LAN, HA, then declared links).
