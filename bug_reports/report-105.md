# report-105: on a box with the two files, every Terraform plan after an apply shows a change

- **Status:** fixed in 2.1.25 (R-API-24)
- **Found:** 2026-12-06, rig-2 run 1291 (phase T, TF.idempotent, on 2.1.24)
- **Area:** the Terraform provider, `dmz_config` Read (terraform/internal/provider/config_resource.go)
- **Requirements:** R-API-24 (new), R-CFG-58, R-CFG-60
- **Severity:** medium for a Terraform-managed box: `plan` is never clean, so drift detection and `-detailed-exitcode` are useless, and every `apply`
  re-applies the same document

## What happens

The rig applies `yamlencode(...)` of the box's own document. Until 2.1.10 the box stored the text verbatim in gateway.yml and served it back, so the
provider's Read found the same text. Since the two files (R-CFG-58, 2.1.10) the daemon splits what it saves and `GET /v1/config` serves the merge,
re-encoded; Read put that text in the state and the next plan showed "1 to change".

## Fix and test

Read keeps the state's text while the box's document is the same YAML data (`sameDocument`, gopkg.in/yaml.v3 in the provider module, DEPS.md).
Test: TestSameDocument_RAPI24_LayoutIsNotAChange. The rig's TF.idempotent is the end-to-end check.
