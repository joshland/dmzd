# report-159: `publish` did not start when v2.5.9 was published, and its Run workflow form had no field for the tag

**Status:** fixed (the form); the event is worked around by dispatching by hand
**Found:** 2026-12-17, publishing v2.5.9 (Forgejo 17.0.2+gitea-1.22.0)
**Area:** release workflows (`.forgejo/workflows/*.yml`)
**Requirements:** none (CI); docs/ci/FORGEJO-SETUP.md section 4
**Severity:** high for a stable release: the registries stay empty and the documented fallback could not be used from the web page

## What happens

1. The owner published the signed v2.5.9 draft at 19:07. No `publish` run started: the `release: published` event did not reach Actions
   (the workflow list says "The workflow has no runs yet"). FORGEJO-SETUP.md had this marked unverified.
2. The fallback, Actions > publish > Run workflow, showed "Invalid input type """ under the input's description and no text field; pressing
   Run workflow answered "Require value for input ...". No workflow in the repository gave its `workflow_dispatch` inputs a `type:`; Forgejo 17
   draws each input from its type. Dispatch through the API (`tests/rig/ci_run.py`) never needed the type, which is why the rig workflows worked.

## Expected

The owner can run `publish` from the web page with the tag.

## Fix and test

Every `workflow_dispatch` input that had no type now says `type: string` (26 files; the generated rig suites through `tests/rig/genwf.py`).
`tests/test_ci_workflows.py::Workflows::test_every_dispatch_input_has_a_type` fails on the old files. The form reads the workflow from the ref
chosen in it, so a tag made before this fix (v2.5.9 included) still shows the broken form: pick branch `master` and give the tag as the input;
`publish` checks out the tag, so it publishes the tag's files either way.

Why the release event was not delivered is not known; it is not investigated here (it needs the server's logs). The docs now say to dispatch by hand.
