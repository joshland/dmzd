# report-184: `dmzctl links legacy --move` refuses with "the key links is in both node.yml and dmzd.yml" on a node that has its roles

**Status:** fixed in 2.5.39
**Found:** 2026-12-31, a shared-ha field unit on 2.5.38, moving a `links:` left in dmzd.yml (Q-CFG-17) after the schema 3 upgrade.
**Issue:** -
**Area:** `dmzctl links legacy`
**Requirements:** R-CLI-124, R-MIG-28 (the `links` step names this command)
**Severity:** medium: the one manual migration step cannot be done by its command on a node with roles in node.yml (every working node);
nothing is changed (the command checks before it writes).

## What happens

`dmzctl links legacy --move` puts the links into node.yml and, before writing, renders node.yml beside dmzd.yml to check the result. With
roles in node.yml that render merges the two files, and dmzd.yml at that moment still holds `links:`, so the merge refuses: "the key links
is in both node.yml and dmzd.yml: it belongs in node.yml, remove it from dmzd.yml". A node.yml without roles takes another path (links
only, no merge), which is why the existing test passed.

## Expected

The check renders node.yml with the links beside dmzd.yml as it will be after the move, without its links.

## Fix

`env.renderWith(node, main)` renders beside given dmzd.yml text; `--move` passes dmzd.yml with `links:` already dropped.
TestLinks_RCLI124_LegacyMoveBesideRoles fails on the old code with the field message and passes on the fix.
