---
id: Q-PKG-7
title: "Trust model for the Arch registry packages: Forgejo's repository key, certified by the master"
status: decided
raised: 2026-11-18
decided: 2026-11-18
decider: owner
blocks: [installing from pacman on the test nodes, the final public release]
spec: [dmzd:docs/ci/signing/README.md, dmzd:docs/ci/signing/PLAN.md, dmzd:packaging/keys/README.md]
related: [Q-PKG-6]
kind: project
superseded_by:
---

# Q-PKG-7: Trust model for the Arch registry packages

## Question

Whose signature does pacman check on packages from the Forgejo Arch registry, and what does dmzd upload there?

## Context

- Forgejo's Arch registry signs every uploaded package and its database with its OWN repository key (RSA 4096, fingerprint `22D333108EE6BE1EA7A4A4214480564A7CB251A9`, "Firewallers (Arch Package signature only)", public key at `/api/packages/Firewallers/arch/repository.key`). A bare `.sig` upload to that endpoint is rejected (HTTP 400 "not supported compression"): the endpoint unpacks every upload as a package. The `.sig` files of `release.sh registry` therefore failed there; they do work in the generic registry and as release assets.
- The owner asked: "Don't I need to provide a signature for the repo key?" Answer: yes, certify it with the master key, so a client that trusts the master trusts the registry key through it.
- The owner certified the registry key with the master `E9FF47BC0B1C2A699DC179B866880E418BC31AE3` (`packaging/keys/forgejo-repo-certified.asc`).
- `packaging/keys/dmzd-trusted` held `FINGERPRINT:4:`. In gpg ownertrust 4 is MARGINAL, 5 is FULL, 6 is ultimate. With `:4:` the keys the master certifies (the registry key, the CI testing key) are only marginal after `pacman-key --populate` (marginals-needed 3) and pacman's default SigLevel rejects marginal.

## Decision

Owner (2026-11-18): "Approved" (to the combined change: the key merge, the `:5:` fix, the release.sh change and this record).

1. Testing and stable Arch registry packages are signed by Forgejo's repository key. The owner's master key has certified that key, and it ships in `dmzd-keyring` (merged into `packaging/keys/dmzd-keyring.asc`; the standalone certified file stays as its source). It is NOT in `dmzd-trusted`: it is valid only through the master's certificate.
2. The stable release's own signature stays the strong guarantee: the hardware release key signs the draft's assets (`sign-release.sh`), and `publish.yml` checks it against `DMZD_RELEASE_FPR`. Adding keys to the keyring does not change who that check accepts (it pins the primary fingerprint).
3. The CI key's per-package `.sig` files are no longer uploaded to the Arch registry. They are still made and still go to the generic registry and the release assets, where they work.
4. `dmzd-trusted` holds `:5:` (FULL), so the registry key and the CI testing key verify as full after `pacman-key --populate dmzd`.
5. Consequence: if Forgejo's repository key is regenerated or lost, the owner must certify the new key and release a new `dmzd-keyring`. A client trusts whatever a compromised registry signs with its key; only the stable release signature (item 2) is independent of the registry.

## Actions

- [x] `packaging/keys/dmzd-trusted` to `:5:`; `tools/dmzd-keygen.sh`, the PKGBUILD and the READMEs corrected (test: `tests/test_signing_keys.py`, fails with `:4:`).
- [x] Registry key merged into `dmzd-keyring.asc`; `dmzd-keyring` pkgver 20261119.
- [x] `release.sh registry` uploads no `.sig` to the Arch registry (test: `test_registry_never_sends_a_sig_to_the_arch_registry_but_keeps_it_in_generic`).
- [ ] Owner: release `dmzd-keyring` 20261119, then install on a clean Arch box (needs root; not run by the change).
