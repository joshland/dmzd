# Public signing keys

Only PUBLIC material lives here. `tools/dmzd-keygen.sh` writes these files (docs/ci/signing/README.md); copy them in and commit:

| File | What |
|---|---|
| `dmzd-keyring.asc` | public keys: the master, its release subkey, the CI testing key, and Forgejo's registry key as the master certified it (below). `verify-signed.sh` imports it; the `dmzd-keyring` package ships it as `dmzd.gpg` |
| `dmzd-trusted` | `FINGERPRINT:5:` of the master key, the one line pacman-key needs to trust the master. In gpg ownertrust 4 is MARGINAL, 5 is FULL, 6 is ultimate: with `:4:` the keys the master certifies are only marginal and pacman refuses them |
| `forgejo-repo-certified.asc` | the source of the registry block inside `dmzd-keyring.asc`: Forgejo's Arch repository key (22D333108EE6BE1EA7A4A4214480564A7CB251A9) with the master's certification on it. Keep it; re-merge from it (docs/ci/signing/README.md, "The Forgejo registry key"). Its fingerprint is NOT in `dmzd-trusted`: it is valid only through the master's certificate |
| `dmzd-revoked` | optional: fingerprints of revoked keys, one per line |

No fingerprint is pinned in this directory on purpose. CI compares signatures against the org secret `DMZD_RELEASE_FPR`, so a change to these files
cannot change who is trusted. A public-key file that is replaced only makes verification fail.
