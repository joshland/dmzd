# Public signing keys

Only PUBLIC material lives here. `tools/dmzd-keygen.sh` writes these files (docs/signing/README.md); copy them in and commit:

| File | What |
|---|---|
| `dmzd-keyring.asc` | public keys: the master, its release subkey, the CI testing key. `verify-signed.sh` imports it; the `dmzd-keyring` package ships it as `dmzd.gpg` |
| `dmzd-trusted` | `FINGERPRINT:4:` of the master key, the one line pacman-key needs to trust the master |
| `dmzd-revoked` | optional: fingerprints of revoked keys, one per line |

No fingerprint is pinned in this directory on purpose. CI compares signatures against the org secret `DMZD_RELEASE_FPR`, so a change to these files
cannot change who is trusted. A public-key file that is replaced only makes verification fail.
