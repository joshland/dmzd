# dmzd

dmzd is the Go rebuild of the dmz firewall formula (`../dmz-formula`): `dmzd` renders and applies a firewall/router configuration, `dmzctl` is its CLI,
`dmz-client` the VPN client helper, `dmz-witness` the optional HA lease witness. Licence: GPL-2.0-only.

Start with [CLAUDE.md](CLAUDE.md) (rules), [docs/PLAN.md](docs/PLAN.md) (task order) and the formula's `docs/spec/` (the behaviour contract).

Start here: [docs/QUICKSTART.md](docs/QUICKSTART.md). Setting up a box and an HA pair: [docs/INSTALL.md](docs/INSTALL.md), [docs/BOOTSTRAP.md](docs/BOOTSTRAP.md) (`dmzctl bootstrap`), [docs/HA-SETUP.md](docs/HA-SETUP.md) and
[docs/KEY-ROTATION.md](docs/KEY-ROTATION.md). Decisions: [docs/OPEN-QUESTIONS.md](docs/OPEN-QUESTIONS.md).

Builds, CI and releases: [docs/CI.md](docs/CI.md) (what runs when), [docs/RELEASING.md](docs/RELEASING.md) (cut and publish a release),
[docs/FORGEJO-SETUP.md](docs/FORGEJO-SETUP.md) (the Forgejo settings the workflows need).

## Commands

- `make check`: gofmt, go vet, staticcheck, tests with `-race`. `make build`, `make test`, `make vuln` (govulncheck).
- `make sync-reference`: refresh `reference/` from the formula (`FORMULA=path`, default `../dmz-formula`); refuses when the formula's test data is uncommitted.
- `make golden`: the golden tests. They live in `internal/golden`: reference integrity (passes), and the render and error-golden harnesses, which skip per
  example until `golden.RenderFunc` / `golden.ErrorsFunc` are set by the implementation (T2, T4, T5).
- `tools/yamldump.py FILE...`: PyYAML's load of each file, the oracle of the loader's differential test.
- `tools/pyvalidate.py FILE...`: the formula's `validate` on many configs in one process, the oracle of the validator's differential test (`DMZ_DIFF_FULL=1` runs all ~13000 mutations).
- `DMZ_DIFF_ANSIBLE=1 go test ./internal/apply`: applies rendered plans with the formula's Ansible role and with dmzd's engine under a scratch root and compares the file trees (about 30 s per example; `DMZ_DIFF_FULL=1` runs all).
- `tools/pymodel.py FILE...`: the formula's resolved model (fields and derived properties) as JSON, the oracle of `internal/model`'s differential test.
- `tools/pyref.py render CONFIG OUTDIR` / `tools/pyref.py validate CONFIG`: what the formula does for any config (`--formula DIR` or `$FORMULA`).
