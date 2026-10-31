#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# The regression steps of CI, run INSIDE the Arch container from the repository root:
#   docker run --rm -v "$PWD:/src" -w /src archlinux:latest sh packaging/ci/regress.sh check|provider|freshness|vuln|python|all
# Nothing here touches the rig or needs the network beyond the package mirrors and the Go module proxy (vuln also needs vuln.go.dev).
set -eu
step=${1:-all}
pacman -Syu --noconfirm --needed base-devel go git python python-yaml python-pytest >/dev/null
git config --global --add safe.directory /src

check()     { make check; }
provider()  { make check-provider; }
freshness() { python3 tools/testmap.py --check; python3 tests/rig/genwf.py --check; }
vuln()      { make vuln; }
python_tests() {
  # test_rig_dmzd.py and the two deselected tests need a built dmzctl under /var/lib/dmz-rig and the formula's `dmz` Python module, which a
  # clean container does not have (they fail the same way on a clean checkout); everything else in tests/ runs.
  python3 -m pytest tests -q --ignore=tests/test_rig_dmzd.py \
    --deselect tests/test_rig_suite.py::Configs::test_every_generated_config_validates \
    --deselect tests/test_rig_suite.py::SpoofProbes::test_the_rendered_chain_matches_these_patterns
}
case "$step" in
  check) check ;; provider) provider ;; freshness) freshness ;; vuln) vuln ;; python) python_tests ;;
  all) check; provider; freshness; python_tests ;;
  *) echo "usage: $0 check|provider|freshness|vuln|python|all" >&2; exit 2 ;;
esac
