#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Download the latest Zig release SOURCE tarball into zig-ref/zig-<version> (a local reference, git-ignored; the build does not need it).
#   tools/zig-ref.sh                 latest non-master release in https://ziglang.org/download/index.json
#   tools/zig-ref.sh --version 0.17.1
# The sha256 of the tarball is checked against the index; nothing that is unpacked is ever run. Logic: tools/zig_ref.py (tested by tests/test_zig_ref.py).
here=$(cd "$(dirname "$0")" && pwd)
exec python3 -I "$here/zig_ref.py" "$@"
