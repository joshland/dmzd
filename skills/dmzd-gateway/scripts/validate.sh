#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Validate a gateway.yml and list the secret files it needs. Prints no secret and reads no secret file.
# usage: validate.sh FILE
set -eu
f=${1:?usage: validate.sh FILE}
if ! command -v dmzctl >/dev/null 2>&1; then
	echo "dmzctl is not installed here: install the dmzd package, or use the dmz-mcp tool dmz_validate" >&2
	exit 2
fi
dmzctl validate "$f"
echo "valid: $f"
dmzctl secret check "$f" || echo "secret files are missing or too open: give the user the dmzctl secret commands (never read the files)"
