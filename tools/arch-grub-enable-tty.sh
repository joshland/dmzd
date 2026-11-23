#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Make tty0 (the screen and keyboard) the kernel console of a GRUB-booted Arch box and start a login on tty1. Run it ON the box.
#
#   tools/arch-grub-enable-tty.sh            review: print what would change, change nothing
#   sudo tools/arch-grub-enable-tty.sh --apply   make the change (a timestamped backup of /etc/default/grub is kept)
#
# What it does:
#   - /etc/default/grub: every console=... argument is taken out of GRUB_CMDLINE_LINUX and GRUB_CMDLINE_LINUX_DEFAULT, and
#     console=tty0 is put in GRUB_CMDLINE_LINUX (so the recovery entries get it too). A serial GRUB terminal
#     (GRUB_TERMINAL*=serial ...) becomes `console`, and GRUB_SERIAL_COMMAND is commented out.
#   - grub-mkconfig writes the new grub.cfg (GRUB_CFG=path overrides /boot/grub/grub.cfg).
#   - getty@tty1.service is enabled and started, so the screen has a login prompt now and after a reboot.
# The kernel console changes at the next boot. Running it twice changes nothing the second time.
set -euo pipefail
set -f # no globbing while command lines are split into words

DEFAULT=${GRUB_DEFAULT_FILE:-/etc/default/grub}
GRUB_CFG=${GRUB_CFG:-/boot/grub/grub.cfg}
APPLY=0
case "${1:-}" in
	--apply) APPLY=1 ;;
	"") ;;
	-h | --help) sed -n '3,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "usage: $0 [--apply]" >&2; exit 2 ;;
esac

die() { echo "error: $*" >&2; exit 1; }
[ -f "$DEFAULT" ] || die "$DEFAULT not found: is this a GRUB install?"
if [ "$APPLY" = 1 ]; then
	[ "$(id -u)" = 0 ] || die "--apply needs root"
	command -v grub-mkconfig >/dev/null || die "grub-mkconfig not found (pacman -S grub)"
fi

# value VAR: the value of VAR as GRUB's scripts see it (the file is shell; it is root's own file).
value() { (set +u; . "$DEFAULT"; eval "printf '%s' \"\${$1-}\""); }
has() { grep -qE "^[[:space:]]*$1=" "$DEFAULT"; }

# noconsole WORDS: the words without any console=...
noconsole() {
	local out=() w
	for w in $1; do
		case $w in console=*) ;; *) out+=("$w") ;; esac
	done
	printf '%s' "${out[*]}"
}

# setvar FILE VAR VALUE: replace the VAR= line, or append one.
setvar() {
	local f=$1 k=$2 v=$3
	if grep -qE "^[[:space:]]*$k=" "$f"; then
		local esc=${v//\\/\\\\}
		esc=${esc//&/\\&}
		esc=${esc//|/\\|}
		sed -i -E "s|^[[:space:]]*$k=.*|$k=\"$esc\"|" "$f"
	else
		printf '%s="%s"\n' "$k" "$v" >>"$f"
	fi
}

new=$(mktemp)
trap 'rm -f "$new"' EXIT
cp "$DEFAULT" "$new"

linux=$(noconsole "$(value GRUB_CMDLINE_LINUX)")
setvar "$new" GRUB_CMDLINE_LINUX "${linux:+$linux }console=tty0"
if has GRUB_CMDLINE_LINUX_DEFAULT; then
	setvar "$new" GRUB_CMDLINE_LINUX_DEFAULT "$(noconsole "$(value GRUB_CMDLINE_LINUX_DEFAULT)")"
fi
for k in GRUB_TERMINAL GRUB_TERMINAL_INPUT GRUB_TERMINAL_OUTPUT; do
	if has "$k" && [[ " $(value "$k") " == *" serial "* ]]; then
		setvar "$new" "$k" console
	fi
done
sed -i -E 's|^([[:space:]]*GRUB_SERIAL_COMMAND=)|#\1|' "$new"

getty_on=0
systemctl is-enabled --quiet getty@tty1.service 2>/dev/null && systemctl is-active --quiet getty@tty1.service 2>/dev/null && getty_on=1

if cmp -s "$DEFAULT" "$new"; then
	echo "$DEFAULT: already uses console=tty0, nothing to change"
	changed=0
else
	echo "$DEFAULT:"
	diff -u "$DEFAULT" "$new" || true
	changed=1
fi
[ "$getty_on" = 1 ] && echo "getty@tty1: already enabled and running" || echo "getty@tty1: would be enabled and started"

if [ "$APPLY" = 0 ]; then
	echo
	echo "review only; run with --apply (as root) to make the change"
	exit 0
fi

if [ "$changed" = 1 ]; then
	bak="$DEFAULT.bak.$(date +%Y%m%d-%H%M%S)"
	cp -p "$DEFAULT" "$bak"
	cat "$new" >"$DEFAULT"
	echo "wrote $DEFAULT (backup: $bak)"
fi
grub-mkconfig -o "$GRUB_CFG"
grep -q 'console=tty0' "$GRUB_CFG" || die "$GRUB_CFG has no console=tty0 after grub-mkconfig; check $DEFAULT"
systemctl enable --now getty@tty1.service
echo "done: tty1 has a login now; the kernel console is tty0 from the next boot"
