#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Make tty0 (the screen and keyboard) and ttyS0 (the serial port) the kernel consoles of a GRUB-booted Debian (or Ubuntu) box and start a login on tty1 and on ttyS0. Run it ON the box.
#
#   tools/debian-grub-enable-tty.sh                review: print what would change, change nothing
#   sudo tools/debian-grub-enable-tty.sh --apply   make the change
#
# What it does (the Debian counterpart of tools/arch-grub-enable-tty.sh):
#   - writes /etc/default/grub.d/99-dmzd-tty.cfg. Debian's update-grub reads /etc/default/grub and then every grub.d/*.cfg in order,
#     and cloud images set console= in those drop-ins, so the last drop-in decides: it takes every console=... out of
#     GRUB_CMDLINE_LINUX and GRUB_CMDLINE_LINUX_DEFAULT as they stand at that point and puts console=ttyS0,115200 console=tty0 in
#     GRUB_CMDLINE_LINUX (so the recovery entries get them too; tty0 last, so it stays /dev/console). A serial GRUB terminal
#     (GRUB_TERMINAL*=serial ...) becomes `console`, and GRUB_SERIAL_COMMAND is unset. Other settings in /etc/default/grub stay yours
#     and keep working; to undo, delete the drop-in and run update-grub.
#   - update-grub writes the new /boot/grub/grub.cfg (GRUB_CFG=path to check another file).
#   - getty@tty1.service and serial-getty@ttyS0.service are enabled and started, so the screen and the serial port have a login
#     prompt now and after a reboot.
# The kernel console changes at the next boot. Running it twice changes nothing the second time.
# The opposite (serial port last, GRUB on serial too) is tools/linux-enable-serial.sh.
set -euo pipefail

DEFAULT=${GRUB_DEFAULT_FILE:-/etc/default/grub}
DROPDIR=${GRUB_DROPIN_DIR:-/etc/default/grub.d}
DROPIN=$DROPDIR/99-dmzd-tty.cfg
GRUB_CFG=${GRUB_CFG:-/boot/grub/grub.cfg}
APPLY=0
case "${1:-}" in
	--apply) APPLY=1 ;;
	"") ;;
	-h | --help) sed -n '3,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "usage: $0 [--apply]" >&2; exit 2 ;;
esac

die() { echo "error: $*" >&2; exit 1; }
[ -f "$DEFAULT" ] || die "$DEFAULT not found: is this a GRUB install?"
. "${OS_RELEASE:-/etc/os-release}"
case "${ID:-}:${ID_LIKE:-}" in
	debian:* | ubuntu:* | *:*debian*) ;;
	*) die "this is for Debian and its relatives, not '${ID:-?}' (Arch: tools/arch-grub-enable-tty.sh)" ;;
esac
if [ "$APPLY" = 1 ]; then
	[ "$(id -u)" = 0 ] || die "--apply needs root"
	command -v update-grub >/dev/null || die "update-grub not found (apt install grub-pc or grub-efi-amd64)"
fi

# The drop-in is shell, sourced by grub-mkconfig after everything else; it works on the values it finds, so a later edit of
# /etc/default/grub (quiet, splash, ...) still counts.
want() {
	cat <<'EOF'
# Written by dmzd's tools/debian-grub-enable-tty.sh: tty0 and ttyS0 are the kernel consoles, tty0 last (/dev/console).
# Read by update-grub after /etc/default/grub and the other drop-ins. Delete this file and run update-grub to undo.
_dmzd_strip() {
	_dmzd_out=
	set -f
	for _dmzd_w in $1; do
		case $_dmzd_w in console=*) ;; *) _dmzd_out="${_dmzd_out:+$_dmzd_out }$_dmzd_w" ;; esac
	done
	set +f
	printf '%s' "$_dmzd_out"
}
_dmzd_l=$(_dmzd_strip "${GRUB_CMDLINE_LINUX-}")
GRUB_CMDLINE_LINUX="${_dmzd_l:+$_dmzd_l }console=ttyS0,115200 console=tty0"
GRUB_CMDLINE_LINUX_DEFAULT=$(_dmzd_strip "${GRUB_CMDLINE_LINUX_DEFAULT-}")
case " ${GRUB_TERMINAL-} " in *" serial "*) GRUB_TERMINAL=console ;; esac
case " ${GRUB_TERMINAL_INPUT-} " in *" serial "*) GRUB_TERMINAL_INPUT=console ;; esac
case " ${GRUB_TERMINAL_OUTPUT-} " in *" serial "*) GRUB_TERMINAL_OUTPUT=console ;; esac
unset GRUB_SERIAL_COMMAND _dmzd_l _dmzd_out _dmzd_w
unset -f _dmzd_strip
EOF
}

# effective FILE...: the settings update-grub would see after sourcing /etc/default/grub, the other drop-ins and then FILE.
effective() {
	(
		set +eu
		. "$DEFAULT"
		for x in "$DROPDIR"/*.cfg; do
			[ -e "$x" ] && [ "$x" != "$DROPIN" ] && . "$x"
		done
		for x in "$@"; do . "$x"; done
		printf '  GRUB_CMDLINE_LINUX="%s"\n  GRUB_CMDLINE_LINUX_DEFAULT="%s"\n' "${GRUB_CMDLINE_LINUX-}" "${GRUB_CMDLINE_LINUX_DEFAULT-}"
		for k in GRUB_TERMINAL GRUB_TERMINAL_INPUT GRUB_TERMINAL_OUTPUT GRUB_SERIAL_COMMAND; do
			if [ -n "${!k+set}" ]; then printf '  %s="%s"\n' "$k" "${!k}"; fi
		done
	)
}

new=$(mktemp)
trap 'rm -f "$new"' EXIT
want >"$new"

echo "now, as update-grub sees it:"
effective
echo "after the change:"
effective "$new"

gettys=(getty@tty1.service serial-getty@ttyS0.service)
for g in "${gettys[@]}"; do
	if systemctl is-enabled --quiet "$g" 2>/dev/null && systemctl is-active --quiet "$g" 2>/dev/null; then
		echo "$g: already enabled and running"
	else
		echo "$g: would be enabled and started"
	fi
done

if [ -f "$DROPIN" ] && cmp -s "$DROPIN" "$new"; then
	echo "$DROPIN: already in place, nothing to change"
	changed=0
else
	echo "$DROPIN: would be $([ -f "$DROPIN" ] && echo rewritten || echo written)"
	changed=1
fi

if [ "$APPLY" = 0 ]; then
	echo
	echo "review only; run with --apply (as root) to make the change"
	exit 0
fi

if [ "$changed" = 1 ]; then
	mkdir -p "$DROPDIR"
	install -m 0644 "$new" "$DROPIN"
	echo "wrote $DROPIN"
fi
update-grub
grep -q 'console=ttyS0' "$GRUB_CFG" && grep -q 'console=tty0' "$GRUB_CFG" || die "$GRUB_CFG lacks console=ttyS0 or console=tty0 after update-grub; check $DEFAULT and $DROPDIR"
systemctl enable --now "${gettys[@]}"
echo "done: tty1 and ttyS0 have a login now; the kernel consoles are ttyS0 and tty0 from the next boot"
