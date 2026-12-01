#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Make a serial port the kernel console of a GRUB-booted Debian 13 or Fedora box (the screen keeps working) and start a login on it. Run it ON the box.
#
#   tools/linux-enable-serial.sh                      review: print what would change, change nothing
#   sudo tools/linux-enable-serial.sh --apply         make the change (a timestamped backup of /etc/default/grub is kept)
#   options: --port ttyS0 (default)   --speed 115200 (default)   --no-screen (serial only, drop console=tty0)
#
# What it does:
#   - /etc/default/grub: every console=... argument is taken out of GRUB_CMDLINE_LINUX and GRUB_CMDLINE_LINUX_DEFAULT, and
#     `console=tty0 console=<port>,<speed>n8` is put in GRUB_CMDLINE_LINUX (the last console= is the one /dev/console and the boot messages use).
#     GRUB itself talks on both: GRUB_TERMINAL="console serial" and GRUB_SERIAL_COMMAND="serial --speed=<speed> --unit=<n> --word=8 --parity=no --stop=1".
#   - Debian: update-grub. Fedora: grub2-mkconfig into the grub.cfg that exists, and `grubby --update-kernel=ALL --args=...` because Fedora keeps the
#     arguments in the boot-loader-spec entries as well, which grub2-mkconfig does not rewrite.
#   - serial-getty@<port>.service is enabled and started, so the port has a login prompt now and after a reboot.
# The kernel console changes at the next boot. Running it twice changes nothing the second time.
# Not for systemd-boot, limine or a Pi: see tools/arch-sdboot-enable-tty.sh and tools/arch-limine-enable-tty.sh for those loaders' files.
set -euo pipefail
set -f # no globbing while command lines are split into words

DEFAULT=${GRUB_DEFAULT_FILE:-/etc/default/grub}
PORT=ttyS0
SPEED=115200
SCREEN=1
APPLY=0
while [ $# -gt 0 ]; do
	case "$1" in
		--apply) APPLY=1 ;;
		--port) PORT=${2:?--port needs a value}; shift ;;
		--speed) SPEED=${2:?--speed needs a value}; shift ;;
		--no-screen) SCREEN=0 ;;
		-h | --help) sed -n '3,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		*) echo "usage: $0 [--apply] [--port ttyS0] [--speed 115200] [--no-screen]" >&2; exit 2 ;;
	esac
	shift
done

die() { echo "error: $*" >&2; exit 1; }
case "$PORT" in ttyS[0-9] | ttyS[0-9][0-9] | ttyAMA[0-9]) ;; *) die "--port must be ttyS<n> (or ttyAMA<n>), got '$PORT'" ;; esac
case "$SPEED" in *[!0-9]* | "") die "--speed must be a number, got '$SPEED'" ;; esac
UNIT=${PORT//[!0-9]/}
[ -f "$DEFAULT" ] || die "$DEFAULT not found: is this a GRUB install?"
[ -c "/dev/$PORT" ] || echo "warning: /dev/$PORT does not exist on this box (no such port, or the VM has no serial device); the change is still made" >&2

. "${OS_RELEASE:-/etc/os-release}"
case "${ID:-}:${ID_LIKE:-}" in
	debian:* | ubuntu:* | *:*debian*) FLAVOUR=debian ;;
	fedora:* | rhel:* | centos:* | rocky:* | almalinux:* | *:*fedora* | *:*rhel*) FLAVOUR=fedora ;;
	*) die "unsupported distribution '${ID:-?}': Debian and Fedora (and their relatives) only" ;;
esac

CONSOLES="console=$PORT,${SPEED}n8"
[ "$SCREEN" = 1 ] && CONSOLES="console=tty0 $CONSOLES"

# Print the file with the new settings: console= removed from both command lines, ours added to GRUB_CMDLINE_LINUX, serial terminal lines replaced.
rewrite() {
	awk -v cons="$CONSOLES" -v speed="$SPEED" -v unit="$UNIT" '
	function strip(v,   a, n, i, out) {
		n = split(v, a, " "); out = ""
		for (i = 1; i <= n; i++) if (a[i] != "" && a[i] !~ /^console=/) out = out (out == "" ? "" : " ") a[i]
		return out
	}
	function value(line,   v) { v = line; sub(/^[^=]*=/, "", v); gsub(/^["\x27]|["\x27]$/, "", v); return v }
	/^GRUB_CMDLINE_LINUX_DEFAULT=/ { print "GRUB_CMDLINE_LINUX_DEFAULT=\"" strip(value($0)) "\""; seen_d = 1; next }
	/^GRUB_CMDLINE_LINUX=/ { r = strip(value($0)); print "GRUB_CMDLINE_LINUX=\"" (r == "" ? "" : r " ") cons "\""; seen = 1; next }
	/^#?[ \t]*GRUB_TERMINAL(_INPUT|_OUTPUT)?=/ { next }
	/^#?[ \t]*GRUB_SERIAL_COMMAND=/ { next }
	{ print }
	END {
		if (!seen) print "GRUB_CMDLINE_LINUX=\"" cons "\""
		print "GRUB_TERMINAL=\"console serial\""
		print "GRUB_SERIAL_COMMAND=\"serial --speed=" speed " --unit=" unit " --word=8 --parity=no --stop=1\""
	}' "$DEFAULT"
}

NEW=$(mktemp)
trap 'rm -f "$NEW"' EXIT
rewrite >"$NEW"

if cmp -s "$DEFAULT" "$NEW"; then
	echo "$DEFAULT: already set for $PORT at $SPEED, nothing to change"
else
	echo "--- $DEFAULT: the change"
	diff -u "$DEFAULT" "$NEW" || true
fi
echo "--- then: $( [ "$FLAVOUR" = debian ] && echo 'update-grub' || echo 'grub2-mkconfig, grubby --update-kernel=ALL --args="'"$CONSOLES"'"' ); systemctl enable --now serial-getty@$PORT.service"

if [ "$APPLY" != 1 ]; then
	echo "review only: nothing was changed. Run again with --apply (as root) to make the change."
	exit 0
fi
[ "$(id -u)" = 0 ] || die "--apply needs root"

if ! cmp -s "$DEFAULT" "$NEW"; then
	cp -p "$DEFAULT" "$DEFAULT.bak.$(date +%Y%m%d-%H%M%S)"
	cat "$NEW" >"$DEFAULT"
fi

if [ "$FLAVOUR" = debian ]; then
	command -v update-grub >/dev/null || die "update-grub not found (install grub-pc or grub-efi-amd64)"
	update-grub
else
	MK=$(command -v grub2-mkconfig || command -v grub-mkconfig) || die "grub2-mkconfig not found"
	CFG=/boot/grub2/grub.cfg
	[ -f /boot/efi/EFI/fedora/grub.cfg ] && [ ! -L /boot/grub2/grub.cfg ] && [ ! -f /boot/grub2/grub.cfg ] && CFG=/boot/efi/EFI/fedora/grub.cfg
	"$MK" -o "$CFG"
	if command -v grubby >/dev/null; then
		for c in $(grubby --info=ALL 2>/dev/null | sed -n 's/^args="\(.*\)"$/\1/p' | tr ' ' '\n' | grep '^console=' | sort -u); do
			grubby --update-kernel=ALL --remove-args="$c"
		done
		grubby --update-kernel=ALL --args="$CONSOLES"
	else
		echo "warning: grubby not found; the boot-loader-spec entries under /boot/loader/entries keep their old console= arguments" >&2
	fi
fi

systemctl enable --now "serial-getty@$PORT.service"
echo "done. The kernel console changes at the next boot; the login prompt on $PORT is already running."
echo "check after the reboot: cat /proc/cmdline; systemctl status serial-getty@$PORT.service"
