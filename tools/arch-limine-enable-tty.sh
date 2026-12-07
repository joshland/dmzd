#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Make tty0 (the screen and keyboard) and ttyS0 (the serial port) the kernel consoles of a Limine-booted Arch box and start a login on tty1 and on ttyS0. Run it ON the box.
#
#   tools/arch-limine-enable-tty.sh              review: print what would change, change nothing
#   sudo tools/arch-limine-enable-tty.sh --apply     make the change (a timestamped backup of each changed file is kept)
#
# What it does:
#   - limine.conf (found under /boot, /efi and /boot/efi; LIMINE_CONF=path overrides): in every `cmdline:` / `kernel_cmdline:`
#     line (and the CMDLINE= / KERNEL_CMDLINE= lines of an old limine.cfg) each console=... argument is taken out and
#     console=ttyS0,115200 console=tty0 is added (tty0 last, so it stays /dev/console).
#   - /etc/default/limine, when it exists (limine-entry-tool / limine-mkinitcpio-hook): the same for its KERNEL_CMDLINE[...]= lines
#     (not the += ones), so the next kernel update does not undo it; then `limine-update` regenerates the entries if it is installed.
#   - getty@tty1.service and serial-getty@ttyS0.service are enabled and started, so the screen and the serial port have a login
#     prompt now and after a reboot.
# A `serial: yes` in limine.conf is only reported: Limine then draws on the screen and the serial port both.
# The kernel console changes at the next boot. Running it twice changes nothing the second time.
set -euo pipefail

APPLY=0
case "${1:-}" in
	--apply) APPLY=1 ;;
	"") ;;
	-h | --help) sed -n '3,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "usage: $0 [--apply]" >&2; exit 2 ;;
esac

die() { echo "error: $*" >&2; exit 1; }
[ "$APPLY" = 0 ] || [ "$(id -u)" = 0 ] || die "--apply needs root"

# The Limine configuration files: LIMINE_CONF, or every limine.conf / limine.cfg on the boot and EFI partitions.
confs=()
if [ -n "${LIMINE_CONF:-}" ]; then
	[ -f "$LIMINE_CONF" ] || die "LIMINE_CONF=$LIMINE_CONF not found"
	confs=("$LIMINE_CONF")
else
	while IFS= read -r f; do confs+=("$f"); done < <(
		for d in /boot /efi /boot/efi; do
			[ -d "$d" ] && find "$d" -maxdepth 4 -type f \( -iname limine.conf -o -iname limine.cfg \) 2>/dev/null
		done | sort -u
	)
fi
DEFAULT=${LIMINE_DEFAULT_FILE:-/etc/default/limine}
[ "${#confs[@]}" -gt 0 ] || [ -f "$DEFAULT" ] || die "no limine.conf under /boot, /efi or /boot/efi and no $DEFAULT: is this a Limine install? (set LIMINE_CONF=path)"

# fixconf: rewrite the command-line lines of a limine.conf / limine.cfg on stdin.
fixconf() {
	awk '
	function fix(s,   n, a, i, out) {
		n = split(s, a, /[ \t]+/); out = ""
		for (i = 1; i <= n; i++) if (a[i] != "" && a[i] !~ /^console=/) out = out (out == "" ? "" : " ") a[i]
		return out (out == "" ? "" : " ") "console=ttyS0,115200 console=tty0"
	}
	match($0, /^[ \t]*(kernel_)?cmdline[ \t]*:[ \t]*/) || match($0, /^[ \t]*(KERNEL_)?CMDLINE[ \t]*=[ \t]*/) {
		print substr($0, 1, RLENGTH) fix(substr($0, RLENGTH + 1)); next
	}
	{ print }'
}

# fixdefault: the KERNEL_CMDLINE lines of /etc/default/limine (shell syntax, quoted values) on stdin.
fixdefault() {
	awk '
	function fix(s, add,   n, a, i, out) {
		n = split(s, a, /[ \t]+/); out = ""
		for (i = 1; i <= n; i++) if (a[i] != "" && a[i] !~ /^console=/) out = out (out == "" ? "" : " ") a[i]
		return add ? out (out == "" ? "" : " ") "console=ttyS0,115200 console=tty0" : (out == "" ? "" : " " out) # a += value keeps its leading space
	}
	match($0, /^[ \t]*KERNEL_CMDLINE(\[[^]]*\])?\+?=/) {
		head = substr($0, 1, RLENGTH); rest = substr($0, RLENGTH + 1); q = substr(rest, 1, 1)
		if (q == "\"" || q == "\047") { body = substr(rest, 2); sub(q "[ \t]*$", "", body) } else { q = "\""; body = rest }
		print head q fix(body, head !~ /\+=$/) q; next
	}
	{ print }'
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
changed=()
review() { # review FILE FILTER
	local f=$1 out
	out="$tmp/$(echo "$f" | tr / _)"
	"$2" <"$f" >"$out"
	if cmp -s "$f" "$out"; then
		echo "$f: already has console=ttyS0 and console=tty0, nothing to change"
	else
		echo "$f:"
		diff -u "$f" "$out" || true
		changed+=("$f")
	fi
	grep -qiE '^[ \t]*serial[ \t]*:[ \t]*yes' "$f" 2>/dev/null &&
		echo "$f: note: serial: yes is set; Limine itself also uses the serial port (left as it is)"
	grep -qiE '^[ \t]*((kernel_)?cmdline[ \t]*:|(KERNEL_)?CMDLINE[ \t]*=|KERNEL_CMDLINE)' "$f" ||
		echo "$f: warning: no command-line line found; add console=ttyS0,115200 console=tty0 to the kernel entry by hand"
	return 0
}
for f in "${confs[@]}"; do review "$f" fixconf; done
[ -f "$DEFAULT" ] && review "$DEFAULT" fixdefault

gettys=(getty@tty1.service serial-getty@ttyS0.service)
for g in "${gettys[@]}"; do
	if systemctl is-enabled --quiet "$g" 2>/dev/null && systemctl is-active --quiet "$g" 2>/dev/null; then
		echo "$g: already enabled and running"
	else
		echo "$g: would be enabled and started"
	fi
done

if [ "$APPLY" = 0 ]; then
	echo
	echo "review only; run with --apply (as root) to make the change"
	exit 0
fi

stamp=$(date +%Y%m%d-%H%M%S)
for f in "${changed[@]}"; do
	cp -p "$f" "$f.bak.$stamp"
	cat "$tmp/$(echo "$f" | tr / _)" >"$f"
	echo "wrote $f (backup: $f.bak.$stamp)"
done
if [ -f "$DEFAULT" ] && command -v limine-update >/dev/null; then
	limine-update
elif [ -f "$DEFAULT" ]; then
	echo "note: $DEFAULT changed but limine-update is not installed; the entries above were edited directly"
fi
systemctl enable --now "${gettys[@]}"
echo "done: tty1 and ttyS0 have a login now; the kernel consoles are ttyS0 and tty0 from the next boot"
