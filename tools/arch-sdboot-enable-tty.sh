#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Make tty0 (the screen and keyboard) and ttyS0 (the serial port) the kernel consoles of a systemd-boot Arch box, with unified kernel images (UKI,
# /boot/EFI/Linux/*.efi) or classic loader entries, and start a login on tty1 and on ttyS0. Run it ON the box.
#
#   tools/arch-sdboot-enable-tty.sh              review: print what would change, change nothing
#   sudo tools/arch-sdboot-enable-tty.sh --apply     make the change (a timestamped backup of each changed file is kept)
#
# What it does:
#   - UKI: the command line is inside the image, built from the --cmdline file of a mkinitcpio preset, else /etc/cmdline.d/*.conf
#     and /etc/kernel/cmdline; with none of them mkinitcpio copies /proc/cmdline, so /etc/kernel/cmdline is created from it.
#     Every console=... is taken out and console=ttyS0,115200 console=tty0 added (tty0 last, so it stays /dev/console); then `mkinitcpio -P` (or kernel-install) rebuilds the images and
#     each image is checked for both consoles. With sbctl installed its mkinitcpio hook signs them, and `sbctl verify` is shown.
#   - Classic entries (ESP/loader/entries/*.conf): the same for each `options` line.
#   - getty@tty1.service and serial-getty@ttyS0.service are enabled and started, so the screen and the serial port have a login
#     prompt now and after a reboot.
# The kernel console changes at the next boot. Running it twice changes nothing the second time.
set -euo pipefail
set -f # no globbing while command lines are split into words

APPLY=0
case "${1:-}" in
	--apply) APPLY=1 ;;
	"") ;;
	-h | --help) sed -n '3,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "usage: $0 [--apply]" >&2; exit 2 ;;
esac

die() { echo "error: $*" >&2; exit 1; }
[ "$APPLY" = 0 ] || [ "$(id -u)" = 0 ] || die "--apply needs root"

ESP=${ESP:-$(bootctl --print-esp-path 2>/dev/null || echo /boot)}
ETC=${ETC:-/etc}           # for tests
PROC_CMDLINE=${PROC_CMDLINE:-/proc/cmdline}
[ -d "$ESP/loader" ] || die "$ESP/loader not found: is this a systemd-boot install? (set ESP=path)"

# fixwords WORDS [add]: the words without console=... (and the boot loader's BOOT_IMAGE= and initrd=), plus the consoles when add.
# The last console= is the one /dev/console follows, so tty0 comes after the serial port.
fixwords() {
	local out=() w
	for w in $1; do
		case $w in console=* | BOOT_IMAGE=* | initrd=*) ;; *) out+=("$w") ;; esac
	done
	[ "${2:-}" = add ] && out+=(console=ttyS0,115200 console=tty0)
	printf '%s' "${out[*]}"
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
changed=() # pairs: file, new content file
plan() {   # plan FILE NEWFILE: show the diff and remember it
	local f=$1 n=$2
	if [ -f "$f" ] && cmp -s "$f" "$n"; then
		echo "$f: already has console=ttyS0 and console=tty0, nothing to change"
		return
	fi
	echo "$f:"
	diff -u "$( [ -f "$f" ] && echo "$f" || echo /dev/null)" "$n" | sed '1,2d' || true
	changed+=("$f" "$n")
}
newfile() { mktemp "$tmp/new.XXXXXX"; }

# --- unified kernel images
shopt -s nullglob
set +f
ukis=("$ESP"/EFI/Linux/*.efi)
presets=("$ETC"/mkinitcpio.d/*.preset)
dropins=("$ETC"/cmdline.d/*.conf)
entries=("$ESP"/loader/entries/*.conf)
set -f
rebuild=""
if [ "${#ukis[@]}" -gt 0 ]; then
	echo "unified kernel images: ${ukis[*]}"
	# a --cmdline file named in a preset wins over the defaults
	named=()
	for p in "${presets[@]}"; do
		while read -r f; do [ -n "$f" ] && named+=("$f"); done < <(grep -oE -- '--cmdline[= ]+[^ "'\'']+' "$p" | sed -E 's/--cmdline[= ]+//' || true)
		grep -qE '^[^#]*_uki=' "$p" && rebuild=mkinitcpio
	done
	if [ -z "$rebuild" ] && grep -qsE '^[[:space:]]*layout[[:space:]]*=[[:space:]]*uki' "$ETC/kernel/install.conf"; then
		rebuild=kernel-install
	fi
	sources=()
	if [ "${#named[@]}" -gt 0 ]; then
		sources=("${named[@]}")
	else
		[ "${#dropins[@]}" -gt 0 ] && sources+=("${dropins[@]}")
		[ -f "$ETC/kernel/cmdline" ] && sources+=("$ETC/kernel/cmdline")
	fi
	if [ "${#sources[@]}" -eq 0 ]; then
		echo "no command-line file: the images were built from /proc/cmdline ($(cat "$PROC_CMDLINE")); $ETC/kernel/cmdline will be created"
		n=$(newfile)
		fixwords "$(cat "$PROC_CMDLINE")" add >"$n"; echo >>"$n"
		plan "$ETC/kernel/cmdline" "$n"
	else
		# the consoles go into the last source (read last, so they are not overridden); console=... leaves all of them
		last=$((${#sources[@]} - 1))
		for i in "${!sources[@]}"; do
			f=${sources[$i]} n=$(newfile)
			[ -f "$f" ] || die "$f is named as the command line but does not exist"
			words=$(grep -v '^[[:space:]]*#' "$f" | tr '\n' ' ')
			if [ "$i" = "$last" ]; then fixwords "$words" add >"$n"; else fixwords "$words" >"$n"; fi
			echo >>"$n"
			plan "$f" "$n"
		done
	fi
	case $rebuild in
		mkinitcpio) echo "rebuild: mkinitcpio -P" ;;
		kernel-install) echo "rebuild: kernel-install add $(uname -r)" ;;
		*) echo "warning: no mkinitcpio preset with *_uki= and no kernel-install uki layout found; the images would not be rebuilt" ;;
	esac
fi

# --- classic loader entries
for f in "${entries[@]}"; do
	n=$(newfile)
	while IFS= read -r line || [ -n "$line" ]; do
		if [[ $line =~ ^([[:space:]]*options[[:space:]]+)(.*)$ ]]; then
			printf '%s%s\n' "${BASH_REMATCH[1]}" "$(fixwords "${BASH_REMATCH[2]}" add)"
		else
			printf '%s\n' "$line"
		fi
	done <"$f" >"$n"
	plan "$f" "$n"
done
[ "${#ukis[@]}" -gt 0 ] || [ "${#entries[@]}" -gt 0 ] || die "no unified kernel image in $ESP/EFI/Linux and no entry in $ESP/loader/entries"

# --- Secure Boot
sb=$(bootctl status 2>/dev/null | sed -n 's/^ *Secure Boot: *//p' | head -1 || true)
[ -n "$sb" ] && echo "Secure Boot: $sb"
if [[ $sb == enabled* ]] && [ "${#ukis[@]}" -gt 0 ] && ! command -v sbctl >/dev/null; then
	echo "warning: Secure Boot is on and sbctl is not installed: sign the rebuilt images yourself, or the box will not boot them"
fi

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
for ((i = 0; i < ${#changed[@]}; i += 2)); do
	f=${changed[$i]} n=${changed[$((i + 1))]}
	if [ -f "$f" ]; then
		cp -p "$f" "$f.bak.$stamp"
		echo "backup: $f.bak.$stamp"
	else
		mkdir -p "$(dirname "$f")"
	fi
	cat "$n" >"$f"
	echo "wrote $f"
done
if [ "${#ukis[@]}" -gt 0 ]; then
	case $rebuild in
		mkinitcpio) mkinitcpio -P ;;
		kernel-install) kernel-install add "$(uname -r)" "/usr/lib/modules/$(uname -r)/vmlinuz" ;;
	esac
	set +f
	for u in "$ESP"/EFI/Linux/*.efi; do
		if grep -aq 'console=tty0' "$u" && grep -aq 'console=ttyS0' "$u"; then echo "$u: has console=ttyS0 and console=tty0"; else echo "warning: $u lacks console=ttyS0 or console=tty0"; fi
	done
	set -f
	command -v sbctl >/dev/null && sbctl verify || true
fi
systemctl enable --now "${gettys[@]}"
echo "done: tty1 and ttyS0 have a login now; the kernel consoles are ttyS0 and tty0 from the next boot"
