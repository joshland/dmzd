# SPDX-License-Identifier: GPL-2.0-only
# /etc/profile.d/dmz-motd.sh (R-CLI-60, R-CLI-61): the console message of dmzd. Sourced by login shells only; it prints for an interactive
# login on a local console (/dev/ttyN or /dev/console), never over ssh. It never fails the login.
case $- in
*i*)
	if [ -z "${SSH_CONNECTION:-}" ] && [ -z "${SSH_TTY:-}" ] && command -v dmzctl >/dev/null 2>&1; then
		case "$(tty 2>/dev/null)" in
		/dev/tty[0-9]* | /dev/console)
			dmzctl motd 2>/dev/null || true
			;;
		esac
	fi
	;;
esac
