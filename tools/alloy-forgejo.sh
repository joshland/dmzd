#!/usr/bin/env bash
# Ship the logs of the Forgejo server (default host label git.ashbyte.com) to Loki with Grafana Alloy: Forgejo, PostgreSQL, Valkey and Caddy,
# the four pieces of the deployment. Run it ON the server. It writes ONE managed file, /etc/grafana-alloy/dmz-forge.alloy, between the markers
# `// BEGIN dmz-forge` and `// END dmz-forge`; Alloy loads every *.alloy file of its directory, so this sits beside the rig's dmz-rig.alloy
# (tools/alloy-add.sh) and never touches it. Installing Alloy itself (the upstream binary with journal support, the unit, the low-priority
# drop-in) is alloy-add.sh's job: `sudo tools/alloy-add.sh --install-upstream --apply --restart --any-host --host git.ashbyte.com --no-files`
# does it, then this script adds the Forgejo block. The Arch package's Alloy has NO journal support (see alloy-add.sh).
#
# What is shipped, and the labels (so {host="git.ashbyte.com", service="forgejo"} finds one piece):
#   the systemd journal, only the units that match --units (default forgejo, gitea, postgresql*, valkey*, redis*, caddy), labels
#       job=systemd-journal host=<host> env=forge service=forgejo|postgresql|valkey|caddy unit level syslog_identifier
#   files (--no-files turns them off; a glob that matches nothing is harmless): job=forge-file host service
#       forgejo     /var/lib/forgejo/log/*.log      (when [log] MODE includes file)
#       caddy       /var/log/caddy/*.log            (the access log, JSON: add `log { output file /var/log/caddy/access.log }` in the Caddyfile)
#       postgresql  /var/log/postgresql/*.log       (when logging_collector is on; the journal already has it otherwise)
#       valkey      /var/log/valkey/*.log           (when logfile is set; the journal has it otherwise)
#   Alloy must be allowed to read them: add the service user to the groups of the files, or `chmod`/ACL the folders. --status shows what it cannot read.
#   Containers (podman, docker) log to the journal or to the container's json file: use --units for the unit names, or --logfile service=GLOB.
#
#   tools/alloy-forgejo.sh --print                       the block, nothing else
#   tools/alloy-forgejo.sh --loki-url URL                review: what would change
#   sudo tools/alloy-forgejo.sh --loki-url URL --apply --restart
#   sudo tools/alloy-forgejo.sh --remove --apply
#   sudo tools/alloy-forgejo.sh --loki-url URL --install-upstream --apply --restart    one command on a server with no Alloy yet: it runs alloy-add.sh
#       (found next to this script, or --alloy-add PATH) with --any-host --no-files to install the verified upstream binary, the unit and the low-priority
#       drop-in, then REMOVES the rig block that alloy-add.sh wrote (it would ship the whole journal labelled rig=dmz; a server wants the four services only;
#       a dmz-rig.alloy that existed before is left alone), then writes the Forgejo block.
#   tools/alloy-forgejo.sh --status                      read-only: is Alloy running, which of the four are in the journal, which files exist and are readable
#
# Options: --host NAME (default git.ashbyte.com) --loki-url URL (or $DMZ_LOKI_URL; REQUIRED for --apply, never guessed) --units REGEX
#   --logfile service=GLOB (repeatable, replaces the defaults) --no-files --install-upstream --alloy-add PATH --max-age DUR (12h) --config FILE --service NAME --restart --no-systemd -h
# Exit codes: 0 done / nothing to do / proposal printed, 1 could not change it safely (or --status found a problem), 2 usage error.
set -euo pipefail

host="git.ashbyte.com" loki_url="${DMZ_LOKI_URL:-}" units='forgejo|gitea|postgresql.*|valkey.*|redis.*|caddy' max_age=12h
config=/etc/grafana-alloy/dmz-forge.alloy service="" apply=0 restart=0 remove=0 status=0 print_only=0 no_files=0 no_systemd=0
files=() install_upstream=0 alloy_add="$(dirname "$0")/alloy-add.sh"
usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
die() { echo "alloy-forgejo: $1" >&2; exit "${2:-1}"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --apply) apply=1; shift ;;
    --restart) restart=1; shift ;;
    --remove) remove=1; shift ;;
    --status) status=1; shift ;;
    --print) print_only=1; shift ;;
    --host) host="${2:?--host needs a name}"; shift 2 ;;
    --loki-url) loki_url="${2:?--loki-url needs a URL}"; shift 2 ;;
    --units) units="${2:?--units needs a regex}"; shift 2 ;;
    --logfile) files+=("${2:?--logfile needs service=GLOB}"); shift 2 ;;
    --no-files) no_files=1; shift ;;
    --install-upstream) install_upstream=1; shift ;;
    --alloy-add) alloy_add="${2:?--alloy-add needs the path of alloy-add.sh}"; shift 2 ;;
    --max-age) max_age="${2:?--max-age needs a duration}"; shift 2 ;;
    --config) config="${2:?--config needs a file}"; shift 2 ;;
    --service) service="${2:?--service needs a name}"; shift 2 ;;
    --no-systemd) no_systemd=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "alloy-forgejo: unknown option $1" >&2; usage >&2; exit 2 ;;
  esac
done
[ "${#files[@]}" -gt 0 ] || files=("forgejo=/var/lib/forgejo/log/*.log" "caddy=/var/log/caddy/*.log" "postgresql=/var/log/postgresql/*.log" "valkey=/var/log/valkey/*.log")

# every value ends up inside the configuration: no quotes, newlines or backslashes
[[ "$host" =~ ^[A-Za-z0-9_.-]+$ ]] || die "--host may only contain letters, digits, dots, dashes and underscores" 2
[[ "$units" =~ ^[A-Za-z0-9_.@*|()+-]+$ ]] || die "--units is a regex of unit names (letters, digits, . _ @ - * | ( ) +)" 2
[[ "$max_age" =~ ^[0-9]+(s|m|h|d)$ ]] || die "--max-age is a duration such as 12h" 2
[[ "$config" =~ ^/[A-Za-z0-9_./+-]+$ ]] || die "--config must be an absolute path without spaces or quotes" 2
[ -z "$service" ] || [[ "$service" =~ ^[A-Za-z0-9_.@-]+$ ]] || die "--service is not a valid unit name" 2
for f in "${files[@]}"; do
  [[ "$f" =~ ^[a-z][a-z0-9_-]*=/[A-Za-z0-9_./*?@+:-]+$ ]] || die "--logfile is service=ABSOLUTE-GLOB without spaces or quotes (got '$f')" 2
done
if [ -n "$loki_url" ]; then
  [[ "$loki_url" =~ ^https?://[A-Za-z0-9_.:@/%?=\&+-]+$ ]] || die "--loki-url must be an http(s) URL without spaces or quotes" 2
  if [[ "$loki_url" =~ ^https?://[^/]+/?$ ]]; then loki_url="${loki_url%/}/loki/api/v1/push"; echo "INFO  --loki-url had no path; using $loki_url" >&2; fi
fi

block() {
  echo "// BEGIN dmz-forge (managed by tools/alloy-forgejo.sh: run the script again to update it, do not edit by hand)"
  cat <<EOT
loki.write "dmz_forge" {
  endpoint {
    url = "${loki_url:-http://LOKI:3100/loki/api/v1/push}"
  }
  external_labels = {
    env = "forge",
  }
}

loki.relabel "dmz_forge_journal" {
  forward_to = []

  rule {
    source_labels = ["__journal__systemd_unit"]
    regex         = "(${units})\\\\.service"
    action        = "keep"
  }

  rule {
    source_labels = ["__journal__systemd_unit"]
    target_label  = "unit"
  }

  rule {
    source_labels = ["__journal__systemd_unit"]
    regex         = "(forgejo|gitea).*"
    target_label  = "service"
    replacement   = "forgejo"
  }

  rule {
    source_labels = ["__journal__systemd_unit"]
    regex         = "postgresql.*"
    target_label  = "service"
    replacement   = "postgresql"
  }

  rule {
    source_labels = ["__journal__systemd_unit"]
    regex         = "(valkey|redis).*"
    target_label  = "service"
    replacement   = "valkey"
  }

  rule {
    source_labels = ["__journal__systemd_unit"]
    regex         = "caddy.*"
    target_label  = "service"
    replacement   = "caddy"
  }

  rule {
    source_labels = ["__journal_priority_keyword"]
    target_label  = "level"
  }

  rule {
    source_labels = ["__journal_syslog_identifier"]
    target_label  = "syslog_identifier"
  }
}

loki.source.journal "dmz_forge" {
  max_age       = "${max_age}"
  labels        = {
    job  = "systemd-journal",
    host = "${host}",
  }
  relabel_rules = loki.relabel.dmz_forge_journal.rules
  forward_to    = [loki.write.dmz_forge.receiver]
}
EOT
  if [ "$no_files" = 0 ]; then
    echo
    echo 'local.file_match "dmz_forge_files" {'
    echo '  path_targets = ['
    for f in "${files[@]}"; do
      printf '    {\n      __path__ = "%s",\n      job      = "forge-file",\n      host     = "%s",\n      service  = "%s",\n    },\n' "${f#*=}" "$host" "${f%%=*}"
    done
    echo '  ]'
    echo '}'
    cat <<'EOT'

loki.source.file "dmz_forge_files" {
  targets    = local.file_match.dmz_forge_files.targets
  forward_to = [loki.write.dmz_forge.receiver]
}
EOT
  fi
  echo "// END dmz-forge"
}

if [ "$print_only" = 1 ]; then block; exit 0; fi

have_systemd=1; { [ "$no_systemd" = 1 ] || ! command -v systemctl >/dev/null 2>&1; } && have_systemd=0
if [ -z "$service" ]; then
  service=grafana-alloy
  if [ "$have_systemd" = 1 ] && systemctl cat alloy >/dev/null 2>&1 && ! systemctl cat grafana-alloy >/dev/null 2>&1; then service=alloy; fi
fi

if [ "$status" = 1 ]; then
  bad=0
  if [ "$have_systemd" = 0 ]; then echo "no systemd: cannot check"; exit 1; fi
  if systemctl is-active --quiet "$service"; then echo "ok    $service is running"; else echo "FAIL  $service is not running"; bad=1; fi
  [ -f "$config" ] && echo "ok    $config exists" || { echo "FAIL  $config does not exist (run with --apply)"; bad=1; }
  for u in forgejo postgresql valkey caddy; do
    if systemctl list-units --all --no-legend "${u}*.service" 2>/dev/null | grep -q .; then echo "ok    a $u unit exists (its journal ships)"
    else echo "info  no $u unit on this machine (container, or another name: --units)"; fi
  done
  for f in "${files[@]}"; do
    g="${f#*=}"; shopt -s nullglob; set +f; m=( $g ); shopt -u nullglob
    if [ "${#m[@]}" = 0 ]; then echo "info  ${f%%=*}: no file matches $g"
    else for x in "${m[@]}"; do [ -r "$x" ] && echo "ok    ${f%%=*}: $x readable" || { echo "FAIL  ${f%%=*}: $x not readable by this user (Alloy's user needs the group)"; bad=1; }; done; fi
  done
  exit "$bad"
fi

if [ "$remove" = 1 ]; then
  if [ ! -f "$config" ]; then echo "nothing to remove: $config does not exist"; exit 0; fi
  if [ "$apply" = 0 ]; then echo "would remove $config (add --apply)"; exit 0; fi
  rm -f "$config"; echo "removed $config"
  [ "$restart" = 0 ] || { [ "$have_systemd" = 0 ] || systemctl restart "$service"; }
  exit 0
fi

[ -n "$loki_url" ] || die "give the Loki push URL with --loki-url (or DMZ_LOKI_URL): it is not guessed" 2
if [ "$install_upstream" = 1 ]; then
  [ -f "$alloy_add" ] || die "--install-upstream needs alloy-add.sh: it is not at $alloy_add (copy it next to this script, or --alloy-add PATH)" 2
  rigfile=/etc/grafana-alloy/dmz-rig.alloy; had_rig=0; [ ! -f "$rigfile" ] || had_rig=1
  aa=(bash "$alloy_add" --any-host --host "$host" --no-files --loki-url "$loki_url" --install-upstream --upstream-version "${ALLOY_VERSION:-1.20.1}")
  [ "$no_systemd" = 0 ] || aa+=(--no-systemd)
  if [ "$apply" = 1 ]; then
    "${aa[@]}" --apply || die "alloy-add.sh failed: Alloy was not installed (see above); nothing of the Forgejo block was written"
    if [ "$had_rig" = 0 ] && [ -f "$rigfile" ] && grep -q '^// BEGIN dmz-rig ' "$rigfile"; then rm -f "$rigfile"; echo "removed the rig block alloy-add.sh wrote ($rigfile): not wanted on a server"; fi
  else
    "${aa[@]}" || true
  fi
fi
new="$(mktemp)"; trap 'rm -f "$new"' EXIT
block >"$new"
if [ -f "$config" ] && cmp -s "$new" "$config"; then echo "up to date: $config"; exit 0; fi
if [ -f "$config" ] && ! grep -q '^// BEGIN dmz-forge' "$config"; then die "$config exists and is not this script's file: not overwritten" 1; fi
if [ "$apply" = 0 ]; then
  echo "would write $config:" >&2
  if [ -f "$config" ]; then diff -u "$config" "$new" || true; else cat "$new"; fi
  echo "(review only: add --apply to write it)" >&2
  exit 0
fi
mkdir -p "$(dirname "$config")"
install -m 0644 "$new" "$config"
echo "wrote $config"
if [ "$restart" = 1 ] && [ "$have_systemd" = 1 ]; then systemctl enable --now "$service" && systemctl restart "$service" && echo "restarted $service"
else echo "next: sudo systemctl enable --now $service && sudo systemctl restart $service"; fi
