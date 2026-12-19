#!/usr/bin/env bash
# Ship a dmz rig node's logs to Loki with Grafana Alloy: add a managed block to the node's Alloy configuration, and a
# systemd drop-in that lets Alloy read the journal without getting in the way of the tests. Run it ON the node.
#
# Host names (owner, 2026-11-17): the machines are called rig1-hosta, rig1-hostb, rig2-host, rig1-cli, rig2-cli, rig1-isp, rig2-isp, rig-sa-a, rig-sa-b, rig-sa-cli,
# rig-sa-isp, rig1b-hosta, rig1b-hostb, and their runner labels are the same. The `host` label is that name; the new label `node` carries the logical name the suites use
# (hosta, cli1, cliw, clic, sa-a ...), so an old query {host="hosta"} becomes {node="hosta"} or {host="rig1-hosta"}. rig_name() accepts the old names and short labels.
# The rig (docs/ci/TEST-PLAN.md): hosta, hostb, hostc are the firewalls under test, cli1 and cli2 are LAN clients, cliw is the
# "internet". clic is the controller and fake ISP of the single-node lane (hostc and cli2; docs/ci/RIG-NETWORK.md), on the main segment. The shared-ha rig (tests/rig/sa/network.json) has sa-a and sa-b (firewalls), sa-cli (client) and sa-isp (the fake ISP).
# Rig 1b, the second HA pair (docs/ci/RIG-NETWORK.md; 2026-11-17): hosta-2 (dmz-testhosta-2, 10.77.5.180), hostb-2 (10.77.5.181), and the reserved cli1-2 and cliw-2 have slots here, label topology=rig-1b
# ({rig="dmz", topology="rig-1b"} finds the pair) and ship to the main rig's Loki address.
# rig-fedora (Fedora 45; 2026-12-01): rig-fedora-1a, -1b, -cli, -isp (the machines' own names rig-fed-1a ..., the runner labels, and the short names fed-1a ... are accepted; node label fed-1a ...), topology=fedora,
# 1a and 1b role dut. They sit on 10.77.9.x like the sa-* nodes, so --loki-url is required. Fedora has no grafana-alloy package: use --install-upstream (needs curl and python3, both in the Fedora image).
# rig-deb (Debian 13; 2026-12-15, Q-PKG-9): rig-deb-a, rig-deb-b (role dut), rig-deb-cli, rig-deb-isp; the host name is the runner label and Loki's host label, the short
# names deb-a ... are accepted and are the node label; topology=debian. --loki-url is required (the segment is not recorded yet). Debian main has no grafana-alloy: --install-upstream.
# Imported from the dmz-formula (tools/alloy-add.sh, 2026-11-08); changed here for the sa-* nodes and rig 1b. Every node ships its whole systemd journal (kernel lines included, so the firewall's `dmz-drop:` log arrives
# too) and the rig's own log files, labelled so that {rig="dmz", host="hosta"} finds one node and {rig="dmz", role="dut"}
# all three firewalls. The labels (job, host, unit, level) follow the other hosts already in Loki.
#
#   tools/alloy-add.sh                      review: print what would change, change nothing
#   sudo tools/alloy-add.sh --apply         make the change (a timestamped backup is kept; `alloy validate` gates it)
#   sudo tools/alloy-add.sh --apply --restart   ... and enable and restart Alloy
#   tools/alloy-add.sh --status             is it running, can it reach Loki, how many lines were sent or dropped
#   sudo tools/alloy-add.sh --remove --apply    take the block and the drop-in out again (after a test campaign)
#
# What it changes (only with --apply):
#   the Alloy configuration      a block between `// BEGIN dmz-rig` and `// END dmz-rig`: a loki.write to the rig's Loki,
#                                a loki.source.journal with its relabel rules, a loki.source.file for the rig's log files.
#                                In a configuration directory (the Arch default) it is its own file, dmz-rig.alloy; with a
#                                single-file setup (--config FILE, or /etc/alloy/config.alloy) it is appended to that file.
#                                Running the script again compares the block with what it would write now and updates it;
#                                nothing outside the markers is ever touched.
#   grafana-alloy.service        ONLY when this machine has no such unit (the package is not installed) and you give --install-upstream or
#                                --exec (or --own-unit): the script then installs its own complete unit, so no package is needed. It
#                                runs the binary you chose against the configuration directory as a dynamic user with the
#                                systemd-journal group, state in /var/lib/grafana-alloy, the limits below and --disable-reporting.
#   <service>.service.d/dmz-rig.conf   (a machine WITH the package's unit) a drop-in for the Alloy unit: low CPU, IO and memory priority (the performance tests
#                                must not feel it), `--disable-reporting` (Alloy would otherwise call home from a firewall
#                                under test), and the systemd-journal group when the service user is not already in it.
#
# Things to know before running it on the rig:
#   - Alloy loads EVERY *.alloy file in its configuration directory (the Arch package's /etc/grafana-alloy, and this script's own
#     unit). So the block goes into its own file, /etc/grafana-alloy/dmz-rig.alloy, and a packaged sample config.alloy stays
#     untouched. Nothing here needs the distribution's package; tools/rig/provision.sh does not install it (a change to that script
#     runs the rig-provision workflow on every node).
#   - THE ARCH PACKAGE HAS NO JOURNAL SUPPORT. Its grafana-alloy is built without libsystemd, so `loki.source.journal` logs
#     "is not enabled" (at info level only, which the packaged config hides) and ships nothing; the files part works. Upstream's
#     release binary has it. No package is needed or wanted: on a node, as root,
#         sudo tools/alloy-add.sh --install-upstream --apply --restart
#     downloads upstream's release, checks it against SHA256SUMS (and that it contains libsystemd and runs), installs it as
#     /usr/local/bin/alloy, and, when the machine has no grafana-alloy.service, installs the script's own unit for it. With the
#     package's unit present it points that unit at the new binary through a drop-in instead (or --own-unit replaces it).
#     The script warns when the binary it will run lacks libsystemd, and --status fails on it (the check reads the binary,
#     not the log: the "not enabled" line is invisible at the packaged log level).
#   - The rig's own log files are matched with local.file_match: loki.source.file does not expand globs by itself.
#   - Shipping is a plain outbound HTTP flow from the node to Loki (default http://10.77.1.250:3100). The firewall under
#     test sees it. Tests that count packets or connections on a DUT may notice it: run the first campaign with it on,
#     compare, and `--remove` it if a test depends on silence. Never route it through a test tunnel.
#   - A node that is reconfigured by a test loses Loki for a while; Alloy retries and keeps its place in the journal.
#
# Options:
#   --apply             make the change; without it nothing on disk is changed
#   --restart           with --apply: `systemctl enable --now` and restart Alloy afterwards (otherwise the command is printed)
#   --remove            with --apply: remove the managed block and the drop-in instead of writing them
#   --status            only check a running node (no changes); see above
#   --print             only print the block, without reviewing any file
#   --host NAME         the host label (default: this machine's short hostname with a leading dmz-test or dmz- removed, so
#                       dmz-testhosta is hosta, dmz-cli1 is cli1 and dmz-sa-a is sa-a; must be a rig node unless --any-host)
#   --role ROLE         dut | client | wan (default: from the node name: *-hosta, *-hostb, rig2-host dut; *-isp wan; *-cli and *-cliN client)
#   --topology NAME     which rig the node belongs to: the label `topology` on every line it ships (default from the node name: sa-* shared-ha,
#                       hosta-2, hostb-2, cli1-2 and cliw-2 rig-1b (the second HA pair), the other rig nodes main (rig-1, rig-2 and their cliw), anything else other). {rig="dmz", topology="shared-ha"} then
#                       finds the sa rig and {topology="main"} the main rig
#   --any-host          allow a hostname that is not one of the rig nodes
#   --loki-url URL      the Loki push URL (default $DMZ_LOKI_URL, else http://10.77.1.250:3100/loki/api/v1/push). REQUIRED on the sa-* nodes:
#                       they sit on the shared-ha rig's own segment (10.77.9.0/24), so the main rig's default may not be reachable from
#                       there and the script will not guess (only --remove works without it)
#   --logfile GLOB      the rig's own log files (default /var/lib/dmz-rig/*.log); --no-files ships the journal only
#   --max-age DUR       how far back a first start reads the journal (default 12h)
#   --config FILE       the Alloy file to manage (default: /etc/grafana-alloy/dmz-rig.alloy when /etc/grafana-alloy is a
#                       directory, else /etc/alloy/config.alloy)
#   --service NAME      grafana-alloy | alloy (default: detected)
#   (ALLOY_BIN=/path names the alloy binary used to validate; default: `grafana-alloy` or `alloy` on PATH)
#   --dropin-dir DIR    where the drop-in goes (default /etc/systemd/system/<service>.service.d)
#   --install-upstream  with --apply: download upstream's release binary (SHA256SUMS checked, the binary must contain libsystemd and
#                       run), install it as /usr/local/bin/alloy and run the unit with it (implies --exec). Needs curl and python3.
#   --upstream-version V  the release to install (default 1.20.1)
#   --install-path PATH   where to install it (default /usr/local/bin/alloy)
#   --own-unit          install the script's own unit even where a package unit exists (it is written to /etc/systemd/system, which
#                       overrides the package's); implied when no unit exists and --install-upstream or --exec is given
#   --unit-dir DIR      where the own unit goes (default /etc/systemd/system)
#   --exec PATH         run the unit with this alloy binary (the drop-in replaces the first word of ExecStart); see above
#   --no-dropin         leave the unit alone (then the journal group and the reporting flag are yours to set)
#   --no-systemd        do not call systemctl at all (for a dry run elsewhere, and for the tests)
#   -h, --help          this text
#
# Exit codes: 0 done / nothing to do / proposal printed, 1 could not change it safely (or --status found a problem), 2 usage error.
set -euo pipefail

RIG_NODES="rig1-hosta rig1-hostb rig2-host rig1-cli rig1-cli2 rig2-cli rig1-isp rig2-isp rig-sa-a rig-sa-b rig-sa-cli rig-sa-isp rig-sa-isp2 rig1b-hosta rig1b-hostb rig1b-cli rig1b-isp rig-fedora-1a rig-fedora-1b rig-fedora-cli rig-fedora-isp rig-deb-a rig-deb-b rig-deb-cli rig-deb-isp"   # the host names of 2026-11-17, then rig 1b, rig-fedora and rig-deb (docs/ci/RIG-NETWORK.md)
DEFAULT_LOKI="http://10.77.1.250:3100/loki/api/v1/push"

rig_name() {   # any name of a rig host (the new rigN-<role> name, the short label, or the old dmz-test.../dmz-... name) to the new host name = the runner label = Loki's host label
  case "$1" in
    hosta|dmz-testhosta) echo rig1-hosta ;;
    hostb|dmz-testhostb) echo rig1-hostb ;;
    hostc|dmz-testhostc) echo rig2-host ;;
    cli1|dmz-cli1) echo rig1-cli ;;
    cli3) echo rig1-cli2 ;;
    cli2|dmz-cli2) echo rig2-cli ;;
    cliw|dmz-cliw) echo rig1-isp ;;
    clic|dmz-clic) echo rig2-isp ;;
    sa-a|dmz-sa-a) echo rig-sa-a ;;
    sa-b|dmz-sa-b) echo rig-sa-b ;;
    sa-cli|dmz-sa-cli) echo rig-sa-cli ;;
    sa-isp|dmz-sa-isp) echo rig-sa-isp ;;
    sa-isp2|dmz-sa-isp2) echo rig-sa-isp2 ;;
    hosta-2|dmz-testhosta-2) echo rig1b-hosta ;;
    hostb-2|dmz-testhostb-2) echo rig1b-hostb ;;
    cli1-2|dmz-cli1-2) echo rig1b-cli ;;
    cliw-2|dmz-cliw-2) echo rig1b-isp ;;
    fed-1a|rig-fed-1a) echo rig-fedora-1a ;;
    fed-1b|rig-fed-1b) echo rig-fedora-1b ;;
    fed-cli|rig-fed-cli) echo rig-fedora-cli ;;
    fed-isp|rig-fed-isp) echo rig-fedora-isp ;;
    deb-a) echo rig-deb-a ;;
    deb-b) echo rig-deb-b ;;
    deb-cli) echo rig-deb-cli ;;
    deb-isp) echo rig-deb-isp ;;
    *) echo "$1" ;;
  esac
}
rig_node() {   # the logical name the suites use for a new host name (Loki's `node` label)
  case "$1" in
    rig1-hosta) echo hosta ;;
    rig1-hostb) echo hostb ;;
    rig2-host) echo hostc ;;
    rig1-cli) echo cli1 ;;
    rig1-cli2) echo cli3 ;;
    rig2-cli) echo cli2 ;;
    rig1-isp) echo cliw ;;
    rig2-isp) echo clic ;;
    rig-sa-a) echo sa-a ;;
    rig-sa-b) echo sa-b ;;
    rig-sa-cli) echo sa-cli ;;
    rig-sa-isp) echo sa-isp ;;
    rig-sa-isp2) echo sa-isp2 ;;
    rig1b-hosta) echo hosta-2 ;;
    rig1b-hostb) echo hostb-2 ;;
    rig1b-cli) echo cli1-2 ;;
    rig1b-isp) echo cliw-2 ;;
    rig-fedora-1a) echo fed-1a ;;
    rig-fedora-1b) echo fed-1b ;;
    rig-fedora-cli) echo fed-cli ;;
    rig-fedora-isp) echo fed-isp ;;
    rig-deb-a) echo deb-a ;;
    rig-deb-b) echo deb-b ;;
    rig-deb-cli) echo deb-cli ;;
    rig-deb-isp) echo deb-isp ;;
    *) echo "$1" ;;
  esac
}
default_host() {   # minimal images (Arch base, containers) may have no `hostname` command
  local h="${DMZD_CI_HOSTNAME:-}"   # DMZD_CI_HOSTNAME replaces the machine's own name (the tests; the same variable as tools/ci-setup.sh)
  if [ -z "$h" ] && command -v hostname >/dev/null 2>&1; then h="$(hostname -s 2>/dev/null || hostname 2>/dev/null || true)"; fi
  [ -n "$h" ] || h="$(cat /proc/sys/kernel/hostname 2>/dev/null || true)"
  [ -n "$h" ] || h="$(uname -n 2>/dev/null || true)"
  h="${h%%.*}"
  # the rig's machines are called dmz-testhosta, dmz-testhostb, dmz-cli1, dmz-cliw ...; the labels use the short names of tests/rig/network.json
  case "$h" in dmz-test-*) h="${h#dmz-test-}" ;; dmz-test*) h="${h#dmz-test}" ;; dmz-*) h="${h#dmz-}" ;; esac
  rig_name "${h:-localhost}"
}

apply=0 restart=0 remove=0 status=0 print_only=0 any_host=0 no_dropin=0 no_systemd=0 no_files=0
loki_given=0; [ -z "${DMZ_LOKI_URL:-}" ] || loki_given=1
host="$(default_host)" role="" topology="" loki_url="${DMZ_LOKI_URL:-$DEFAULT_LOKI}" logfile="/var/lib/dmz-rig/*.log" max_age="12h"
config="" service="" dropin_dir="" exec_path="" install_upstream=0 upstream_version="1.20.1" install_path="/usr/local/bin/alloy" own_unit=0 unit_dir="/etc/systemd/system"

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
die() { echo "alloy-add: $1" >&2; exit "${2:-1}"; }
say() { printf '%-5s %s\n' "$1" "$2" >&2; }       # review lines go to stderr so stdout stays the proposal
work="" new="" blk=""
cleanup() { [ -z "$work" ] || rm -rf "$work"; rm -f "$new" "$blk" "${new:+$new.next}"; }
trap cleanup EXIT

while [ $# -gt 0 ]; do
  case "$1" in
    --apply) apply=1; shift ;;
    --restart) restart=1; shift ;;
    --remove) remove=1; shift ;;
    --status) status=1; shift ;;
    --print) print_only=1; shift ;;
    --host) host="${2:?--host needs a name}"; shift 2 ;;
    --role) role="${2:?--role needs dut, client or wan}"; shift 2 ;;
    --topology) topology="${2:?--topology needs a name}"; shift 2 ;;
    --any-host) any_host=1; shift ;;
    --loki-url) loki_url="${2:?--loki-url needs a URL}"; loki_given=1; shift 2 ;;
    --logfile) logfile="${2:?--logfile needs a glob}"; shift 2 ;;
    --no-files) no_files=1; shift ;;
    --max-age) max_age="${2:?--max-age needs a duration}"; shift 2 ;;
    --config) config="${2:?--config needs a file}"; shift 2 ;;
    --service) service="${2:?--service needs a name}"; shift 2 ;;
    --dropin-dir) dropin_dir="${2:?--dropin-dir needs a directory}"; shift 2 ;;
    --own-unit) own_unit=1; shift ;;
    --unit-dir) unit_dir="${2:?--unit-dir needs a directory}"; shift 2 ;;
    --install-upstream) install_upstream=1; shift ;;
    --upstream-version) upstream_version="${2:?--upstream-version needs a version}"; shift 2 ;;
    --install-path) install_path="${2:?--install-path needs a path}"; shift 2 ;;
    --exec) exec_path="${2:?--exec needs the path of an alloy binary}"; shift 2 ;;
    --no-dropin) no_dropin=1; shift ;;
    --no-systemd) no_systemd=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "alloy-add: unknown option $1" >&2; usage >&2; exit 2 ;;
  esac
done

# ---- validate every value that ends up inside the configuration (quotes and newlines would break it, or inject) ----
[[ "$host" =~ ^[A-Za-z0-9_.-]+$ ]] || die "--host may only contain letters, digits, dots, dashes and underscores" 2
host="$(rig_name "$host")"   # --host accepts the new name, the short label (hosta) or the old name (dmz-testhosta): the host label is the new name
known=0
for n in $RIG_NODES; do [ "$n" != "$host" ] || known=1; done
if [ "$any_host" = 0 ] && [ "$known" = 0 ]; then
  die "'$host' is not a rig node (${RIG_NODES}); this script is for them. Use --host NAME for the node you mean, or --any-host" 2
fi
if [ -z "$role" ]; then
  case "$host" in *-hosta|*-hostb|rig2-host|rig-sa-a|rig-sa-b|rig-fedora-1a|rig-fedora-1b|rig-deb-a|rig-deb-b) role=dut ;; *-isp|*-isp[0-9]) role=wan ;; *-cli|*-cli[0-9]) role=client ;; *) role=other ;; esac
fi
[[ "$role" =~ ^(dut|client|wan|other)$ ]] || die "--role must be dut, client or wan" 2
if [ -z "$topology" ]; then
  case "$host" in rig-sa-*) topology=shared-ha ;; rig-fedora-*) topology=fedora ;; rig-deb-*) topology=debian ;; rig1b-*) topology=rig-1b ;; *) if [ "$known" = 1 ]; then topology=main; else topology=other; fi ;; esac
fi
[[ "$topology" =~ ^[a-z0-9_-]+$ ]] || die "--topology may only contain lower-case letters, digits, dashes and underscores" 2
case "$host" in
  rig-sa-*|rig-fedora-*|rig-deb-*) if [ "$loki_given" = 0 ] && [ "$remove" = 0 ]; then
          die "'$host' is on a rig segment of its own (shared-ha 10.77.9.x, rig-fedora, rig-deb): give the Loki push URL that is reachable from there with --loki-url (or DMZ_LOKI_URL); the main rig's default ($DEFAULT_LOKI) is not assumed to be" 2
        fi ;;
esac
[[ "$loki_url" =~ ^https?://[A-Za-z0-9_.:@/%?=\&+-]+$ ]] || die "--loki-url must be an http(s) URL without spaces or quotes" 2
# Alloy posts to the URL exactly as given: a bare http://host:3100 gets a 404 and the logs are dropped.
if [[ "$loki_url" =~ ^https?://[^/]+/?$ ]]; then loki_url="${loki_url%/}/loki/api/v1/push"; say INFO "--loki-url had no path; using $loki_url"; fi
[[ "$logfile" =~ ^/[A-Za-z0-9_./*?@+:-]+$ ]] || die "--logfile must be an absolute path or glob without spaces or quotes" 2
[[ "$max_age" =~ ^[0-9]+(s|m|h|d)$ ]] || die "--max-age is a duration such as 12h" 2
[ -z "$service" ] || [[ "$service" =~ ^[A-Za-z0-9_.@-]+$ ]] || die "--service is not a valid unit name" 2
[[ "$upstream_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--upstream-version is a version such as 1.20.1" 2
[[ "$install_path" =~ ^/[A-Za-z0-9_./+-]+$ ]] || die "--install-path must be an absolute path without spaces or quotes" 2
[ "$install_upstream" = 0 ] || [ -n "$exec_path" ] || exec_path="$install_path"
[ -z "$exec_path" ] || [[ "$exec_path" =~ ^/[A-Za-z0-9_./+-]+$ ]] || die "--exec must be an absolute path without spaces or quotes" 2
loki_base="${loki_url%%/loki/api/v1/push*}"

# ---- the block ----
# Component labels are fixed (dmz_rig*): a re-run finds its own block by the markers, and an unmanaged component with the
# same label is refused rather than overwritten.
block() {
  echo "// BEGIN dmz-rig (managed by tools/alloy-add.sh: run the script again to update it, do not edit by hand)"
  cat <<EOF
loki.write "dmz_rig" {
  endpoint {
    url = "${loki_url}"
  }
  external_labels = {
    rig      = "dmz",
    topology = "${topology}",
    role     = "${role}",
  }
}

loki.relabel "dmz_rig_journal" {
  forward_to = []

  rule {
    source_labels = ["__journal__systemd_unit"]
    target_label  = "unit"
  }

  rule {
    source_labels = ["__journal_priority_keyword"]
    target_label  = "level"
  }

  rule {
    source_labels = ["__journal_syslog_identifier"]
    target_label  = "syslog_identifier"
  }

  rule {
    source_labels = ["__journal__transport"]
    target_label  = "transport"
  }
}

loki.source.journal "dmz_rig" {
  max_age       = "${max_age}"
  labels        = {
    job  = "systemd-journal",
    host = "${host}",
    node = "$(rig_node "$host")",
  }
  relabel_rules = loki.relabel.dmz_rig_journal.rules
  forward_to    = [loki.write.dmz_rig.receiver]
}
EOF
  if [ "$no_files" = 0 ]; then
    cat <<EOF

local.file_match "dmz_rig_files" {
  path_targets = [
    {
      __path__ = "${logfile}",
      job      = "dmz-rig",
      host     = "${host}",
      node     = "$(rig_node "$host")",
    },
  ]
}

loki.source.file "dmz_rig_files" {
  targets    = local.file_match.dmz_rig_files.targets
  forward_to = [loki.write.dmz_rig.receiver]
}
EOF
  fi
  echo "// END dmz-rig"
}

if [ "$print_only" = 1 ]; then block; exit 0; fi

# ---- the unit's service name and the files it uses ----
have_systemd=1; { [ "$no_systemd" = 1 ] || ! command -v systemctl >/dev/null 2>&1; } && have_systemd=0
if [ -z "$service" ]; then
  service=grafana-alloy       # the Arch package's name, and the one the own unit takes
  if [ "$have_systemd" = 1 ] && systemctl cat alloy >/dev/null 2>&1 && ! systemctl cat grafana-alloy >/dev/null 2>&1; then service=alloy; fi
fi
unit_file="$unit_dir/${service}.service"
own_marker="Generated by tools/alloy-add.sh (own unit)"
if [ "$own_unit" = 0 ]; then
  if [ -f "$unit_file" ] && grep -q "$own_marker" "$unit_file"; then own_unit=1
  elif [ "$have_systemd" = 1 ] && ! systemctl cat "$service" >/dev/null 2>&1 && { [ "$install_upstream" = 1 ] || [ -n "$exec_path" ]; }; then
    own_unit=1; say INFO "there is no $service unit on this machine: this script installs its own ($unit_file)"
  fi
fi
# an own unit that is already installed keeps its binary when the run gives none
if [ "$own_unit" = 1 ] && [ -z "$exec_path" ] && [ -f "$unit_file" ]; then
  exec_path="$(sed -n 's/^ExecStart=\([^ ]*\) .*/\1/p' "$unit_file" | head -1)"
fi
if [ "$own_unit" = 1 ] && [ -z "$exec_path" ] && [ "$remove" = 0 ] && [ "$status" = 0 ]; then
  die "the own unit needs an alloy binary: add --install-upstream (downloads and verifies one) or --exec /path/to/alloy" 2
fi
alloy_bin="${ALLOY_BIN:-}"
if [ -z "$alloy_bin" ]; then
  for b in grafana-alloy alloy; do command -v "$b" >/dev/null 2>&1 && { alloy_bin="$b"; break; }; done
fi
if [ -z "$config" ]; then
  if [ -d /etc/grafana-alloy ] || [ ! -f /etc/alloy/config.alloy ]; then config=/etc/grafana-alloy/dmz-rig.alloy; else config=/etc/alloy/config.alloy; fi
fi
# in a directory setup the service loads every *.alloy file next to ours: validate them together
cfg_dir="$(dirname "$config")"; dir_mode=0
case "$(basename "$config")" in dmz-rig.alloy) dir_mode=1 ;; esac
[ -n "$dropin_dir" ] || dropin_dir="/etc/systemd/system/${service}.service.d"
dropin="$dropin_dir/dmz-rig.conf"

alloy_check() {   # 0 = ok or cannot be checked here, 1 = alloy rejects the file (or, in a directory setup, the whole directory)
  [ -n "$alloy_bin" ] || return 0
  local target="$1"; [ "$dir_mode" = 1 ] && [ -d "$cfg_dir" ] && [ "$1" = "$config" ] && target="$cfg_dir"
  if "$alloy_bin" validate --help >/dev/null 2>&1; then "$alloy_bin" validate "$target" >/dev/null 2>&1; else "$alloy_bin" fmt "$1" >/dev/null 2>&1; fi
}

# ---- --status: look at a running node, change nothing ----
if [ "$status" = 1 ]; then
  rc=0
  if [ "$have_systemd" = 1 ]; then
    if systemctl is-active --quiet "$service" 2>/dev/null; then say OK "$service is running"
    else say FAIL "$service is not running (sudo systemctl enable --now $service)"; rc=1; fi
  else say INFO "no systemctl: not checking the service"; fi
  if [ -f "$config" ] && grep -q "^// BEGIN dmz-rig " "$config"; then say OK "$config has the dmz-rig block"
  else say FAIL "$config has no dmz-rig block (run: sudo $0 --apply)"; rc=1; fi
  if command -v curl >/dev/null 2>&1; then
    r="$(curl -sS -m 5 "$loki_base/ready" 2>&1 || true)"
    case "$r" in
      ready*) say OK "Loki at $loki_base is ready" ;;
      *) say WARN "Loki at $loki_base says: ${r:-nothing} (a restart shows 'Ingester not ready' for a while)"; rc=1 ;;
    esac
    m="$(curl -sS -m 5 http://127.0.0.1:12345/metrics 2>/dev/null || true)"
    if [ -n "$m" ]; then
      sent="$(awk '/^loki_write_sent_entries_total/ {s+=$NF} END {printf "%d", s}' <<<"$m")"
      dropped="$(awk '/^loki_write_dropped_entries_total/ {s+=$NF} END {printf "%d", s}' <<<"$m")"
      say OK "Alloy has sent $sent entries and dropped $dropped"
      [ "$dropped" = 0 ] || { say WARN "dropped entries: Loki rejected or could not be reached (limits, labels or the network)"; rc=1; }
    else say INFO "Alloy's own metrics (127.0.0.1:12345) did not answer"; fi
  fi
  # the reliable test is the binary the unit runs: the "not enabled" message is only logged at info, and the packaged
  # config.alloy sets the log level to warn, so its absence from the journal proves nothing
  bin_run=""
  [ "$have_systemd" = 1 ] && bin_run="$(systemctl show "$service" -p ExecStart --value 2>/dev/null | sed -n 's/.*argv\[\]=\([^ ]*\) .*/\1/p' | head -1)"
  if [ -f "$bin_run" ]; then
    if grep -aq libsystemd "$bin_run" 2>/dev/null; then say OK "$bin_run has journal support (libsystemd)"
    else say FAIL "$bin_run was built without journal support (no libsystemd): nothing from the journal is shipped, only the files (see --help: --exec)"; rc=1; fi
  fi
  # only the current run of the unit: errors from before the last restart (a fixed config) are history
  since=""; [ "$have_systemd" = 1 ] && since="$(systemctl show "$service" -p ActiveEnterTimestamp --value 2>/dev/null || true)"
  unit_log() { if [ -n "$since" ]; then journalctl -u "$service" --since "$since" --no-pager 2>/dev/null; else journalctl -u "$service" -n 300 --no-pager 2>/dev/null; fi; }
  if command -v journalctl >/dev/null 2>&1 && unit_log | grep -q "journal is not enabled"; then
    say FAIL "$service logged 'loki.source.journal is not enabled': this alloy build has no journal support"; rc=1
  fi
  if command -v journalctl >/dev/null 2>&1 && unit_log | grep -q "failed to tail file"; then
    say WARN "$service logged 'failed to tail file' since its last start: check the --logfile glob and permissions (journalctl -u $service | grep tail)"
  fi
  if command -v journalctl >/dev/null 2>&1 && ! journalctl -n 1 -q >/dev/null 2>&1; then
    say WARN "this user cannot read the journal; Alloy needs the systemd-journal group (the drop-in sets it)"
  fi
  say INFO "read the logs back in Grafana: {rig=\"dmz\", host=\"$host\"}"
  exit "$rc"
fi

# ---- the drop-in (a machine with the package's unit) or the own unit ----
[ "$own_unit" = 0 ] || no_dropin=1
journal_group_line=""
need_journal_group() {   # the service user must be in systemd-journal; the Arch package's sysusers already does that
  local u=""
  [ "$have_systemd" = 1 ] && u="$(systemctl show "$service" -p User --value 2>/dev/null || true)"
  [ -n "$u" ] || return 0
  id -nG "$u" 2>/dev/null | tr ' ' '\n' | grep -qx systemd-journal && return 1
  return 0
}
if need_journal_group; then
  journal_group_line="# read the journal (the kernel's dmz-drop lines and every unit)
SupplementaryGroups=systemd-journal
"
fi
unit_content() {
  local cfgarg="$config"; [ "$dir_mode" = 1 ] && cfgarg="$cfg_dir"
  cat <<EOF
# ${own_marker}: Grafana Alloy for a dmz rig node. Remove with: tools/alloy-add.sh --remove --apply
[Unit]
Description=Grafana Alloy (dmz rig log shipper)
Documentation=https://grafana.com/docs/alloy
Wants=network-online.target
After=network-online.target

[Service]
Restart=always
RestartSec=5
# no account to create: a dynamic user that may read the journal (the kernel's dmz-drop lines and every unit)
DynamicUser=yes
SupplementaryGroups=systemd-journal
StateDirectory=grafana-alloy
Environment=HOSTNAME=%H
# Alloy reports usage to Grafana by default; a firewall under test has no business calling out for that
ExecStart=${exec_path} run --disable-reporting --storage.path=/var/lib/grafana-alloy/data ${cfgarg}
ExecReload=/usr/bin/env kill -HUP \$MAINPID
TimeoutStopSec=20s
# the tests measure throughput and packet counts: Alloy runs behind them
Nice=10
CPUWeight=10
IOWeight=10
MemoryMax=384M

[Install]
WantedBy=multi-user.target
EOF
}
dropin_content() {
  cat <<EOF
# Generated by tools/alloy-add.sh: Alloy on a dmz rig node. Remove with: tools/alloy-add.sh --remove --apply
[Service]
${journal_group_line}# the tests measure throughput and packet counts: Alloy runs behind them
Nice=10
CPUWeight=10
IOWeight=10
MemoryMax=384M
EOF
  if [ -n "${reporting_exec:-}" ]; then
    echo "# Alloy reports usage to Grafana by default; a firewall under test has no business calling out for that"
    echo "ExecStart="
    echo "ExecStart=${reporting_exec}"
  fi
}
# ---- --install-upstream: a verified journal-capable binary ----
sha256_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; fi; }
if [ "$install_upstream" = 1 ] && [ "$remove" = 0 ]; then
  case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) die "no upstream alloy build for $(uname -m)" ;; esac
  base="${ALLOY_UPSTREAM_BASE:-https://github.com/grafana/alloy/releases/download/v${upstream_version}}"
  zipname="alloy-linux-${arch}.zip"
  if [ "$apply" != 1 ]; then
    say INFO "would download $base/$zipname, verify it against $base/SHA256SUMS and install it as $install_path"
  else
    command -v curl >/dev/null 2>&1 || die "--install-upstream needs curl"
    command -v python3 >/dev/null 2>&1 || die "--install-upstream needs python3 (to unzip)"
    work="$(mktemp -d)"
    say INFO "downloading $base/$zipname"
    curl -sS -m 600 -fL -o "$work/$zipname" "$base/$zipname" || die "could not download $base/$zipname"
    curl -sS -m 60 -fL -o "$work/SHA256SUMS" "$base/SHA256SUMS" || die "could not download $base/SHA256SUMS"
    want="$(awk -v f="$zipname" '$2==f {print $1}' "$work/SHA256SUMS")"
    [ -n "$want" ] || die "SHA256SUMS has no entry for $zipname"
    got="$(sha256_of "$work/$zipname")"
    [ "$got" = "$want" ] || die "checksum mismatch for $zipname (expected $want, got $got): nothing was installed"
    say OK "checksum of $zipname matches SHA256SUMS"
    python3 -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extract(sys.argv[2], sys.argv[3])' "$work/$zipname" "alloy-linux-${arch}" "$work" \
      || die "could not unzip $zipname"
    bin="$work/alloy-linux-${arch}"; chmod 0755 "$bin"
    grep -aq libsystemd "$bin" || die "the downloaded binary has no journal support (no libsystemd): nothing was installed"
    "$bin" --version >/dev/null 2>&1 || die "the downloaded binary does not run on this machine: nothing was installed"
    mkdir -p "$(dirname "$install_path")" 2>/dev/null || die "cannot create $(dirname "$install_path"); run with sudo"
    install -m 0755 "$bin" "$install_path.new" && mv -f "$install_path.new" "$install_path" || die "cannot install $install_path; run with sudo"
    say OK "installed $install_path ($("$install_path" --version 2>&1 | head -1))"
    alloy_bin="${ALLOY_BIN:-$install_path}"
  fi
fi

reporting_exec=""   # the whole ExecStart line when the drop-in has to replace it (another binary, --disable-reporting)
effective_bin="${exec_path:-$alloy_bin}"
if [ "$no_dropin" = 0 ] && [ "$have_systemd" = 1 ]; then
  cur="$(systemctl show "$service" -p ExecStart --value 2>/dev/null | sed -n 's/.*argv\[\]=\(.*\) ; ignore_errors=.*/\1/p' | head -1)"
  if [ -z "$cur" ]; then
    say WARN "cannot read $service's ExecStart (is grafana-alloy installed?): the drop-in will not disable usage reporting${exec_path:+ or switch to $exec_path}; do that by hand"
  else
    new_exec="$cur"
    [ -z "$exec_path" ] || new_exec="$(sed "s#^[^ ]*#${exec_path}#" <<<"$new_exec")"
    effective_bin="${exec_path:-${cur%% *}}"
    if grep -q -- '--disable-reporting' <<<"$new_exec"; then say OK "$service already runs with --disable-reporting"
    elif [ -x "$effective_bin" ] && ! "$effective_bin" run --help 2>&1 | grep -q -- 'disable-reporting'; then
      say WARN "$effective_bin has no --disable-reporting flag; not adding it"
    else
      new_exec="$(sed 's# run # run --disable-reporting #' <<<"$new_exec")"
      grep -q -- '--disable-reporting' <<<"$new_exec" || say WARN "ExecStart has no 'run' subcommand to add --disable-reporting to: $cur"
    fi
    [ "$new_exec" = "$cur" ] || reporting_exec="$new_exec"
  fi
fi
# the Arch build has no libsystemd, so its journal source is a silent no-op: say so before it costs a campaign of empty logs
if [ -n "$exec_path" ] && [ ! -x "$exec_path" ]; then
  [ "$apply" = 1 ] && die "--exec $exec_path is not an executable file (see the install commands in --help)"
  say WARN "--exec $exec_path does not exist here (yet)"
elif [ -f "${effective_bin:-}" ] && ! grep -aq libsystemd "$effective_bin" 2>/dev/null; then
  say WARN "$effective_bin was built without journal support (no libsystemd): the journal part of this configuration would ship nothing."
  say WARN "install upstream's release binary and use --exec (--help shows the commands); the files part works either way"
fi

# ---- helpers on the configuration ----
outside() { awk -v b="// BEGIN dmz-rig " -v e="// END dmz-rig" 'index($0,b)==1{skip=1} !skip{print} skip&&index($0,e)==1{skip=0}' "$1"; }
# ... and without the blank line that separated it from the text before it
outside_trimmed() { outside "$1" | awk '{l[NR]=$0} END{n=NR; while (n>0 && l[n]=="") n--; for (i=1;i<=n;i++) print l[i]}'; }
has_region() { grep -q "^// BEGIN dmz-rig " "$1" && grep -q "^// END dmz-rig\$" "$1"; }

new=$(mktemp); blk=$(mktemp)
timestamp="$(date +%Y%m%d-%H%M%S)"

# ---- --remove ----
if [ "$remove" = 1 ]; then
  rc=0
  if [ -f "$config" ] && has_region "$config"; then
    outside_trimmed "$config" > "$new"
    echo "# proposed change to $config: the dmz-rig block is removed"; block | sed 's/^/- /'
    if [ "$apply" = 1 ]; then
      [ -w "$config" ] || die "$config is not writable by $(id -un); run with sudo"
      cp -p "$config" "$config.bak-$timestamp-dmz-rig"
      if [ "$dir_mode" = 1 ] && [ -z "$(tr -d ' \t\n' < "$new")" ]; then rm -f "$config"; say OK "removed $config, which held only the block (backup: $config.bak-$timestamp-dmz-rig)"
      else cat "$new" > "$config"; say OK "removed the block from $config (backup: $config.bak-$timestamp-dmz-rig)"; fi
    fi
  else say INFO "$config has no dmz-rig block"; fi
  if [ -f "$dropin" ]; then
    echo "# proposed: delete $dropin"
    if [ "$apply" = 1 ]; then
      rm -f "$dropin"; rmdir "$dropin_dir" 2>/dev/null || true
      [ "$have_systemd" = 0 ] || systemctl daemon-reload
      say OK "removed $dropin"
    fi
  fi
  if [ -f "$unit_file" ] && grep -q "$own_marker" "$unit_file"; then
    echo "# proposed: stop and disable $service, delete $unit_file (the binary stays: ${exec_path:-$install_path})"
    if [ "$apply" = 1 ]; then
      if [ "$have_systemd" = 1 ]; then systemctl disable --now "$service" || true; fi
      rm -f "$unit_file"; [ "$have_systemd" = 0 ] || systemctl daemon-reload
      say OK "removed the own unit $unit_file"
    fi
    own_removed=1
  fi
  [ "$apply" = 1 ] || say INFO "nothing was changed. To apply: sudo $0 --remove --apply"
  [ "$apply" = 0 ] || [ "$restart" = 0 ] || [ "${own_removed:-0}" = 1 ] || [ "$have_systemd" = 0 ] || systemctl restart "$service" || rc=1
  exit "$rc"
fi

# ---- build the new configuration ----
block > "$blk"
if [ -f "$config" ] && [ -s "$config" ]; then
  [ -r "$config" ] || die "$config is not readable by $(id -un); run with sudo"
  say INFO "reviewing $config"
  if has_region "$config"; then
    region=1
    old_region=$(awk -v b="// BEGIN dmz-rig " -v e="// END dmz-rig" 'index($0,b)==1{p=1} p{print} p&&index($0,e)==1{exit}' "$config")
  else
    region=0; old_region=""
    # an unmanaged component with one of our labels would clash with ours: leave the file alone
    if grep -Eq '^[[:space:]]*loki\.(write|relabel|source\.(journal|file))[[:space:]]+"dmz_rig[A-Za-z0-9_]*"' "$config"; then
      say FAIL "$config has components labelled dmz_rig* outside a managed block: not touching it. Remove them, or put them between the // BEGIN dmz-rig and // END dmz-rig markers"
      echo "# block to add by hand:"; cat "$blk"; exit 1
    fi
    # another journal source without `matches` ships every unit already: ours would send the lines twice
    if awk '/^[[:space:]]*loki\.source\.journal[[:space:]]+"/ {inb=1; m=0; next} inb && /^[[:space:]]*matches[[:space:]]*=/ {m=1} inb && /^}/ {if(!m) f=1; inb=0} END {exit !f}' "$config"; then
      say WARN "$config already has a loki.source.journal without matches: it ships every unit, so this block would send the journal twice"
    fi
  fi
  if [ "$region" = 1 ]; then
    if [ "$old_region" = "$(cat "$blk")" ]; then config_same=1; else config_same=0; fi
    awk -v b="// BEGIN dmz-rig " -v e="// END dmz-rig" -v f="$blk" '
      index($0,b)==1 { while ((getline line < f) > 0) print line; skip=1 }
      !skip { print }
      skip && index($0,e)==1 { skip=0 }' "$config" > "$new"
    shown="$(printf '%s\n' "$old_region" | sed 's/^/- /')
$(sed 's/^/+ /' "$blk")"
  else
    config_same=0
    { cat "$config"; [ -z "$(tail -c1 "$config")" ] || echo; echo; cat "$blk"; } > "$new"
    shown="$(sed 's/^/+ /' "$blk")"
  fi
else
  if [ "$dir_mode" = 1 ] && [ -f "$cfg_dir/config.alloy" ]; then say INFO "creating $config next to the packaged $cfg_dir/config.alloy (left untouched)"
  elif [ "$dir_mode" = 1 ] && [ ! -d "$cfg_dir" ]; then say WARN "$cfg_dir does not exist: is grafana-alloy installed? (pacman -S grafana-alloy) This creates the file anyway"
  else say INFO "no Alloy configuration at $config: creating it"; fi
  config_same=0; cp "$blk" "$new"; shown="$(sed 's/^/+ /' "$blk")"
fi

# ---- the drop-in compared with what is installed ----
dropin_same=1
if [ "$no_dropin" = 0 ]; then
  if [ -f "$dropin" ] && [ "$(dropin_content)" = "$(cat "$dropin")" ]; then dropin_same=1; else dropin_same=0; fi
fi

unit_same=1; stale_dropin=0
if [ "$own_unit" = 1 ]; then
  if [ -f "$unit_file" ] && [ "$(unit_content)" = "$(cat "$unit_file")" ]; then unit_same=1; else unit_same=0; fi
  [ ! -f "$dropin" ] || stale_dropin=1       # a drop-in left by an earlier run on the package's unit would override ExecStart
fi

# ---- show ----
if [ "$config_same" = 1 ] && [ "$dropin_same" = 1 ] && [ "$unit_same" = 1 ] && [ "$stale_dropin" = 0 ]; then
  say OK "the dmz-rig block and the $([ "$own_unit" = 1 ] && echo unit || echo drop-in) are up to date: nothing to do"; exit 0
fi
if [ "$config_same" = 0 ]; then echo "# proposed change to $config (+ new, - removed)"; printf '%s\n' "$shown"; fi
if [ "$dropin_same" = 0 ]; then echo "# proposed $dropin"; dropin_content | sed 's/^/+ /'; fi
if [ "$unit_same" = 0 ]; then echo "# proposed $unit_file"; unit_content | sed 's/^/+ /'; fi
if [ "$stale_dropin" = 1 ]; then echo "# proposed: delete the drop-in $dropin (the own unit replaces it)"; fi
if [ "$apply" != 1 ]; then say INFO "nothing was changed. To apply: sudo $0 --apply --restart"; exit 0; fi

# ---- apply ----
if [ "$config_same" = 0 ]; then
  mkdir -p "$(dirname "$config")" 2>/dev/null || die "cannot create $(dirname "$config"); run with sudo"
  if [ -f "$config" ]; then
    [ -w "$config" ] || die "$config is not writable by $(id -un); run with sudo"
    baseline=skip
    if [ -n "$alloy_bin" ]; then
      if alloy_check "$config"; then baseline=ok; else baseline=bad; say WARN "alloy already rejects the current configuration; the check will not gate this change"; fi
    else say INFO "alloy is not on PATH (grafana-alloy installed?): the result is not validated here"; fi
    backup="$config.bak-$timestamp-dmz-rig"
    cp -p "$config" "$backup"
    cat "$new" > "$config"            # in place, so owner, group and mode are unchanged
    if [ "$baseline" = ok ] && ! alloy_check "$config"; then
      cat "$backup" > "$config"
      die "alloy rejected the new configuration; the original was restored (backup: $backup)"
    fi
    say OK "updated $config (backup: $backup)"
  else
    alloy_check "$new" || die "alloy rejected the new configuration; nothing was written"
    cat "$new" > "$config" || die "cannot write $config; run with sudo"
    # next to the other *.alloy files of the directory (the service loads them all): a duplicate component label would show here
    if ! alloy_check "$config"; then rm -f "$config"; die "alloy rejects the directory $cfg_dir with the new file in it (a duplicate component label?); the new file was removed"; fi
    say OK "wrote $config"
  fi
fi
if [ "$dropin_same" = 0 ]; then
  mkdir -p "$dropin_dir" 2>/dev/null || die "cannot create $dropin_dir; run with sudo"
  dropin_content > "$dropin" || die "cannot write $dropin; run with sudo"
  chmod 0644 "$dropin"
  [ "$have_systemd" = 0 ] || systemctl daemon-reload
  say OK "wrote $dropin"
fi
if [ "$unit_same" = 0 ]; then
  mkdir -p "$unit_dir" 2>/dev/null || die "cannot create $unit_dir; run with sudo"
  unit_content > "$unit_file" || die "cannot write $unit_file; run with sudo"
  chmod 0644 "$unit_file"; say OK "wrote $unit_file"
fi
if [ "$stale_dropin" = 1 ]; then rm -f "$dropin"; rmdir "$dropin_dir" 2>/dev/null || true; say OK "removed the stale drop-in $dropin"; fi
if { [ "$unit_same" = 0 ] || [ "$stale_dropin" = 1 ]; } && [ "$have_systemd" = 1 ]; then systemctl daemon-reload; fi
if [ "$restart" = 1 ] && [ "$have_systemd" = 1 ]; then
  systemctl enable --now "$service" && systemctl restart "$service" && say OK "$service enabled and restarted" \
    || die "could not start $service; the files are changed, start it yourself (journalctl -u $service)"
elif [ "$have_systemd" = 1 ]; then
  say INFO "start shipping: sudo systemctl enable --now $service && sudo systemctl restart $service"
fi
say INFO "then check it: tools/alloy-add.sh --status    (and in Grafana: {rig=\"dmz\", host=\"$host\"})"
