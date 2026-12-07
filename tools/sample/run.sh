#!/bin/sh
# A local sample of dmzd's API and web UI: one fixture node with a few problems to look at.
#
#   tools/sample/run.sh                # builds, makes the fixture, starts the API on 127.0.0.1:8443
#   SAMPLE_PORT=9443 tools/sample/run.sh
#
# Nothing here touches the system: the fixture is a DMZ_ROOT under .sample/ (git-ignored), run as the current user. The API uses a self-signed
# certificate, so the browser will ask you to accept it. Open the URL, paste the token into "API token", press Use. Ctrl-C stops the node.
#
# What the fixture shows:
#   - Alerts: AL-WG-2 (tunnel s2s-b's private key is mode 0640, readable by others: critical; it clears when the mode is fixed) and
#     AL-WG-3 (tunnel s2s-a has no public key: a warning). The AL-SVC-1 and AL-WAN-1 alerts are real: this box runs none of the node's services.
#   - Doctor: the same findings as `dmzctl doctor`, plus the HA checks (the guard reads ready, VRRP is MASTER, no peer is configured).
#   - Plan and apply need a real node (they read the system's interfaces and firewall), so on this fixture they report errors; validate works.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
out=${SAMPLE_DIR:-$here/.sample}
port=${SAMPLE_PORT:-8443}

rm -rf "$out"
mkdir -p "$out/bin" "$out/root/etc/dmz/wg/s2s-a" "$out/root/etc/dmz/wg/s2s-b" "$out/root/run/dmz"
cd "$here"
go build -o "$out/bin/dmzd" ./cmd/dmzd
go build -o "$out/bin/dmzctl" ./cmd/dmzctl

cfg="$out/root/etc/dmz/gateway.yml"
cp examples/vip-ha/node-a.yml "$cfg"
grep -v '^schema_version' examples/vip-ha/dmzd.yml >> "$cfg"   # one file for the sample: node.yml then dmzd.yml (R-CFG-58)
cat >> "$cfg" <<'YAML'
vpn:
  remote:
    transit: 10.99.255.0/30
    tunnels:
      - name: s2s-a
        listen_port: 51841
        address: 172.31.11.1/30
      - name: s2s-b
        listen_port: 51842
        address: 172.31.12.1/30
YAML

# HA: the secret (root-only on a real node), the guard's status and VRRP's state
mkdir -p -m 700 "$out/root/etc/dmz/ha"
printf 'sample-ha-secret\n' > "$out/root/etc/dmz/ha/vrrp.secret"
chmod 600 "$out/root/etc/dmz/ha/vrrp.secret"
printf '{"phase":"ready","ready":true}\n' > "$out/root/run/dmz/ha.guard"
printf 'MASTER\n' > "$out/root/run/dmz/ha.state"

# tunnel keys: s2s-a has a private key but no public key (AL-WG-3); s2s-b's private key is readable by others (AL-WG-2)
printf 'sample-private-a\n' > "$out/root/etc/dmz/wg/s2s-a/private.key"
chmod 600 "$out/root/etc/dmz/wg/s2s-a/private.key"
printf 'sample-private-b\n' > "$out/root/etc/dmz/wg/s2s-b/private.key"
chmod 640 "$out/root/etc/dmz/wg/s2s-b/private.key"
printf 'sample-public-b\n' > "$out/root/etc/dmz/wg/s2s-b/public.key"

token=$("$out/bin/dmzd" token --tokens "$out/tokens.json" create sample admin)
echo
echo "dmzd sample node: https://127.0.0.1:$port/ui/"
echo "API token (shown once): $token"
echo "Paste it into 'API token' in the page and press Use. Ctrl-C stops the node."
echo

DMZ_ROOT="$out/root" exec "$out/bin/dmzd" serve \
  --socket "$out/dmzd.sock" --config "$cfg" --listen "127.0.0.1:$port" \
  --tokens "$out/tokens.json" --cert "$out/api.crt" --key "$out/api.key" --audit "$out/audit.log"
