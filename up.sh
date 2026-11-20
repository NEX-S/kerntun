#!/bin/bash
# One-command client:   sudo kerntun-up   |   sudo kerntun-up down
# up moves the Wi-Fi and NetworkManager into netns "physical", starts kerntun with
# /etc/kerntun/client.toml and checks a CN site, a foreign site and $KEEP (if set: a host
# the caller must not lose); any failure restores the original network. Everything lives
# under /run, so a reboot restores it too. It reruns itself as a transient systemd unit, so
# a terminal or SSH session dropped by the network switch cannot stop it halfway.
set -u
[ -n "${INVOCATION_ID:-}" ] || exec systemd-run -q --unit kerntun-up --collect --wait --pipe -E KEEP="${KEEP:-}" "$(readlink -f "$0")" "$@"
log=/run/kerntun-up.log
keep=${KEEP:-}
say() { echo "$(date +%T) $*" | tee -a "$log"; }
wait_for() { local n=$1; shift; for ((i = 0; i < n; i++)); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
in_physical() { ip netns exec physical "$@"; }

down() {
	say "restoring the original network"
	systemctl stop kerntun-client 2>/dev/null
	ip link del kt0 2>/dev/null
	ip link del kv0 2>/dev/null
	modprobe -r kerntun 2>/dev/null
	systemctl stop NetworkManager wpa_supplicant
	phy=$(in_physical iw dev 2>/dev/null | awk '/^phy#/ { print "phy" substr($1, 5); exit }')
	[ -n "$phy" ] && in_physical iw phy "$phy" set netns 1
	rm -f /run/systemd/system/{NetworkManager,wpa_supplicant}.service.d/kerntun.conf /run/NetworkManager/conf.d/kerntun.conf
	systemctl daemon-reload
	ip netns del physical 2>/dev/null # also returns any phy still inside
	systemctl start NetworkManager
	wait_for 60 sh -c 'ip route show default | grep -q .' && [ -s /run/kerntun-routes ] && ip -batch /run/kerntun-routes 2>/dev/null
	say "restored"
}

fail() { say "FAILED: $*"; down; exit 1; }
check() { local what=$1; shift; "$@" >/dev/null 2>&1 || fail "$what"; say "ok: $what"; }

if [ "${1:-}" = down ]; then
	[ -e /run/netns/physical ] || { echo "kerntun is not up"; exit 0; }
	down
	exit
fi
[ -e /run/netns/physical ] && { echo "kerntun is already up"; exit 0; }
: >"$log"
wifi=$(iw dev | awk '/Interface/ { print $2; exit }')
phy=$(iw dev | awk '/^phy#/ { print "phy" substr($1, 5); exit }')
[ -n "$phy" ] || fail "no Wi-Fi"
# Routes on the Wi-Fi that NetworkManager does not own vanish when it leaves this netns.
ip route show table all dev "$wifi" | grep -vE '^(local|broadcast)|proto (kernel|dhcp|ra)' | sed "s/^/route replace /; s/\$/ dev $wifi/" >/run/kerntun-routes

modprobe kerntun || fail "modprobe kerntun"
ip netns add physical || fail "ip netns add physical"
mkdir -p /run/systemd/system/{NetworkManager,wpa_supplicant}.service.d /run/NetworkManager/conf.d
printf '[Service]\nNetworkNamespacePath=/run/netns/physical\nReadOnlyPaths=/sys\n' >/run/systemd/system/NetworkManager.service.d/kerntun.conf
printf '[Service]\nNetworkNamespacePath=/run/netns/physical\n' >/run/systemd/system/wpa_supplicant.service.d/kerntun.conf
# NetworkManager in physical must leave init alone (its resolved, the shared /etc/resolv.conf, the
# hostname) and kv1 (it would flush 10.98.0.1), and must not tell the LAN our name.
cat >/run/NetworkManager/conf.d/kerntun.conf <<'EOF'
[main]
dns=default
rc-manager=unmanaged
systemd-resolved=false
hostname-mode=none

[connection]
ipv4.dhcp-send-hostname=0
ipv6.dhcp-send-hostname=0

[keyfile]
unmanaged-devices=interface-name:kv1

[connectivity]
enabled=false
EOF
systemctl daemon-reload
systemctl stop NetworkManager wpa_supplicant
iw phy "$phy" set netns name physical || fail "moving $phy into physical"
systemctl start NetworkManager || fail "starting NetworkManager in physical"
say "waiting for the Wi-Fi in physical"
wait_for 60 in_physical ping -c1 -W1 223.5.5.5 || fail "no connectivity in physical"
say "physical is online: $(in_physical ip -4 -o addr show dev "$wifi" | awk '{print $4}')"

systemctl stop kerntun-client 2>/dev/null
systemctl reset-failed kerntun-client 2>/dev/null
since=$(date '+%F %T')
systemd-run -q --unit kerntun-client /usr/local/bin/kerntun client /etc/kerntun/client.toml || fail "starting kerntun"
wait_for 30 sh -c "journalctl -u kerntun-client --since '$since' -o cat | grep -q 'connected over'" || fail "kerntun did not connect"
say "$(journalctl -u kerntun-client --since "$since" -o cat | grep 'connected over' | tail -1)"
check "CN site direct (www.baidu.com)" curl -s -m 8 -o /dev/null https://www.baidu.com
check "foreign site through the tunnel (www.google.com)" curl -s -m 8 -o /dev/null https://www.google.com
[ -n "$keep" ] && check "$keep reachable" timeout 5 bash -c "</dev/tcp/${keep%:*}/${keep#*:}"
say "kerntun is up (stop: sudo kerntun-up down)"
