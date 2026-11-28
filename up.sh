#!/bin/bash
# One-command client:   sudo kerntun-up   |   sudo kerntun-up down
# The persistent kerntun-up.service owns the physical netns, NetworkManager and kerntun-client.
set -u
if [ "${1:-}" = --guard ]; then
	# Cover both IP families in init before a partially completed interface move.
	exec nft -f - <<'EOF'
destroy table inet kerntun_start
table inet kerntun_start {
  chain output { type filter hook output priority filter; policy drop; oifname { "lo", "kt0" } accept; }
  chain forward { type filter hook forward priority filter; policy drop; oifname "kt0" accept; }
}
EOF
fi
if [ "${1:-}" != --service ]; then
	case ${1:-} in
	down) exec systemctl start kerntun-down.service ;;
	"")
		since=@$(date +%s.%N)
		systemctl start kerntun-up.service
		rc=$?
		journalctl -u kerntun-up -u kerntun-client --since "$since" --no-pager -o cat
		exit "$rc"
		;;
	*) echo "usage: kerntun-up [down]" >&2; exit 2 ;;
	esac
fi
shift
set -eo pipefail
rule=/run/udev/rules.d/90-kerntun.rules
say() { echo "$(date +%T) $*"; }
wait_for() { local n=$1; shift; for ((i = 0; i < n; i++)); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
in_physical() { ip netns exec physical "$@"; }

down() {
	local d p phys links
	say "restoring the original network"
	if [ ! -e /run/netns/physical ]; then
		nft destroy table inet kerntun_start
		return
	fi
	rm -f "$rule"
	udevadm control --reload
	systemctl stop kerntun-client
	for d in kt0 kv0; do
		[ ! -e "/sys/class/net/$d" ] || ip link del "$d"
	done
	systemctl stop NetworkManager wpa_supplicant
	# Wi-Fi goes back with its phy; what is left besides lo is wired.
	phys=$(in_physical iw phy | awk '/^Wiphy/ { print $2 }')
	for p in $phys; do in_physical iw phy "$p" set netns 1; done
	links=$(ip -n physical -o link show | awk -F': ' '$2 != "lo" { sub(/@.*/, "", $2); print $2 }')
	for d in $links; do ip -n physical link set "$d" netns 1; done
	rm -f /run/systemd/system/{NetworkManager,wpa_supplicant}.service.d/kerntun.conf /run/NetworkManager/conf.d/kerntun.conf
	systemctl daemon-reload
	systemctl start NetworkManager
	ip netns del physical
	nft destroy table inet kerntun_start
	if [ -d /sys/module/kerntun ]; then
		modprobe -r kerntun || say "network restored; kerntun module remains loaded"
	fi
	say "restored"
}

fail() {
	trap - ERR
	say "FAILED: $*"
	if [ "$(cat /var/lib/kerntun/mode)" = smart ]; then
		down
	else
		say "not restoring direct access; use kerntun-up down to release protection"
	fi
	exit 1
}

if [ "${1:-}" = down ]; then
	down
	exit
fi
trap 'fail "line $LINENO: $BASH_COMMAND"' ERR
modprobe kerntun || fail "modprobe kerntun"
[ -e /run/netns/physical ] || ip netns add physical || fail "ip netns add physical"
# -Z: at boot this may create /run/NetworkManager before NetworkManager does, and SELinux only
# lets it read its own label.
mkdir -pZ /run/systemd/system/{NetworkManager,wpa_supplicant}.service.d /run/NetworkManager/conf.d /run/udev/rules.d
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
# Ternary properties: global defaults only take numbers, "false" is silently ignored.
ipv4.dhcp-send-hostname=0
ipv6.dhcp-send-hostname=0

[keyfile]
unmanaged-devices=interface-name:kv1

[connectivity]
enabled=false
EOF
systemctl daemon-reload
systemctl stop NetworkManager wpa_supplicant
printf 'SUBSYSTEM=="net", ACTION=="add", TEST=="device", TEST!="phy80211", RUN+="/usr/sbin/ip link set $name netns physical"\nSUBSYSTEM=="ieee80211", ACTION=="add", RUN+="/usr/sbin/iw phy $name set netns name physical"\n' >"$rule"
udevadm control --reload
# Reuse a surviving namespace without ever moving its interfaces back to init.
for d in /sys/class/net/*; do
	[ -e "$d/device" ] && [ ! -e "$d/phy80211" ] || continue
	ip link set "${d##*/}" netns physical || [ ! -e "$d" ] || fail "moving $d into physical"
done
for p in /sys/class/ieee80211/*; do
	[ -e "$p" ] || continue
	iw phy "${p##*/}" set netns name physical || [ ! -e "$p" ] || fail "moving $p into physical"
done
systemctl start NetworkManager || fail "starting NetworkManager in physical"
wait_for 60 in_physical ip -4 route get "$(sed -n 's/^server = "\([^"]*\)"/\1/p' /etc/kerntun/client.toml)" || fail "no route to server"

systemctl start kerntun-client || fail "kerntun did not connect"
nft destroy table inet kerntun_start
say "kerntun is up (stop: sudo kerntun-up down)"
