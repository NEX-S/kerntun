#!/bin/bash
# One-command client:   sudo kerntun-up   |   sudo kerntun-up down
# The persistent kerntun-up.service owns the physical netns, NetworkManager and kerntun-client.
# up checks a CN site and a foreign site; any failure restores the original network. Everything lives under /run, so without boot enablement
# a reboot restores it too. systemctl enable kerntun-up starts the same checks at boot.
set -u
if [ "${1:-}" != --service ]; then
	case ${1:-} in
	down) exec systemctl stop kerntun-up.service ;;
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
rule=/run/udev/rules.d/90-kerntun.rules
say() { echo "$(date +%T) $*"; }
wait_for() { local n=$1; shift; for ((i = 0; i < n; i++)); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
in_physical() { ip netns exec physical "$@"; }

down() {
	say "restoring the original network"
	rm -f "$rule" && udevadm control --reload
	systemctl stop kerntun-client 2>/dev/null
	ip link del kt0 2>/dev/null
	ip link del kv0 2>/dev/null
	modprobe -r kerntun 2>/dev/null
	systemctl stop NetworkManager wpa_supplicant
	# Wi-Fi goes back with its phy; what is left besides lo is wired.
	for p in $(in_physical iw phy 2>/dev/null | awk '/^Wiphy/ { print $2 }'); do in_physical iw phy "$p" set netns 1; done
	for d in $(ip -n physical -o link show 2>/dev/null | awk -F': ' '$2 != "lo" { print $2 }'); do ip -n physical link set "$d" netns 1; done
	rm -f /run/systemd/system/{NetworkManager,wpa_supplicant}.service.d/kerntun.conf /run/NetworkManager/conf.d/kerntun.conf
	systemctl daemon-reload
	ip netns del physical 2>/dev/null
	systemctl start NetworkManager
	say "restored"
}

fail() { say "FAILED: $*"; down; exit 1; }
check() { local what=$1; shift; "$@" >/dev/null 2>&1 || fail "$what"; say "ok: $what"; }

if [ "${1:-}" = down ]; then
	down
	exit
fi
# An interrupted teardown may have left the namespace behind.
[ -e /run/netns/physical ] && down
# The network cards: every netdev with a device behind it.
cards=$(for d in /sys/class/net/*; do [ -e "$d/device" ] && echo "${d##*/}"; done)
modprobe kerntun || fail "modprobe kerntun"
ip netns add physical || fail "ip netns add physical"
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
# A wireless netdev cannot change netns alone: it moves with its phy.
for d in $cards; do
	[ -e "/sys/class/net/$d/phy80211" ] || ip link set "$d" netns physical || fail "moving $d into physical"
done
for p in $(iw phy 2>/dev/null | awk '/^Wiphy/ { print $2 }'); do
	iw phy "$p" set netns name physical || fail "moving $p into physical"
done
printf 'SUBSYSTEM=="net", ACTION=="add", TEST=="device", TEST!="phy80211", RUN+="/usr/sbin/ip link set $name netns physical"\nSUBSYSTEM=="ieee80211", ACTION=="add", RUN+="/usr/sbin/iw phy $name set netns name physical"\n' >"$rule"
udevadm control --reload
systemctl start NetworkManager || fail "starting NetworkManager in physical"
say "waiting for the network in physical"
cn_dns=$(sed -n 's/^cn_dns = "\([^"]*\)"/\1/p' /etc/kerntun/client.toml)
wait_for 60 in_physical ping -c1 -W1 "$cn_dns" || fail "no connectivity in physical"
say "physical is online: $(in_physical ip -4 route get "$cn_dns" | head -1)"

systemctl start kerntun-client || fail "kerntun did not connect"
check "CN site direct (www.baidu.com)" curl -s -m 8 -o /dev/null https://www.baidu.com
check "foreign site through the tunnel (www.google.com)" curl -s -m 8 -o /dev/null https://www.google.com
say "kerntun is up (stop: sudo kerntun-up down)"
