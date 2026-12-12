#!/bin/bash
# Server deployment:  ./deploy.sh root@VPS_IP [-p PORT] MBPS
# MBPS is what the VPS can send, in Mbit/s. Builds kerntun here and sets up an Ubuntu/Debian VPS:
# the Zabbly kernel if the running one is older than 7.3, the DKMS module, unbound, a Let's
# Encrypt certificate for <VPS_IP>.nip.io and the kerntun service. Then run install.sh on each client.
# Re-run it to upgrade: the certificate and the registered clients are kept.
set -euo pipefail
port=22
while [ $# -gt 0 ]; do
	case $1 in
	-p) port=$2 && shift ;;
	*@*) target=$1 ;;
	*) mbps=$1 ;;
	esac
	shift
done
[ -n "${target:-}" ] && [ -n "${mbps:-}" ] || { echo "usage: deploy.sh root@VPS_IP [-p PORT] MBPS" >&2; exit 2; }
[[ $mbps =~ ^[1-9][0-9]*$ ]] || { echo "invalid bandwidth: $mbps" >&2; exit 2; }
ip=$(python3 -c 'import ipaddress, sys; print(ipaddress.IPv4Address(sys.argv[1]))' "${target#*@}")
cd "$(dirname "$0")"
src=(Makefile dkms.conf kerntun.h uapi.h main.c udp.c tcp.c crypto.c netlink.c)

tmp=$(mktemp -d)
trap 'ssh -O exit -o ControlPath="$tmp/ssh" "$target" 2>/dev/null || :; rm -rf "$tmp"' EXIT
vps() { ssh -o ControlMaster=auto -o ControlPath="$tmp/ssh" -o ControlPersist=120 -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p "$port" "$target" "$@"; }

echo "== building"
CGO_ENABLED=0 go build -trimpath -ldflags=-s -o "$tmp/kerntun" .

echo "== server kernel"
expected=$(vps bash -s <<'EOF'
set -euo pipefail
exec 3>&1 >&2
cur=$(uname -r)
[ "$(printf '7.3\n%s\n' "$cur" | sort -V | head -1)" = 7.3 ] && exit 0
. /etc/os-release
mkdir -p /etc/apt/keyrings
curl -fsSL https://pkgs.zabbly.com/key.asc -o /etc/apt/keyrings/zabbly.asc
fingerprints=$(gpg --show-keys --with-colons /etc/apt/keyrings/zabbly.asc | awk -F: '$1 == "pub" {primary=1} $1 == "fpr" && primary {print $10; primary=0}')
[ "$fingerprints" = 4EFC590696CB15B87C73A3AD82CC8797C838DCFD ] ||
	{ echo "Zabbly key fingerprint mismatch" >&2; exit 1; }
printf 'Types: deb\nURIs: https://pkgs.zabbly.com/kernel/stable\nSuites: %s\nComponents: main\nArchitectures: %s\nSigned-By: /etc/apt/keyrings/zabbly.asc\n' \
	"$VERSION_CODENAME" "$(dpkg --print-architecture)" >/etc/apt/sources.list.d/zabbly-kernel-stable.sources
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq linux-zabbly >/dev/null
# Boot the new kernel once: if it never comes up, a reboot from the provider's console
# lands on the current kernel again.
new=$(printf '%s\n' /boot/vmlinuz-*zabbly* | sort -V | tail -1)
test -f "$new"
new=${new#/boot/vmlinuz-}
sed -i '/^GRUB_DEFAULT=/d' /etc/default/grub
echo GRUB_DEFAULT=saved >>/etc/default/grub
update-grub
sub=$(grep -oP "^submenu '\K[^']+" /boot/grub/grub.cfg)
entry() { awk -F"'" -v k="$1" '/^[[:space:]]+menuentry / && index($2,k) && !index($2,"recovery") {print $2; exit}' /boot/grub/grub.cfg; }
old_entry=$(entry "$cur")
new_entry=$(entry "$new")
[ -n "$old_entry" ] && [ -n "$new_entry" ] || { echo 'missing GRUB menu entry' >&2; exit 1; }
grub-set-default "$sub>$old_entry"
grub-reboot "$sub>$new_entry"
printf '%s\n' "$new" >&3
EOF
)
if [ -n "$expected" ]; then
	echo "== rebooting into the new kernel"
	vps systemctl reboot || true
	ssh -O exit -o ControlPath="$tmp/ssh" "$target" 2>/dev/null || true
	sleep 20
	for i in $(seq 60); do vps true 2>/dev/null && break; sleep 5; done
	[ "$(vps uname -r)" = "$expected" ] || { echo "the VPS did not come back on the new kernel; reboot it from the console" >&2; exit 1; }
	vps 'sed -i "s/^GRUB_DEFAULT=.*/GRUB_DEFAULT=0/" /etc/default/grub && update-grub && grub-editenv - unset saved_entry next_entry'
fi

echo "== server"
tar -cf - -C "$tmp" kerntun -C "$PWD/kmod" "${src[@]}" | vps 'rm -rf /root/kt-install && mkdir /root/kt-install && tar -C /root/kt-install -xf -'
vps bash -s "$ip" "$mbps" <<'EOF'
set -euo pipefail
ip=$1 mbps=$2 d=/root/kt-install
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-upgrade "linux-headers-$(uname -r)" dkms gcc make nftables iproute2 unbound snapd openssl python3-tomli >/dev/null
snap install --classic certbot >/dev/null
ln -sf /snap/bin/certbot /usr/local/bin/certbot
if [ -d /var/lib/dkms/kerntun/1 ]; then dkms remove kerntun/1 --all >/dev/null; fi
rm -rf /usr/src/kerntun-1
mkdir /usr/src/kerntun-1
mv $d/kerntun /usr/local/bin/kerntun
mv $d/* /usr/src/kerntun-1/
dkms add kerntun/1 >/dev/null
dkms install kerntun/1 >/dev/null
cat >/etc/systemd/system/kerntun.service <<'UNIT'
[Unit]
Wants=network-online.target
After=network-online.target

[Service]
ExecStartPre=modprobe kerntun
ExecStart=/usr/local/bin/kerntun server /etc/kerntun/server.toml
ExecStopPost=sh -c 'ip -br link show type kerntun | sed -nE "s/ .*//; s/^kt-[0-9]+$/link del &/p" | ip -batch -'
ExecStopPost=modprobe -r -w 3000 kerntun
Restart=always

[Install]
WantedBy=multi-user.target
UNIT
cat >/etc/unbound/unbound.conf.d/kerntun.conf <<CONF
server:
  interface: 10.99.0.1
  ip-freebind: yes
  access-control: 10.99.0.0/24 allow
  tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt
forward-zone:
  name: "."
  forward-tls-upstream: yes
  # Without the #name, unbound does not check the upstream's certificate name.
  forward-addr: 1.1.1.1@853#cloudflare-dns.com
  forward-addr: 8.8.8.8@853#dns.google
CONF
mkdir -p /srv/www
[ -f /srv/www/index.html ] || printf '<!doctype html>\n<html lang="en">\n<head><meta charset="utf-8"><title>notes</title></head>\n<body><h1>notes</h1><p>Nothing here yet.</p></body>\n</html>\n' >/srv/www/index.html
install -d -m 0700 /etc/kerntun /etc/kerntun/clients
wan=$(ip -j -4 route show default | python3 -c 'import json, sys; print(json.load(sys.stdin)[0]["dev"])')
cat >/etc/kerntun/server.toml <<CONF
cert = "/etc/letsencrypt/live/$ip.nip.io/fullchain.pem"
key = "/etc/letsencrypt/live/$ip.nip.io/privkey.pem"
site = "/srv/www"
wan = "$wan"
bandwidth = $mbps
CONF
systemctl restart unbound
systemctl daemon-reload
systemctl enable -q kerntun
systemctl restart kerntun
sleep 2
systemctl is-active -q kerntun || { journalctl -u kerntun -n 20 --no-pager; exit 1; }
# The name costs nothing and needs no registration; --reuse-key keeps the clients' pin stable.
[ -e /etc/letsencrypt/live/$ip.nip.io ] || certbot certonly -n -q --agree-tos --register-unsafely-without-email \
	--webroot -w /srv/www -d $ip.nip.io --reuse-key
EOF
echo "done: now run install.sh on each client"
