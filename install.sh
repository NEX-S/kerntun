#!/bin/bash
# Client install (Fedora):  ./install.sh root@VPS_IP [-p PORT] DOWN/UP [ADDRESS] [NAME]
# DOWN/UP is this line's speed in Mbit/s, e.g. 300/30 (100 alone means 100/100). Registers this
# machine with the server set up by deploy.sh as NAME (default: the hostname) at ADDRESS (default:
# the next free 10.99.0.x), then installs the server's kerntun and module, kerntun-up, the China
# lists, /etc/kerntun/client.toml, persistent systemd/D-Bus control and a per-user GNOME Shell
# extension. Start it with `sudo kerntun-up`; optionally enable boot startup with
# `sudo systemctl enable kerntun-up`. Re-run it to upgrade or change the speed: the address, PSK,
# mode, cn_dns and dns in client.toml, and the existing boot enablement are kept.
set -euo pipefail
port=22
while [ $# -gt 0 ]; do
	case $1 in
	-p) port=$2 && shift ;;
	-p*) port=${1#-p} ;;
	*@*) target=$1 ;;
	*.*.*.*) address=$1 ;;
	[0-9]*) speed=$1 ;;
	*) name=$1 ;;
	esac
	shift
done
[ -n "${target:-}" ] && [ -n "${speed:-}" ] || { echo "usage: install.sh root@VPS_IP [-p PORT] DOWN/UP [ADDRESS] [NAME]" >&2; exit 2; }
ip=${target#*@}
cd "$(dirname "$0")"
cfg=/etc/kerntun/client.toml
keep() { sudo grep -oP "^$1 = \K[^ #]+" $cfg 2>/dev/null || echo "$2"; } # KEY's value in client.toml, else $2
address=${address:-$(keep address '' | tr -d '"')}

tmp=$(mktemp -d)
trap 'ssh -O exit -o ControlPath="$tmp/ssh" "$target" 2>/dev/null; rm -rf "$tmp"' EXIT
vps() { ssh -o ControlMaster=auto -o ControlPath="$tmp/ssh" -o ControlPersist=120 -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p "$port" "$target" "$@"; }

echo "== registering with the server"
read -r address psk pin < <(vps bash -s "$address" "${name:-$(hostname -s)}" <<'EOF'
set -e
exec 3>&1 >&2 # stdout carries only the final "address psk pin" line back
d=/etc/kerntun/clients address=$1 name=$2
if [ -z "$address" ]; then
	for i in $(seq 2 254); do [ -e $d/10.99.0.$i.toml ] || { address=10.99.0.$i; break; }; done
fi
f=$d/$address.toml
psk=$(grep -oP '^psk = "\K[^"]+' $f 2>/dev/null || head -c32 /dev/urandom | base64)
entry=$(printf 'name = "%s"\npsk = "%s"' "$name" "$psk")
if [ "$(cat $f 2>/dev/null)" != "$entry" ]; then
	(umask 077 && echo "$entry" >$f)
	systemctl restart kerntun # the other clients reconnect within seconds
	sleep 2
	systemctl is-active -q kerntun || { journalctl -u kerntun -n 20 --no-pager; exit 1; }
fi
cert=$(grep -oP '^cert = "\K[^"]+' /etc/kerntun/server.toml)
pin=$(openssl x509 -in $cert -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64)
echo "$address $psk $pin" >&3
EOF
)

echo "== installing"
sudo dnf install -y -q dkms "kernel-devel-$(uname -r)" iw iproute-tc
vps cat /usr/local/bin/kerntun >"$tmp/kerntun"
sudo dkms remove kerntun/1 --all >/dev/null 2>&1 || true
sudo rm -rf /usr/src/kerntun-1 && sudo mkdir /usr/src/kerntun-1
vps tar -C /usr/src/kerntun-1 -cf - . | sudo tar -C /usr/src/kerntun-1 -xf -
sudo dkms add kerntun/1 >/dev/null && sudo dkms install kerntun/1 >/dev/null
sudo install -m 0755 "$tmp/kerntun" /usr/local/bin/kerntun
sudo install -m 0755 up.sh /usr/local/sbin/kerntun-up
sudo install -m 0644 -t /etc/systemd/system systemd/*.service
sudo install -D -m 0644 dbus/io.github.nex_s.kerntun.service /usr/local/share/dbus-1/system-services/io.github.nex_s.kerntun.service
sudo install -D -m 0644 dbus/io.github.nex_s.kerntun.conf /etc/dbus-1/system.d/io.github.nex_s.kerntun.conf
sudo install -D -m 0644 polkit/io.github.nex_s.kerntun.policy /usr/share/polkit-1/actions/io.github.nex_s.kerntun.policy
sudo systemctl daemon-reload
sudo systemctl reload dbus
gnome-extensions pack --force --out-dir "$tmp" --extra-source=icons extension
gnome-extensions install --force "$tmp/kerntun@nex-s.github.io.shell-extension.zip"
# Fetched by the VPS: GitHub is often unreachable from here before the tunnel is up.
for url in https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf \
	https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt; do
	vps curl -fsS "$url" >"$tmp/${url##*/}"
done
sudo install -D -m 0644 -t /var/lib/kerntun "$tmp/accelerated-domains.china.conf" "$tmp/china.txt"
mode=$(keep mode '"smart"') cn_dns=$(keep cn_dns '"223.5.5.5"') dns=$(keep dns '"10.99.0.1"')
sudo install -d -m 0700 /etc/kerntun
sudo sh -c "umask 077 && cat >$cfg" <<EOF
# smart | global
mode = $mode
server = "$ip"
pin = "$pin"
psk = "$psk"
address = "$address"
# this line's speed in Mbit/s
down = ${speed%/*}
up = ${speed#*/}
# smart mode: the resolver for the listed CN domains, reached directly
cn_dns = $cn_dns
# every other name, through the tunnel; 10.99.0.1 is the server's unbound (DoT upstreams)
dns = $dns
EOF
echo "done: sudo kerntun-up   (stop: sudo kerntun-up down)"
