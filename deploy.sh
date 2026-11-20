#!/bin/bash
# One-click deployment:  ./deploy.sh VPS_IP   (then type the root password)
# Builds kerntun here and sets up an Ubuntu/Debian VPS: the Zabbly kernel if the running one
# is older than 7.3, the DKMS module, unbound, a Let's Encrypt IP certificate and the kerntun
# service. Then installs the client on this machine; start it with `sudo kerntun-up`.
# Re-run it to upgrade or refresh the China lists: the PSK and certificate are kept.
set -euo pipefail
ip=${1:?usage: deploy.sh VPS_IP}
cd "$(dirname "$0")"
src=(Makefile dkms.conf kerntun.h uapi.h main.c udp.c tcp.c crypto.c netlink.c cc.c)

read -rsp "root password for $ip: " KT_PASS && echo
export KT_PASS
tmp=$(mktemp -d)
trap 'ssh -O exit -o ControlPath="$tmp/ssh" "root@$ip" 2>/dev/null; rm -rf "$tmp"' EXIT
printf '#!/bin/sh\nprintf "%%s\\n" "$KT_PASS"\n' >"$tmp/askpass" && chmod 700 "$tmp/askpass"
export SSH_ASKPASS=$tmp/askpass SSH_ASKPASS_REQUIRE=force
vps() { ssh -o ControlMaster=auto -o ControlPath="$tmp/ssh" -o ControlPersist=120 -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new "root@$ip" "$@"; }

echo "== building"
CGO_ENABLED=0 go build -trimpath -ldflags=-s -o "$tmp/kerntun" .

echo "== server kernel"
rc=0
vps bash -s <<'EOF' || rc=$?
set -e
cur=$(uname -r)
[ "$(printf '7.3\n%s\n' "$cur" | sort -V | head -1)" = 7.3 ] && exit 0
. /etc/os-release
mkdir -p /etc/apt/keyrings
curl -fsSL https://pkgs.zabbly.com/key.asc -o /etc/apt/keyrings/zabbly.asc
gpg --show-keys --with-colons /etc/apt/keyrings/zabbly.asc | grep -q '^fpr:*4EFC590696CB15B87C73A3AD82CC8797C838DCFD:' ||
	{ echo "Zabbly key fingerprint mismatch" >&2; exit 1; }
printf 'Types: deb\nURIs: https://pkgs.zabbly.com/kernel/stable\nSuites: %s\nComponents: main\nArchitectures: %s\nSigned-By: /etc/apt/keyrings/zabbly.asc\n' \
	"$VERSION_CODENAME" "$(dpkg --print-architecture)" >/etc/apt/sources.list.d/zabbly-kernel-stable.sources
apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq linux-zabbly >/dev/null
# Boot the new kernel once: if it never comes up, a reboot from the provider's console
# lands on the current kernel again.
new=$(ls /boot/vmlinuz-*zabbly* | sort -V | tail -1) && new=${new#/boot/vmlinuz-}
sed -i 's/^GRUB_DEFAULT=.*/GRUB_DEFAULT=saved/' /etc/default/grub && update-grub 2>/dev/null
sub=$(grep -oP "^submenu '\K[^']+" /boot/grub/grub.cfg)
entry() { grep -oP "^\s+menuentry '\K[^']+" /boot/grub/grub.cfg | grep -F "$1" | grep -v recovery | head -1; }
grub-set-default "$sub>$(entry "$cur")"
grub-reboot "$sub>$(entry "$new")"
exit 10
EOF
if [ $rc = 10 ]; then
	echo "== rebooting into the new kernel"
	vps systemctl reboot || true
	ssh -O exit -o ControlPath="$tmp/ssh" "root@$ip" 2>/dev/null || true
	sleep 20
	for i in $(seq 60); do vps true 2>/dev/null && break; sleep 5; done
	vps 'uname -r | grep -q zabbly' || { echo "the VPS did not come back on the new kernel; reboot it from the console" >&2; exit 1; }
	vps 'sed -i "s/^GRUB_DEFAULT=.*/GRUB_DEFAULT=0/" /etc/default/grub && update-grub 2>/dev/null && grub-editenv - unset saved_entry next_entry'
elif [ $rc != 0 ]; then
	exit $rc
fi

echo "== server"
tar -cf - -C "$tmp" kerntun -C "$PWD/kmod" "${src[@]}" | vps 'rm -rf /root/kt-install && mkdir /root/kt-install && tar -C /root/kt-install -xf -'
read -r psk pin < <(vps bash -s "$ip" <<'EOF'
set -e
exec 3>&1 >&2 # stdout carries only the final "psk pin" line back
ip=$1 d=/root/kt-install
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-upgrade "linux-headers-$(uname -r)" dkms gcc make unbound snapd openssl >/dev/null
snap install --classic certbot >/dev/null && ln -sf /snap/bin/certbot /usr/local/bin/certbot
dkms remove kerntun/1 --all >/dev/null 2>&1 || true
rm -rf /usr/src/kerntun-1 && mkdir /usr/src/kerntun-1 && mv $d/kerntun /usr/local/bin/kerntun && mv $d/* /usr/src/kerntun-1/
dkms add kerntun/1 >/dev/null && dkms install kerntun/1 >/dev/null
cat >/etc/systemd/system/kerntun.service <<UNIT
[Unit]
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/local/bin/kerntun server /etc/kerntun/server.toml
# Unloading drops the tunnels with the process, and the next start loads the module just installed.
ExecStopPost=-modprobe -r kerntun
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
  forward-addr: 1.1.1.1@853#cloudflare-dns.com
  forward-addr: 8.8.8.8@853#dns.google
CONF
mkdir -p /srv/www
[ -f /srv/www/index.html ] || printf '<!doctype html>\n<html lang="en">\n<head><meta charset="utf-8"><title>notes</title></head>\n<body><h1>notes</h1><p>Nothing here yet.</p></body>\n</html>\n' >/srv/www/index.html
psk=$(grep -oP '^psk = "\K[^"]+' /etc/kerntun/server.toml 2>/dev/null || head -c32 /dev/urandom | base64)
install -d -m 0700 /etc/kerntun
umask 077
cat >/etc/kerntun/server.toml <<CONF
cert = "/etc/letsencrypt/live/$ip/fullchain.pem"
key = "/etc/letsencrypt/live/$ip/privkey.pem"
site = "/srv/www"
wan = "$(ip route show default | awk '{print $5; exit}')"

[[client]]
name = "laptop"
psk = "$psk"
address = "10.99.0.2"
CONF
systemctl restart unbound
systemctl daemon-reload && systemctl enable -q kerntun && systemctl restart kerntun
sleep 2
systemctl is-active -q kerntun || { journalctl -u kerntun -n 20 --no-pager; exit 1; }
[ -e /etc/letsencrypt/live/$ip ] || certbot certonly -n -q --agree-tos --register-unsafely-without-email \
	--webroot -w /srv/www --preferred-profile shortlived --ip-address $ip --reuse-key
pin=$(openssl x509 -in /etc/letsencrypt/live/$ip/fullchain.pem -pubkey -noout |
	openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64)
echo "$psk $pin" >&3
EOF
)
[ -n "$pin" ] || { echo "server setup failed" >&2; exit 1; }

echo "== this machine"
sudo dkms remove kerntun/1 --all >/dev/null 2>&1 || true
sudo rm -rf /usr/src/kerntun-1 && sudo mkdir /usr/src/kerntun-1 && sudo cp "${src[@]/#/kmod/}" /usr/src/kerntun-1/
sudo dkms add kerntun/1 >/dev/null && sudo dkms install kerntun/1 >/dev/null
sudo install -m 0755 "$tmp/kerntun" /usr/local/bin/kerntun
sudo install -m 0755 up.sh /usr/local/sbin/kerntun-up
# Fetched by the VPS: GitHub is often unreachable from here before the tunnel is up.
for url in https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf \
	https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt; do
	vps curl -fsS "$url" >"$tmp/${url##*/}"
done
sudo install -D -m 0644 -t /var/lib/kerntun "$tmp/accelerated-domains.china.conf" "$tmp/china.txt"
mode=$(sudo grep -oP '^mode = "\K[^"]+' /etc/kerntun/client.toml 2>/dev/null || echo smart)
sudo install -d -m 0700 /etc/kerntun
printf 'mode = "%s" # smart | global\nserver = "%s"\npin = "%s"\npsk = "%s"\naddress = "10.99.0.2"\n' \
	"$mode" "$ip" "$pin" "$psk" | sudo sh -c 'umask 077 && cat >/etc/kerntun/client.toml'
echo "done: start the client with  sudo kerntun-up  (stop: sudo kerntun-up down)"
