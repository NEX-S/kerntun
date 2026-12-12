#!/bin/bash
# Client install (Fedora):  ./install.sh root@VPS_IP [-p PORT] DOWN/UP [ADDRESS] [NAME]
# DOWN/UP is this line's speed in Mbit/s, e.g. 300/30 (100 alone means 100/100). Registers this
# machine with the server set up by deploy.sh as NAME (default: the hostname) at ADDRESS (default:
# the next free 10.99.0.x), then installs the server's kerntun and module, kerntun-up, the China
# lists, /etc/kerntun/client.toml, the systemd units, a polkit rule and a per-user GNOME Shell
# extension. Start it with `sudo kerntun-up`; optionally enable boot startup with
# `sudo systemctl enable kerntun-up`. Re-run it to upgrade or change the speed: the address, PSK,
# cn_dns and dns in client.toml, the mode and the existing boot enablement are kept.
set -euo pipefail
port=22
while [ $# -gt 0 ]; do
	case $1 in
	-p) port=$2 && shift ;;
	*@*) target=$1 ;;
	*.*.*.*) address=$1 ;;
	[0-9]*) speed=$1 ;;
	*) name=$1 ;;
	esac
	shift
done
[ -n "${target:-}" ] && [ -n "${speed:-}" ] || { echo "usage: install.sh root@VPS_IP [-p PORT] DOWN/UP [ADDRESS] [NAME]" >&2; exit 2; }
[[ $speed =~ ^[1-9][0-9]*(/[1-9][0-9]*)?$ ]] || { echo "invalid speed: $speed" >&2; exit 2; }
ip=$(python3 -c 'import ipaddress, sys; print(ipaddress.IPv4Address(sys.argv[1]))' "${target#*@}")
cd "$(dirname "$0")"
cfg=/etc/kerntun/client.toml
settings=$(sudo python3 - "$cfg" "${address:-}" <<'PY'
import ipaddress, sys, tomllib
try:
    with open(sys.argv[1], 'rb') as f:
        cfg = tomllib.load(f)
except FileNotFoundError:
    cfg = {}
addr = sys.argv[2] or cfg.get('address')
if addr:
    ip = ipaddress.IPv4Address(addr)
    if ip not in ipaddress.IPv4Network('10.99.0.0/24') or not 2 <= ip.packed[-1] <= 254:
        sys.exit('client address must be 10.99.0.2 through 10.99.0.254')
print(ipaddress.IPv4Address(cfg.get('cn_dns', '223.5.5.5')), ipaddress.IPv4Address(cfg.get('dns', '10.99.0.1')), addr or '')
PY
)
read -r cn_dns dns address <<<"$settings"

tmp=$(mktemp -d)
trap 'ssh -O exit -o ControlPath="$tmp/ssh" "$target" 2>/dev/null || :; rm -rf "$tmp"' EXIT
vps() { ssh -o ControlMaster=auto -o ControlPath="$tmp/ssh" -o ControlPersist=120 -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -p "$port" "$target" "$@"; }

echo "== registering with the server"
args=$(python3 -c 'import shlex, sys; print(shlex.join(sys.argv[1:]))' "$address" "${name:-$(hostname -s)}")
registration=$(vps "python3 - $args" <<'PY'
import base64, fcntl, hashlib, json, os, secrets, subprocess, sys, time, tomli
from pathlib import Path

def config(path):
    with path.open('rb') as f:
        return tomli.load(f)

def b64(data):
    return base64.b64encode(data).decode()

os.chdir('/etc/kerntun/clients')
cert = config(Path('../server.toml'))['cert']
pub = subprocess.check_output(['openssl', 'x509', '-in', cert, '-pubkey', '-noout'])
der = subprocess.check_output(['openssl', 'pkey', '-pubin', '-outform', 'DER'], input=pub)
pin = b64(hashlib.sha256(der).digest())
fcntl.flock(os.open('.', os.O_RDONLY), fcntl.LOCK_EX)
address, name = sys.argv[1:]
if not address:
    for i in range(2, 255):
        address = f'10.99.0.{i}'
        if not Path(f'{address}.toml').exists():
            break
    else:
        sys.exit('no free client address')
path = Path(f'{address}.toml')
old = config(path) if path.exists() else None
psk = old['psk'] if old is not None else b64(secrets.token_bytes(32))
if len(base64.b64decode(psk, validate=True)) != 32:
    sys.exit(f'invalid PSK in {path}')
if old is None or old['name'] != name:
    os.umask(0o077)
    staged = path.with_suffix('.tmp')
    previous = path.read_bytes() if old is not None else None
    staged.write_text(f'name = {json.dumps(name, ensure_ascii=False)}\npsk = "{psk}"\n')
    os.replace(staged, path)
    try:
        subprocess.run(['systemctl', 'restart', 'kerntun'], check=True, stdout=sys.stderr)
        time.sleep(2)
        subprocess.run(['systemctl', 'is-active', '--quiet', 'kerntun'], check=True)
    except subprocess.CalledProcessError:
        if previous is None:
            path.unlink()
        else:
            staged.write_bytes(previous)
            os.replace(staged, path)
        subprocess.run(['systemctl', 'restart', 'kerntun'], check=True, stdout=sys.stderr)
        raise
print(address, psk, pin)
PY
)
read -r address psk pin <<<"$registration"

echo "== fetching client files"
# The VPS can reach GitHub before the tunnel is up. Stage the whole set before replacing anything.
vps bash -s <<'EOF' | tar -C "$tmp" -xf -
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$d"
curl -fsS --fail-early --parallel --parallel-immediate --remote-name-all \
	https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf \
	https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt
tar -cf - accelerated-domains.china.conf china.txt -C /usr/local/bin kerntun -C /usr/src kerntun-1
EOF

echo "== installing"
sudo dnf install -y -q dkms "kernel-devel-$(uname -r)" iw iproute-tc
if [ -e /var/lib/dkms/kerntun/1 ]; then sudo dkms remove kerntun/1 --all >/dev/null; fi
sudo rm -rf /usr/src/kerntun-1
sudo cp -R "$tmp/kerntun-1" /usr/src/
sudo dkms add kerntun/1 >/dev/null
sudo dkms install kerntun/1 >/dev/null
sudo install -m 0755 "$tmp/kerntun" /usr/local/bin/kerntun
sudo install -m 0755 up.sh /usr/local/sbin/kerntun-up
sudo install -m 0644 -t /etc/systemd/system systemd/*.service
sudo install -m 0644 polkit/kerntun.rules /etc/polkit-1/rules.d/kerntun.rules
sudo systemctl daemon-reload
gnome-extensions pack --force --out-dir "$tmp" --extra-source=icons extension
gnome-extensions install --force "$tmp/kerntun@nex-s.github.io.shell-extension.zip"
sudo install -D -m 0644 -t /var/lib/kerntun "$tmp/accelerated-domains.china.conf" "$tmp/china.txt"
[ -e /var/lib/kerntun/mode ] || echo smart | sudo tee /var/lib/kerntun/mode >/dev/null
sudo install -d -m 0700 /etc/kerntun
cat >"$tmp/client.toml" <<EOF
server = "$ip"
sni = "$ip.nip.io"
pin = "$pin"
psk = "$psk"
address = "$address"
# this line's speed in Mbit/s
down = ${speed%/*}
up = ${speed#*/}
# smart mode: the resolver for the listed CN domains, reached directly
cn_dns = "$cn_dns"
# every other name, through the tunnel; 10.99.0.1 is the server's unbound (DoT upstreams)
dns = "$dns"
EOF
sudo install -m 0600 "$tmp/client.toml" "$cfg"
echo "done: sudo kerntun-up   (stop: sudo kerntun-up down)"
