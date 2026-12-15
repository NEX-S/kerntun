<h1 align="center">Kerntun</h1>

<p align="center"><strong>A self-hosted IPv4 tunnel for Linux desktops</strong></p>

<p align="center">
  <a href="README.md">简体中文</a> ·
  <a href="#installation">Install</a> ·
  <a href="#daily-use">Daily use</a> ·
  <a href="#troubleshooting">Troubleshooting</a>
</p>

Kerntun routes traffic from your browser, terminal and background services through your own VPS. There’s no proxy to configure. The Linux kernel encrypts and forwards packets over UDP, with TCP as a fallback.

![Both modes use kt0 to reach the VPS over UDP or TCP. Only Smart mode allows direct connections over kv0.](docs/routes.en.svg)

## Routing modes

Kerntun starts in **Smart** mode by default. At home, you can copy files from a NAS while browsing through the VPS. On public Wi-Fi, switch to **Global** to block direct connections. **Off** restores ordinary networking.

| Destination | Smart | Global |
| --- | :---: | :---: |
| Private LAN addresses (RFC 1918) | Direct | Blocked |
| SSH to the VPS public IP | Direct | Blocked |
| [Listed mainland China IPs](https://github.com/gaoyifan/china-operator-ip/blob/ip-lists/china.txt) | Direct | Tunnel |
| Other public IPv4 addresses | Tunnel | Tunnel |

**Kerntun selects a resolver by domain and a route by IP address.** By default, system DNS queries travel through the tunnel to Unbound on the VPS (`10.99.0.1`). Unbound uses DNS over TLS to forward them to Cloudflare or Google. In Smart mode, the [local resolver](dns.go) sends queries matching the [domain suffix list](https://github.com/felixonmars/dnsmasq-china-list/blob/master/accelerated-domains.china.conf) directly to `223.5.5.5` in plain text by default. If a query fails, the resolver won’t retry it on the other path.

For example, a listed domain may resolve to a CDN address outside the direct routes. The DNS query then leaves over the local network, but the download still goes through the VPS. A single application can expose both public IP addresses.

> [!IMPORTANT]
> Global mode blocks direct traffic once the startup rules are in place. Even if the client crashes or `kt0` disappears, ordinary applications cannot fall back to a direct connection. If Smart mode fails to start, the script tries to restore ordinary networking.

## Installation

Run the installation commands **locally on the Fedora desktop** from your usual GNOME account. You’ll need `sudo` access.

- **Desktop:** GNOME Shell 50, NetworkManager, systemd-resolved, Go 1.26.10+ and Python 3.11+.
- **VPS:** Ubuntu or Debian, a public IPv4 address and root SSH access. TCP ports 80 and 443 and UDP port 443 must be reachable and unused.
- **Both hosts:** Linux 7.3+, matching kernel development packages and permission to load DKMS modules. The scripts use the same Go binary on both hosts, so their CPU architectures must match.

> [!WARNING]
> If the VPS runs a kernel older than 7.3, the deployment script attempts to install a Zabbly kernel, change GRUB settings and reboot. Make sure you have access to the provider’s console. Starting the tunnel on the desktop restarts NetworkManager and moves physical interfaces, which can disconnect a remote session.

### 1. Check both hosts

Replace the example IP with the public IPv4 address of your VPS. On first login, verify the SSH host key fingerprint against the provider’s console. The scripts automatically accept new host keys and rely on SSH to transfer the program and credentials.

```bash
git clone \
  https://github.com/NEX-S/kerntun.git
cd kerntun
vps=root@203.0.113.10
uname -rm
ssh "$vps" uname -rm
```

The two `uname -rm` commands show the kernel release and CPU architecture on the desktop and VPS, respectively. For SSH on port `2222`, use `ssh -p 2222 "$vps" uname -rm` and add `-p 2222` after `"$vps"` in both scripts below.

### 2. Deploy the server

```bash
./deploy.sh "$vps" 1000
```

`1000` caps **total outbound traffic** from the VPS at 1000 Mbit/s. The [deployment script](deploy.sh) builds the program on your desktop, installs the kernel module on the VPS, sets up forwarding and Unbound, and requests a Let’s Encrypt certificate for `<public-ip>.nip.io`. You don’t need your own domain.

### 3. Register and start the desktop

```bash
./install.sh "$vps" 300/30 &&
  sudo kerntun-up
```

`300/30` limits this desktop to 300 Mbit/s down and 30 Mbit/s up. A single value such as `100` sets both limits to 100 Mbit/s.

The [installer](install.sh) uses the short hostname and assigns the first free address from `10.99.0.2` through `10.99.0.254`. To add another desktop, follow steps 1 and 3 on the new machine. Adding or renaming a device restarts the Kerntun service on the VPS and briefly interrupts other clients.

### 4. Check the connection

```bash
systemctl show kerntun-client \
  -p ActiveState -p StatusText
ip -4 route get 192.168.50.10
ip -4 route get 8.8.8.8
resolvectl query example.org
```

On first start, expect `ActiveState=active` and `StatusText=smart`. The private address should show `dev kv0` and `8.8.8.8` should show `dev kt0`. The route lookups don’t send packets to either destination. The last command checks system DNS separately.

## Daily use

Log out and back in, then enable Kerntun in GNOME Extensions. Click the Quick Settings toggle to reconnect in the last mode or turn the tunnel off. Open the menu to select a mode. The check mark confirms which policy the client applied; it doesn’t test internet access.

| Action | Command |
| --- | --- |
| Start in the last mode | `sudo kerntun-up` |
| Smart (智能) | `sudo systemctl start kerntun-mode@smart` |
| Global (全局) | `sudo systemctl start kerntun-mode@global` |
| Off (关闭), restore networking | `sudo kerntun-up down` |
| Start at boot | `sudo systemctl enable kerntun-up` |
| Disable startup at boot | `sudo systemctl disable kerntun-up` |

Selecting a mode starts the tunnel if it’s off. Switching modes on a live tunnel doesn’t require another handshake. Changing the boot setting doesn’t affect the current session.

## Configuration and upgrades

- **Desktop:** `/etc/kerntun/client.toml` holds the server IP, public key pin, device key, rate limits and DNS settings. The `mode` file under `/var/lib/kerntun/` records the last requested mode. The IP and domain lists live alongside it.
- **VPS:** `/etc/kerntun/server.toml` specifies the certificate and key paths, site directory, WAN interface and total bandwidth. Each `/etc/kerntun/clients/<address>.toml` file holds one device’s name and pre-shared key (PSK).

Give each device a unique address and key. To pick an address and name, run `./install.sh "$vps" 300/30 10.99.0.8 laptop`. Reusing an address also reuses its key, so never assign it to a second device. Redact `psk` before sharing configuration excerpts.

The current kernel API is **v4**. Before upgrading, run `sudo kerntun-up down` locally on each desktop. This restores ordinary networking. Redeploy the VPS, then reinstall and start each desktop from the same revision. Reload the matching modules on both ends; replacing the files on disk doesn’t update a running module.

Redeploying preserves the certificate and device registrations. Reinstalling a desktop keeps its address, key, `cn_dns`, `dns`, mode and boot preference by default, and refreshes the rate limits and routing lists. Both scripts rewrite their main configuration files. Back up any manual edits first.

## Troubleshooting

**To get ordinary networking back, run `sudo kerntun-up down` locally on the desktop.** Stopping `kerntun-client` alone leaves Global mode’s restrictions in place.

- **Startup fails.** Run `sudo journalctl -b -u kerntun-up -u kerntun-client -n 80` on the desktop. If you see `reload the matching module`, check that the program and loaded module on each host come from the same revision.
- **SSH to the VPS stops working in Global mode.** Switch to Smart for maintenance. Only the tunnel itself can reach the VPS directly through the physical interface.
- **IP addresses work but names don’t.** Check `resolvectl status kt0`. With the default settings, Smart points to the desktop’s own tunnel address and Global points to `10.99.0.1`. A browser using its own DNS over HTTPS can bypass the system resolver.
- **Neither transport connects.** Check `sudo journalctl -b -u kerntun -n 80` on the VPS. If the client reports `server key does not match pin`, verify the server key change before updating the client over a trusted SSH connection.

## How the tunnel works

The [startup script](up.sh) moves physical interfaces into a separate network namespace called `physical`. Applications stay in their original namespace and use `kt0` by default. Smart adds a second path through `kv0`. [Routes and firewall rules](net.go) restrict which destinations can use it.

The [Go client](client.go) and [server](server.go) establish a session with a [TLS 1.3 handshake](handshake.go). The client checks a pinned server public key, and each device authenticates with its own PSK. Go then hands the sockets and session keys to the [kernel module](kmod/main.c) over [Generic Netlink](kernel.go). Packets no longer need to pass through Go.

The data path uses a custom AES-256-GCM format rather than standard TLS or QUIC records. Kerntun carries IPv4 only and doesn’t provide anonymity. Its traffic rules cover ordinary applications in the managed namespace, not privileged processes that can change network policy. See the [design notes and trust boundaries](DESIGN.md) (in Chinese).

### Switching between UDP and TCP

A small `ping` can succeed while a download stalls. In the [VM test](test/e2e.sh), a 1280-byte inner packet plus 54 bytes of UDP tunnel overhead just fits a path MTU of 1334. Lower the MTU by one byte and full-size packets stop getting through.

The client probes both directions with full-size packets. After repeated missed replies or heavy loss, it establishes a TCP session before switching. It retries UDP at intervals of 1 to 30 minutes, keeping the TCP session for at least 10 seconds during each trial. A successful recovery looks like this in the client log, with timestamps omitted:

```text
connected over udp
udp degraded, switching to tcp
udp trial
udp trial succeeded
```

Transport changes leave the routing policy in place. Global mode still blocks direct traffic when UDP is unavailable.

## Building and testing

From the repository root, with the development packages for the running kernel installed:

```bash
go test -race ./...
CGO_ENABLED=0 go build -trimpath \
  -o kerntun .
modules=/lib/modules/$(uname -r)
make -C "$modules/build" \
  M="$PWD/kmod" W=1
```

The end-to-end suite also needs virtme-ng, curl with HTTP/3 support, and tools including `iperf3`, `ncat`, `nmap`, `dig` and `tcpdump`. The [VM wrapper](test/vm.sh) loads the module in a disposable VM with two clients, a LAN, an ISP and a VPS. The tests check source addresses, split DNS, transport changes and failure handling. Do not run `test/e2e.sh` directly on the host.

```bash
test/vm.sh test/e2e.sh
```
