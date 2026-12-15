<h1 align="center">Kerntun</h1>

<p align="center"><strong>Linux 桌面的自托管 IPv4 加密隧道</strong></p>

<p align="center">
  <a href="README.en.md">English</a> ·
  <a href="#安装">安装</a> ·
  <a href="#日常使用">日常使用</a> ·
  <a href="#故障排查">故障排查</a> ·
  <a href="DESIGN.md">设计文档</a>
</p>

用自己的 VPS 上网，浏览器、终端和后台服务都无需配置代理。Kerntun 在 Linux 内核中加密和收发数据包，优先使用 UDP，链路不稳时切到 TCP。

![两种模式都可通过 kt0 经 UDP 或 TCP 连接 VPS，只有智能模式允许经 kv0 直连。](docs/routes.svg)

## 出口模式

首次连接默认使用**智能**模式。在家时，你可以一边从 NAS 拷贝文件，一边通过 VPS 访问外网。连上公共 Wi-Fi 后，切到**全局**就能禁止直连。选择**关闭**可恢复普通网络。

| 访问目标 | 智能 | 全局 |
| --- | :---: | :---: |
| 私网设备（RFC 1918） | 直连 | 阻断 |
| VPS 的 SSH 服务 | 直连 | 阻断 |
| [列表内的大陆 IPv4 地址](https://github.com/gaoyifan/china-operator-ip/blob/ip-lists/china.txt) | 直连 | 隧道 |
| 其他公网 IPv4 地址 | 隧道 | 隧道 |

**域名决定由谁解析，目标 IP 决定连接走哪条路。** 系统 DNS 默认经隧道交给 VPS 上的 Unbound（`10.99.0.1`），再通过 DNS over TLS 转发给 Cloudflare 或 Google。智能模式下，匹配[域名后缀列表](https://github.com/felixonmars/dnsmasq-china-list/blob/master/accelerated-domains.china.conf)的查询直接发往 `223.5.5.5`，默认是明文。[本地解析器](dns.go)在查询失败时不会改走另一条路径。

例如，域名在列表里，但 CDN 返回的公网 IP 不在直连范围内，DNS 查询就会走本地网络，下载仍走 VPS。同一个应用可能同时使用两个公网出口。

> [!IMPORTANT]
> 全局模式的保护从启动时成功安装出口规则开始。此后即使客户端崩溃或 `kt0` 消失，普通应用也不能改走直连。智能模式启动失败时，脚本会尝试恢复普通网络。

## 安装

在 **Fedora 桌面的本地终端** 完成安装。使用平时登录 GNOME 的账号，确保该账号能执行 `sudo`。

- **桌面**：GNOME Shell 50、NetworkManager、systemd-resolved、Go 1.26.10+、Python 3.11+。
- **VPS**：Ubuntu 或 Debian，公网 IPv4，允许 root 通过 SSH 登录。TCP 80、TCP 443 和 UDP 443 需放行且未被占用。
- **两端**：Linux 7.3+，能安装与当前内核匹配的开发包并加载 DKMS 模块。脚本复用同一份 Go 二进制文件，两端 CPU 架构须一致。

> [!WARNING]
> VPS 内核低于 7.3 时，部署脚本会尝试安装 Zabbly 内核、修改 GRUB 并重启。先确认能使用服务商的控制台。桌面启动隧道时会重启 NetworkManager 并移动物理网卡，远程连接可能中断。

### 1. 核对两端环境

将示例地址换成 VPS 的公网 IPv4。首次登录时，请对照服务商控制台核实 SSH 主机指纹。后续脚本通过 SSH 传送程序和密钥，会自动接受首次连接的主机。

```bash
git clone \
  https://github.com/NEX-S/kerntun.git
cd kerntun
vps=root@203.0.113.10
uname -rm
ssh "$vps" uname -rm
```

两次 `uname -rm` 分别显示桌面和 VPS 的内核版本与 CPU 架构。如果 SSH 端口是 `2222`，检查时用 `ssh -p 2222 "$vps" uname -rm`，下面两个脚本也都在 `"$vps"` 后加 `-p 2222`。

### 2. 部署 VPS

```bash
./deploy.sh "$vps" 1000
```

`1000` 是 VPS 的**总出口上限**，单位为 Mbit/s。[部署脚本](deploy.sh)在桌面编译程序，在 VPS 上安装内核模块、配置转发和 Unbound，并为 `<公网 IPv4>.nip.io` 申请 Let's Encrypt 证书。无需另购域名。

### 3. 注册并启动桌面

```bash
./install.sh "$vps" 300/30 &&
  sudo kerntun-up
```

`300/30` 表示这台桌面的下行上限为 300 Mbit/s，上行为 30 Mbit/s。只写 `100` 表示上下行各 100 Mbit/s。

[安装脚本](install.sh)默认使用短主机名，从 `10.99.0.2` 到 `10.99.0.254` 分配第一个空闲地址。添加其他桌面时，在新机器上完成第 1 步后，直接从这一步开始。注册新设备或更名会重启 VPS 上的服务，已有连接会短暂中断。

### 4. 检查连接

```bash
systemctl show kerntun-client \
  -p ActiveState -p StatusText
ip -4 route get 192.168.50.10
ip -4 route get 8.8.8.8
resolvectl query example.org
```

首次启动应看到 `ActiveState=active` 和 `StatusText=smart`。私网地址的路由应显示 `dev kv0`，`8.8.8.8` 应显示 `dev kt0`。`ip route get` 只查看选路，不会联系目标；最后一条命令单独检查系统解析。

## 日常使用

安装后退出并重新登录 GNOME，在「扩展」里启用 Kerntun。点击快速设置中的开关可按上次模式连接或关闭；展开菜单可直接选模式。菜单里的勾表示客户端已确认该模式，不代表外网一定可达。

| 操作 | 终端命令 |
| --- | --- |
| 按上次模式启动 | `sudo kerntun-up` |
| 切到智能 | `sudo systemctl start kerntun-mode@smart` |
| 切到全局 | `sudo systemctl start kerntun-mode@global` |
| 关闭并恢复普通网络 | `sudo kerntun-up down` |
| 开机自动启动 | `sudo systemctl enable kerntun-up` |
| 取消开机自动启动 | `sudo systemctl disable kerntun-up` |

隧道关闭时，选择模式会同时启动隧道。运行中切换模式无需重新握手。开机设置从下次启动起生效。

## 配置与升级

- **桌面**：`/etc/kerntun/client.toml` 保存 VPS 地址、公钥指纹、设备密钥、速率和 DNS。`/var/lib/kerntun/` 下的 `mode` 记录上次请求的模式，同目录还有 IP 和域名列表。
- **VPS**：`/etc/kerntun/server.toml` 指定证书和私钥路径、站点目录、出口网卡与总带宽。`/etc/kerntun/clients/<地址>.toml` 保存对应设备的名称和预共享密钥（PSK）。

每台设备使用独立的地址和密钥。手动指定时可用 `./install.sh "$vps" 300/30 10.99.0.8 laptop`。已有地址会复用原密钥，请勿分给另一台设备。排障时不要贴出包含 `psk` 的配置。

当前内核接口为 **v4**。升级前，在各桌面本机运行 `sudo kerntun-up down`。这会关闭隧道，恢复普通网络。用同一版本的源码重新部署 VPS，再逐台运行安装脚本并启动。两端都要重新加载匹配的模块，替换磁盘上的文件不会更新已加载的模块。

重新部署会保留证书和设备注册。重装客户端时，默认保留地址、密钥、`cn_dns`、`dns`、模式及开机设置，更新速率和分流列表。两个脚本都会重写各自的主配置文件，手工修改过的字段请先备份。

## 故障排查

**恢复普通网络**：在桌面本机执行 `sudo kerntun-up down`。仅停止 `kerntun-client` 不会解除全局保护。

- **启动失败**：在桌面运行 `sudo journalctl -b -u kerntun-up -u kerntun-client -n 80`。若提示 `reload the matching module`，检查两端的程序和已加载模块是否来自同一版本。
- **全局模式下连不上 VPS 的 SSH**：切回智能再维护。只有隧道本身能用物理网卡直接连接 VPS，普通应用没有这条例外。
- **IP 能通，域名打不开**：用 `resolvectl status kt0` 查看 DNS。默认配置下，智能模式指向本机的隧道地址，全局模式指向 `10.99.0.1`。浏览器自带的 DoH 可能绕过系统解析器。
- **两种传输都连不上**：在 VPS 上用 `sudo journalctl -b -u kerntun -n 80` 查看服务日志。若客户端报告 `server key does not match pin`，先核实服务端密钥是否已更换，再通过可信的 SSH 连接更新客户端。

## 隧道的工作方式

[启动脚本](up.sh)把物理网卡移到独立的网络命名空间 `physical`。应用仍在原来的网络空间，默认从 `kt0` 出站。智能模式多一条 `kv0` 路径，[路由和防火墙](net.go)共同限制可以直连的地址。

[Go 客户端](client.go)和[服务端](server.go)通过 [TLS 1.3 握手](handshake.go)建立会话。客户端校验预先保存的服务端公钥指纹，每台设备用自己的 PSK 认证。随后 Go 通过 [Generic Netlink](kernel.go) 把套接字和密钥交给[内核模块](kmod/main.c)，数据包无需逐个经过 Go。

数据使用自定义的 AES-256-GCM 封装，并非标准 TLS 或 QUIC 数据流。Kerntun 只承载 IPv4，不提供匿名性。保护范围限于受管网络空间的普通应用，不包括能改写网络策略的特权进程。详见[协议与信任边界](DESIGN.md)。

### UDP 与 TCP 切换

普通的 `ping` 能通，下载却可能卡住。[虚拟机测试](test/e2e.sh)里，1280 字节的内层 IP 包加上 54 字节的 UDP 隧道封装，刚好能通过路径 MTU 为 1334 的链路。把 MTU 调低 1 字节，满尺寸包就过不去了。

客户端用满尺寸探测包检查双向链路。连续收不到应答或丢包严重时，它先建立 TCP 会话再切换。之后每隔 1 到 30 分钟重试 UDP，试用期间至少保留原 TCP 会话 10 秒。下面是一次切换的客户端日志，省略了时间戳：

```text
connected over udp
udp degraded, switching to tcp
udp trial
udp trial succeeded
```

切换传输不会改变出口模式。即使 UDP 不可用，全局模式也不会放开直连。

## 构建与测试

在仓库根目录执行，需要与运行内核匹配的开发包：

```bash
go test -race ./...
CGO_ENABLED=0 go build -trimpath \
  -o kerntun .
modules=/lib/modules/$(uname -r)
make -C "$modules/build" \
  M="$PWD/kmod" W=1
```

端到端测试还需要 virtme-ng、支持 HTTP/3 的 curl，以及 `iperf3`、`ncat`、`nmap`、`dig` 和 `tcpdump` 等工具。[虚拟机脚本](test/vm.sh)会在一次性虚拟机里加载模块，模拟两台客户端、局域网、运营商和 VPS，检查出口地址、DNS 分流、传输切换和断线保护。不要在宿主机直接运行 `test/e2e.sh`。

```bash
test/vm.sh test/e2e.sh
```
