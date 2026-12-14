<h1 align="center">Kerntun</h1>

<p align="center">
  <strong>Linux 桌面上的自托管 IPv4 加密隧道</strong><br>
  用自己的 VPS 上网，应用无需设置代理。<br>
  数据包在内核里加密收发，UDP 优先，TCP 备用。
</p>

<p align="center">
  <a href="#出口模式">出口模式</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#读源码">读源码</a> ·
  <a href="DESIGN.md">设计文档</a>
</p>

![应用通过 kt0 经 UDP 或 TCP 连接 VPS。仅在智能模式下，符合直连规则的流量可走 kv0。](docs/routes.svg)

## 出口模式

在家时，浏览器可以一边直连 NAS，一边通过 VPS 访问外网。连上公共 Wi-Fi 后，想收回直连权限？在 GNOME 快速设置里从 **智能**（默认）切到 **全局**。选 **关闭** 就能恢复普通网络。

| 访问目标 | 智能 | 全局 |
| --- | :---: | :---: |
| 私网设备 | 直连 | 不可达 |
| VPS 的 SSH | 直连 | 不可达 |
| [名单内的大陆 IP](https://github.com/gaoyifan/china-operator-ip/blob/ip-lists/china.txt) | 直连 | 走隧道 |
| 其他公网地址 | 走隧道 | 走隧道 |

**域名决定问谁，目标 IP 决定怎么走。** 系统 DNS 默认经隧道交给 VPS 上的 Unbound，再通过 DNS over TLS 转发。智能模式会把[名单内的域名](https://github.com/felixonmars/dnsmasq-china-list/blob/master/accelerated-domains.china.conf)直接交给国内 DNS 解析，默认用明文。即使域名在名单里，返回的 IP 也不一定能直连。

> [!IMPORTANT]
> **全局模式**的保护从启动时安装好出口规则算起。此后即使客户端崩溃或隧道网卡消失，普通应用也不能改走直连。
>
> **智能模式**允许同一个应用使用本地和 VPS 两个出口。启动失败时，脚本会尝试恢复普通网络。

## 差 1 字节，下载就会卡住？

[虚拟机测试](test/e2e.sh#L290)把链路能通过的最大 IP 包从 **1334 字节**降到 **1333 字节**。普通的 `ping` 还能通，但 1280 字节的内层包加上 54 字节的 UDP 隧道封装，刚好大了 1 字节。

Kerntun 用满尺寸的包往返探路，同时检查上行和下行丢包。UDP 丢包严重或连续收不到回应时，它先建立 TCP 会话再切换。之后每次重试 UDP，都会把原来的 TCP 会话留至少 10 秒，万一不稳定还能退回来。

下面是一次虚拟机实测的客户端日志（省略时间戳）。切到 TCP 后，大包恢复通行，对端看到的仍是同一个 VPS 地址。把链路上限调回去后，客户端自动切回了 UDP。

```text
connected over udp
udp degraded, switching to tcp
udp trial
udp trial succeeded
```

**换传输方式，不换出口策略。** UDP 换成 TCP 不会放开直连。反过来，切换智能和全局也不必重新握手。

## 快速开始

两端都需要 **Linux 7.3+**、匹配的内核开发包，并允许加载 DKMS 构建的内核模块。安装脚本复用同一个二进制文件，桌面和 VPS 的 CPU 架构需一致。

升级到内核接口 **v4** 时，请在两端一起更新程序与模块，并重新加载模块。已运行的客户端请先在本机执行 `sudo kerntun-up down`，这会恢复普通网络。

- **桌面**：Fedora、GNOME Shell 50、NetworkManager、systemd-resolved、Go 1.26.10+、Python 3.11+，当前用户可用 `sudo`。
- **VPS**：Ubuntu 或 Debian，公网 IPv4，可通过 SSH 以 root 登录。需开放并留出 TCP 80、TCP 443 和 UDP 443。

> [!WARNING]
> [服务端脚本](deploy.sh)可能升级内核并重启 VPS。客户端启动时会重启 NetworkManager 并移动物理网卡。请在桌面本机操作，先确认能通过服务商控制台恢复 VPS，并核对 SSH 主机指纹。

在 **Fedora 桌面**的仓库根目录执行，先把示例 IP 换成你的 VPS 地址。示例中，VPS 的总出口上限为 1000 Mbit/s，本机下行、上行上限分别为 300 和 30 Mbit/s。

```bash
vps=root@203.0.113.10
./deploy.sh "$vps" 1000 &&
  ./install.sh "$vps" 300/30 &&
  sudo kerntun-up
```

[安装脚本](install.sh)会注册设备并生成配置。首次连接成功后，`systemctl status kerntun-client` 应显示 `active (running)`，状态文字为 `smart`。

- **切换模式**：重新登录桌面，在「扩展」中启用 Kerntun，打开 GNOME 快速设置即可选择。
- **关闭并恢复网络**：在本机运行 `sudo kerntun-up down`。只停客户端进程不会解除全局保护。

## 读源码

- **为什么全局模式不用给 VPS 留直连例外？** [启动脚本](up.sh)把物理网卡移到独立的网络命名空间 `physical`。隧道通过那里的网卡连接 VPS。普通应用看不到物理网卡，[出口规则](net.go)只允许它们通过 `kt0` 对外通信。
- **每个包都要经过 Go 吗？** [Go 客户端](client.go)负责握手、选路和轮换密钥，通过 [Generic Netlink](kernel.go) 把套接字和密钥交给 [C 内核模块](kmod/main.c)。应用的数据包由内核加解密和收发，不需要 Go 逐包转发。
- **菜单里的勾代表什么？** [GNOME 扩展](extension/extension.js)等客户端通过 systemd 确认实际生效的模式，再打勾。它显示的是已应用的策略，不是一次外网连通性测试。

Kerntun 只承载 IPv4，不保证匿名。[握手](handshake.go)使用 TLS 1.3、服务端公钥钉扎和每台设备独立的预共享密钥。之后传输数据的是自定义 AES-256-GCM 隧道，并非标准 TLS 或 QUIC 会话。使用前请阅读[信任边界与协议设计](DESIGN.md)。

<details>
<summary>本地构建与测试</summary>

安装匹配当前内核的开发包后，在仓库根目录执行：

```bash
go test -race ./...
CGO_ENABLED=0 go build -trimpath \
  -o kerntun .
modules=/lib/modules/$(uname -r)
make -C "$modules/build" \
  M="$PWD/kmod" W=1
```

[端到端测试](test/e2e.sh)在一次性虚拟机里模拟两台客户端、局域网、运营商和 VPS，检查实际出口、传输切换和断线保护。请使用 [virtme-ng 包装脚本](test/vm.sh)，不要直接在宿主机运行 `test/e2e.sh`。

</details>
