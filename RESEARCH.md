# kerntun 调研报告

调研日期 2026-11-18。六个并行调研 agent 分别负责：形态、内核分工、加密与伪装、DNS、泄漏、语言。主线程交叉核对互相冲突的结论，抽查关键源码和 RFC；对本机和 VPS 只做了只读检查。

证据标注：【证】指源码、RFC、论文或本机命令；【报】指社区报告，未独立证实；【推】指工程推断。

11-16 那份旧报告（`/home/nex/vpn/VPN-RESEARCH-2026-11-16.md`）的前提是纯 Go、不写内核模块，并且否决了定速发送和国内直连 DNS。本报告以这次的需求为准，旧报告只当线索。实现方案见 [DESIGN.md](DESIGN.md)。

## 结论速览

| 问题 | 结论 |
|---|---|
| 1 形态 | 两端点 L3 加密隧道。C 内核模块做逐包数据面，Go 用户态做握手、认证、承载切换、路由与 DNS。隧道层不做拥塞控制，按配置带宽整形；任何故障的结果是断网，不是直连。 |
| 内核分工 | 照主线 ovpn（6.16 合入的 OpenVPN 内核数据面）的结构写一个约 2K 行的 netdev 模块：用户态握手完成后，经 genetlink 把 socket fd 和会话密钥交给内核。不用 kTLS、XFRM/espintcp、lxin/quic。 |
| 2 加密与伪装 | 需要伪装，但只做"真协议 + 真网站"，不做填充、掩护流量这类统计伪装。UDP 是标准 QUIC v1 / HTTP/3，TCP 是 TLS 1.3 / HTTPS，共用一个静态站；有域名就用域名证书，没有就用 Let's Encrypt 的 IP 证书（客户端只认钉住的公钥，域名不是必需的）。TLS 1.3 用 X25519MLKEM768，客户端在 HTTP 请求里用 PSK 的 HMAC 认证；数据面密钥由 TLS exporter 和 PSK 派生；内核只实现 AES-256-GCM。不用 REALITY。 |
| 传输 | 默认 UDP；UDP 丢包或断流 5 秒内切到 TCP，之后按指数间隔回试 UDP。同一时刻只用一条，服务端跟随客户端，不双发。 |
| 定速无退避 | 客户端在 kt0 上按上行速率挂 cake，服务端在 WAN 上按总出口速率挂 cake，并在每个客户端设备上按其下行速率挂 cake；TCP 外层用模块自带的约 50 行固定速率拥塞控制：丢包不降窗，也不按丢包倍发。 |
| 3 DNS | 客户端不集成 DoH/DoT，因为会被注入的那一段（家宽到境外）已经在隧道里。唯一剩下的明文段是 VPS 到公共解析器，由 VPS 上的 unbound 用 DoT 发往 1.1.1.1/8.8.8.8 来加密。缓存交给 Fedora 自带的 systemd-resolved。全局模式客户端不写 DNS 代码；智能模式只加一个约 80 行的按名单二选一转发器：名单内的国内域名发给国内解析器直连，其余走隧道。 |
| 4 泄漏 | 全局模式采用 WireGuard 文档的 physical netns 布局：物理网卡、Wi-Fi phy、NetworkManager 全部移进 `physical` ns，主 ns 只有 `lo` 和 `kt0`。这样泄漏在拓扑上就不可能发生，不靠规则写对。先做"NM 能否在非初始 ns 正常工作"的否决实验，失败才退回 nft 防火墙方案。 |
| 5 语言 | Go。 |

## 1. 下一代 VPN：形态、功能、特性

### 1.1 2024–2026 年的变化（只列与本项目有关的）

- **后量子混合密钥交换成了默认。**
  - 厂商：Mullvad 2025 年全平台默认（[博客](https://mullvad.net/en/blog/quantum-resistant-tunnels-are-now-the-default-on-desktop)）；Lightway 2025-01 改用 ML-KEM（[公告](https://www.expressvpn.com/blog/ml-kem-lightway-upgrade/)）；WARP 2025-09（[博客](https://blog.cloudflare.com/post-quantum-warp/)）。
  - 软件栈：Go 1.24 起 `crypto/tls` 默认 X25519MLKEM768；Chrome 131（2024-11）起默认。
  - 标准：RFC 10024（`reference/materials/rfc/rfc10024.txt`）。
- **抗封锁的做法收敛到"像 HTTPS/HTTP/3，并带 TCP 回落"。**
  - Cloudflare WARP 默认 MASQUE，走 UDP 443，回落到 TCP 443 上的 HTTP/2（[文档](https://developers.cloudflare.com/cloudflare-one/connections/connect-devices/warp/deployment/firewall/)，2026-10）。
  - ExpressVPN 的 Lightway 同时有 DTLS 1.3/UDP 和 TLS 1.3/TCP。
  - Mullvad 2025-09 加入 QUIC/MASQUE 混淆，并建议中国用户用 Shadowsocks 443、QUIC 或 LWO（[说明](https://mullvad.net/en/help/connecting-to-mullvad-vpn-from-restrictive-locations)）。
  - NordWhisper（2025-01）和 Proton Stealth（WireGuard over TLS）也是这条路。
  - AmneziaWG 2.0（2026）只加了随机头、填充和协议模仿，密码学核心没变。
- **"内核数据面 + 用户态握手"是主线已有的分工。**
  - 已合入：kTLS + net/handshake（`reference/linux/Documentation/networking/tls-handshake.rst`）；6.16 的 ovpn。
  - 未合入：内核 QUIC（lxin/quic）补丁到 2026-07 的 v14 仍在评审（[v14](https://ratatoskr.run/netdev/2026/07/17265232/t)）。它的模块约 2.2 万行，是 WireGuard（不到 4000 行，`reference/materials/papers/wireguard.txt:21`）的 5 倍以上。
- **流量分析防御没有成为默认。** Mullvad DAITA v2（2025-03）仍要手动开启。
- **代理类工具不是 L3 隧道。** Hysteria2、TUIC、Xray、sing-box、naiveproxy 都在本地终止 TCP。这正是 sing-box TUN 下 nmap 异常的根源，旧报告 §10.1 已用 sing-tun 源码确证。

### 1.2 kerntun 是什么

一台 Fedora 客户端与一台 VPS 之间、只支持当前主线 Linux 的三层加密隧道：

- **分工**：内核模块（C）负责逐包路径，即封装、解封、加解密和两种外层格式；用户态（Go）负责握手、认证、密钥派生、承载选择、路由和 DNS。
- **透明**：像 WireGuard 一样原样搬运 IP 包，不终止 TCP、不合成 ICMP、不用 FakeIP，所以 nmap 照常工作。首版只做 IPv4，因为 VPS 没有 IPv6。
- **速率**：隧道层自己不做拥塞控制，按你配置的带宽整形。
- **对端**：只认一个钉住身份的对端。
- **故障行为**：全局模式下任何故障的结果是断网，不是泄漏。智能模式下国内目的地直连，其余进隧道；隧道断开时非国内流量被阻断，不回落成直连。

### 1.3 必须有

| 特性 | 理由 |
|---|---|
| 原始 IP 透传（L3 netdev） | 这是 nmap 透明的唯一做法。sing-box TUN 本地终止 TCP 并合成 ICMP，换成 realip 模式也修不好 |
| 内核数据面 + 用户态握手 | 与 kTLS/net/handshake、ovpn 的主线分工一致（§2） |
| UDP + TCP 双承载、自动切换 | UDP 和 TCP 都出现过被封或被限的时段（§3.1） |
| 隧道层无拥塞控制，带宽只作整形上限 | 这是你的要求。WireGuard 也没有拥塞控制，内层 TCP 自带。QUIC 的 DATAGRAM 按 RFC 9221 §5.4 必须受连接拥塞控制约束（`rfc9221.txt:311-315`），这正是现原型仍会退避的原因 |
| PQ 混合密钥交换 | 应对"先存下、以后解密"。用 TLS 1.3 就是零代码 |
| 双向认证、前向保密、抗重放，不开 0-RTT | 0-RTT 会让任意 IP 包可被重放 |
| 对未认证的访问者只表现为普通网站 | 主动探测按单条连接触发（§4.1） |
| 服务端只接受分配给该客户端的内层源地址 | WireGuard 的 cryptokey routing 原则（`wireguard.txt:177-219`） |
| fail-closed | 崩溃、断线、休眠、换网时一律阻断；开机到 `kerntun-up` 之前不在范围内（§8 第 5 条） |
| DNS 由产品接管 | §5 |
| 自动重连与漫游 | 换网和 NAT 重绑定后无需操作，内层地址不变 |
| 固定 MTU、单一密码套件、不协商 | WireGuard 拒绝密码敏捷（`wireguard.txt:154`）；两端都由你控制，没有协商的必要 |

### 1.4 明确不做

- **隧道层的 BBR/Cubic、Brutal 式补包、FEC、双发**：你已否决。另外，长时间大流量突发正是一些运营商限速的触发条件（§3.1）。
- **用户态协议栈、FakeIP、SOCKS/HTTP 代理入口、TAP/L2**：会破坏透明，或带来广播域泄漏。
- **多服务器、多跳、mesh、ZTNA/SASE、面板、订阅、GUI、按应用分流**：单用户两端点用不上。
- **0-RTT**：只省一次重连 RTT，代价是重放。
- **QUIC multipath（RFC 10069）**：家宽只有一条上行，没有收益。
- **依赖内核 QUIC**：没合入，体量过大。
- **DAITA 式掩护流量、随机填充**：随机填充只让 TLS-in-TLS 的检出率从 0.859 降到 0.687（`reference/materials/papers/2024-encapsulated-tls.txt:1417-1454`），却会吃掉固定带宽。
- **AmneziaWG 式垃圾包**：UDP 被整体封锁时同样失效。
- **CDN 中转**：原始 IP 走 WS/H2 性能差，长连接还会被掐（旧报告 §6）。

### 1.5 你没提、但值得决定的

- **IPv6 作外层**：2025-05 的 UDP 封锁和 2026-10 的 TCP 封锁中，IPv6 都多次幸存【报】。但 VPS 目前没有原生 IPv6【证，`ssh vps-tunnel ip -6 addr` 只有 ULA】，所以暂不适用。VPS 换成有 IPv6 的机房后，只需把服务器地址写成 v6，不需要新机制。
- **UDP 源端口轮换**：用来对付"按 NAT 映射限速"（移动 2025-05【报】）。设计里每条连接 25–35 分钟就会换新（§4.3），已经附带了换端口。是否需要更短的间隔，要等你的线路上实测到这种限速再定。

## 2. C 内核模块做什么，Go 做什么

### 2.1 四个方案

| | A 自研 netdev（采用） | B TUN + 用户态数据面（现原型） | C XFRM/ESP + espintcp | D lxin/quic |
|---|---|---|---|---|
| 每包拷贝/系统调用 | UDP 都是 0；TCP 发送约 1 次线性区拷贝 | 每个方向至少 2 次拷贝，外加系统调用和调度唤醒；现原型逐包读写、没有批量（`tunnel.go:55-66`） | 0 | 0，但还要一个 netdev 胶水模块 |
| 能否做成 QUIC/TLS 外观 | 能 | 能 | 不能：ESP 的 SPI 和序号是明文 | 是真 QUIC |
| TCP 不退避 | 模块内约 50 行拥塞控制 | 仍需内核代码 | — | 要改它的拥塞控制（只有 Reno/Cubic） |
| 维护量 | 约 2K 行，跟随主线 API | 最低 | 无 | 约 2.2 万行，在树外且未合入 |

B 是保底方案：线格式不变，把数据面留在用户态。它的代价是拷贝和调度唤醒，而且 TCP 承载要做到不退避，照样需要内核代码。

### 2.2 决定性事实

1. **主线已有同样结构的先例：ovpn。**【证】
   - 6.16 合入；本机 Fedora 7.3.3 是 `CONFIG_OVPN=m`。
   - 握手和 socket 由用户态完成，再用 `peer-new{socket}` 交出 fd；`key-new` 装主、备两个密钥槽。
   - TCP 发送：在 softirq 里持 `sk_lock.slock` 调用 `skb_send_sock_locked_with_flags`；socket 正被用户态占用时先入队，由覆盖的 `release_cb` 补发。
   - TCP 接收：strparser 分帧（[tcp.c](https://raw.githubusercontent.com/torvalds/linux/master/drivers/net/ovpn/tcp.c)、[ovpn.yaml](https://raw.githubusercontent.com/torvalds/linux/master/Documentation/netlink/specs/ovpn.yaml)）。
   - 局限：它的线格式（DATA_V2，首字节固定，peer-id 和 packet-id 是明文）不能直接用，只能照抄结构。
2. **WireGuard。**【证】
   - 发送前先对 GSO 包分段（`reference/linux/drivers/net/wireguard/device.c:176-187`）；没有密钥时丢包并回 ICMP 不可达（`:225-229`）；UDP socket 建在设备的出生 ns（`socket.c:375-392`）。
   - 它的多核加密流水线、Noise、cookie、allowedips 约 2K 行，单对端加用户态握手的设计用不上。
   - 在家宽速率下，单核 AES-NI 足以内联加解密【推】。
3. **kTLS 不适合由 netdev 驱动。**【证】
   - 发送路径 `tls_sw_sendmsg` 要拿互斥锁和 `lock_sock`，只能在进程上下文调用（`reference/linux/net/tls/tls_sw.c:1025-1028`）。
   - 内核读取用的 `read_sock` 遇到非数据记录直接返回 `-EINVAL`（`:2172-2176`）。
   - 所以由模块自己按 TLS 记录格式加密：和 UDP 共用一套 AEAD，只是 AAD 不同。
4. **espintcp 和 XFRM 做不出伪装。**【证】
   - 一个 TCP socket 只能挂一个 ULP（`net/ipv4/tcp_ulp.c:135-136`）。
   - espintcp 用的是 RFC 8229 的 2 字节长度帧，ESP 的 SPI 和序号是明文。
5. **net/handshake 只能跑 tlshd/GnuTLS。**【证】它是内核主动发起的 TLS 握手（`include/uapi/linux/handshake.h:14-15`），跑不了自定义的认证和派生。
6. **TCP 拥塞控制钩子够用。**【证】
   - 实现了 `cong_control`，内核就跳过 PRR 降窗（`net/ipv4/tcp_input.c:3891-3893`，已抽查）。
   - RTO 后的窗口由下一个 ACK 的 `cong_control` 覆盖；有 `cong_control` 时内核不做空闲后的窗口重启（7.3.3 `include/net/tcp.h` 的 `tcp_slow_start_after_idle_check`）。
   - tcp-brutal 有用的核心只有两句：cwnd = 速率×srtt×增益、`sk_pacing_rate` = 速率（`reference/tcp-brutal/brutal_cc.c:57-65`）。你拒绝的是它的丢包补偿（`:42-49`）。
7. **UDP 隧道接口允许和用户态共用 socket。**【证】`encap_rcv` 返回正数时，数据报照常进入 UDP 接收队列（`net/ipv4/udp.c:2417-2437`）。所以内核可以只接管自己的包，其余（握手、QUIC 控制包）交给同一 socket 上的用户态 QUIC 栈。§4.3 的设计依赖这一点。
8. **cake 可以做唯一排队点。**【证】它是 deficit 模式整形器，逐包计算发送时间，可按包计入封装开销（`net/sched/sch_cake.c`）；本机为 `CONFIG_NET_SCH_CAKE=m`。

### 2.3 分工

**内核模块（C，约 2K 行）：**
- L3 点对点设备 `kt0`：无 ARP，可挂 qdisc；GSO 先分段；没有会话时丢包并回 ICMP 不可达。
- 会话表：用户态交来的 UDP 或 TCP socket，加上一组方向密钥。
- UDP 承载：QUIC 1-RTT 短头格式、头保护、重放窗口、被动回包。
- TCP 承载：TLS 1.3 记录格式；strparser 收；锁内发送，必要时入队；发送积压时停掉 `kt0` 队列，让积压回到 cake。
- 一套 AES-256-GCM。
- 固定速率 TCP 拥塞控制。
- 统计和用量上限。

**用户态（Go）：**
- TLS/QUIC 握手、HTTP 认证、密钥派生。
- 交接前设置 socket 选项，交接 fd。
- 承载选择、连接轮换。
- netns、路由、nft、cake、DNS。

### 2.4 代价

- **内核稳定性。** 模块在 softirq 里解析不可信输入，有 bug 就是内核崩溃。只能靠把代码量压在约 2K 行，并照搬 WireGuard 和 ovpn 的写法。
- **API 漂移。** 7.x 树内能直接看到的变化有 `rtnl_newlink_params`、`timer_delete`、`dev->lltx`、`udp_tunnel_xmit_skb` 的新参数，以及 6.10 时 `cong_control` 改签名。
- **DKMS。** Fedora 内核更新后 DKMS 编不过，等于断网（在全局模式下，这正是 fail-closed 的表现）。要保留上一个可启动内核。
- **签名。** Secure Boot 现在关闭【证，`mokutil --sb-state`】，未签名模块能加载（会打 taint）；将来开启就要 MOK 签名。
- **服务端内核。** VPS 现在是 Ubuntu 24.04.4、内核 6.8【证】。模块只按当前稳定内核的 API 写，不带兼容分支。最低版本是 7.3，因为 lib/crypto 的 AES-GCM 接口 7.3 才合入（[7.3 crypto 库 pull](https://ratatoskr.run/lkml/2026/08/17425315/t)）。
  - **做法**：不用重装系统，在现有 Ubuntu 上用 apt 装 [Zabbly](https://pkgs.zabbly.com/kernel/stable/) 的主线稳定内核（每周跟进，已到 7.3.x，支持 Ubuntu 22.04/24.04/26.04、Debian 12/13）。
  - **不升级的唯一办法**：服务端改用用户态数据面（同一线格式，Go + TUN）。代价是要维护两套数据面实现，而且 TCP 下行没有了不退避的拥塞控制。不推荐。

## 3. 传输：UDP/TCP、定速、MTU、透明

### 3.1 UDP 劣化证据

除第一行的论文外，下表全是网友报告，没有系统测量。

| 日期 | 运营商/地区 | 现象 | 来源 |
|---|---|---|---|
| 2023 | 全国 | 全加密流量检测只针对 TCP，UDP 不触发 | `2023-fully-encrypted-traffic.txt:603-611` 【证】 |
| 2024-04 起 | 全国 | 解密 QUIC Initial 按 SNI 黑名单阻断，命中后三元组丢包 180 s；只针对名单内域名 | [USENIX Sec'25](https://gfw.report/publications/usenixsecurity25/en/) 【证】 |
| 2025-02-16 | 内蒙联通、广东 | 家宽上 hy2 被阻断，同期 Caddy 搭的 H3 网站正常 | [v2ex 1111712](https://www.v2ex.com/t/1111712) 【报】 |
| 2025-05-17 | 移动 | 境外 UDP 下行阶梯限速到 0.5–4 Mbps，疑似按 NAT 映射触发 | [CSDN](https://blog.csdn.net/liulilittle/article/details/148267930) 【报】 |
| 2025-05-22~26 | 广东三网、江苏、上海等 | 出境 UDP 近 100% 丢弃，不分协议；TCP、IPv6 正常 | [v2ex 1133974](https://www.v2ex.com/t/1133974) 【报】 |
| 2025-08-20 | 全国 | TCP 443 无条件注入 RST 约 74 分钟 | `reference/materials/gfw-events/net4people-bbs-511.json` 【证】 |
| 2026-02-23 | 江苏联通 | hy2/TUIC 每 5–10 分钟断一次；端口跳跃无效；TCP 稳定 | [v2ex 1193602](https://www.v2ex.com/t/1193602) 【报】 |
| 2026-06 | 移动 | "通 5 分钟、断 5 分钟"循环 | [x.com](https://x.com/ygkkkg/status/2063624881762431309) 【报】 |
| 2026-10-26 | 热门机房 | IPv4 TCP 全端口被阻断，UDP、IPv6 多数幸存 | [v2ex 1251991](https://www.v2ex.com/t/1251991) 【报】 |

**推论**【推】：
- UDP 劣化真实存在，但分省份、分运营商，是间歇的，常常只影响一个方向。
- TCP 也会被整段封。
- 没有哪一种承载一直安全，所以两种都要，并且自动切换。

### 3.2 混用：单活、客户端决定、服务端跟随

- **单活。** 同一时刻只有一条承载发数据。默认用 UDP，TCP 只在需要时建立。
- **何时切 TCP。** 客户端每秒读一次模块的计数，满足任一条件就切：
  - UDP 下行包号缺口率超过阈值并持续 5 秒；
  - 有发送但 5 秒内没有任何回包（对端的被动回包保证：收到数据就一定有回包）。
- **何时回 UDP。** 在 TCP 上时，按 1、2、4…最多 30 分钟的间隔重建 UDP 并试用；不达标就回 TCP。
- **服务端跟随。** 服务端总在"最近收到数据的那条承载"上回包，不需要协商。

不选的方案：
- **双发**：等于你拒绝的倍发。
- **按包或按流分摊**：要处理重排序和容量估计。
- **上下行独立切换**：只多覆盖"上行 UDP 好、下行坏"这一种情况，而客户端切换加服务端跟随已经能处理所有已知事件。
- **TCP 热备**：每 5 秒检测窗口里只省掉约 3 个 RTT 的建连时间，却要多维护一条长期空闲、需要保活和轮换的连接，还会给累积检测多送样本（§4.1）。

**TCP 承载的固有代价。** 不退避避免了窗口崩塌，但外层每丢一个包，所有内层流仍会阻塞约 1 RTT。所以 TCP 只作退路。

### 3.3 定速无退避

- **唯一排队点是隧道设备上的 `cake bandwidth R overhead 54`。** 客户端管上行，服务端管该客户端的下行。
  - 它替换原型里的 TBF（`net.go:47-51`）：逐包定时、按流公平、带主动队列管理。
  - 效果是隧道本身恒速不退避，内层 TCP 在这里拿到正常的丢包信号，延迟保持低。
  - UDP 外层因此自然以 R 均匀发出，不需要在物理网卡上做 SO_TXTIME 或 fq。
- **TCP 外层用模块注册的 `kerntun` 拥塞控制。**
  - pacing 速率取 `sk_max_pacing_rate`，由用户态设为 1.05R，让 socket 排空得比 cake 灌入稍快，保证瓶颈始终在 cake。
  - cwnd = max(4, 2 × 速率 × srtt / mss)。
  - ssthresh 和 undo 都不降窗。
- **风险**：
  - R 高于真实瓶颈时，UDP 承载靠内层 TCP 退让，问题不大；TCP 承载会以固定速率反复重传，挤占家里其他流量。所以 R 必须来自实测，建议取实测值的约 90%。
  - TCP 的重传和 SACK 是明文，"丢包后速率不变"可以被被动测出【推】；QUIC 里丢包和 ACK 都加密，只能看到速率平顶。
  - 把 2025-02 hy2 被封归因于暴力发包只是社区猜测。

### 3.4 MTU、漫游、nmap 透明

- **MTU 固定为 1280**（IPv6 的下限），不做 PMTUD。
  - UDP 外层：QUIC 载荷 1306 字节，IPv4 下整包 1334 字节；比 Chrome 常用的 1350 小，能放进 PPPoE 的 1492。
  - TCP 外层：每条记录 1302 字节。
  - 外层置 DF。
- **漫游。**
  - NAT 重绑定：内核按通过认证的包自动更新对端地址。
  - 换网：用户态建新连接，用"先建后切"的方式无缝替换。
- **nmap 透明。**
  - 模块是真正的 L3 设备，不经过用户态协议栈，所以 raw 包、ICMP、TTL 原样通过。
  - 服务端做 NAT 带来的限制和 WireGuard 相同：conntrack 判为无效的 FIN/NULL/Xmas 扫描包不会被 masquerade，分片会被重组，诱饵源地址（`-D`）会被源地址校验丢弃。
  - 扫描局域网要用 §6 的显式逃生口。

## 4. 加密与流量伪装

### 4.1 "样本小，可以不伪装"只对了一半

靠累积统计的检测确实很难抓到单用户；但按单条流自动生效的规则和主动探测，一条连接就够触发。

| 机制 | 样本小有没有用 | 证据 |
|---|---|---|
| 全加密流量检测（TCP）：看每条连接的首个数据包，只针对热门机房段，按 26% 概率执行；TLS/HTTP 外观豁免 | 没用，一条连接就触发 | `2023-fully-encrypted-traffic.txt:105-106,603-613` |
| 协议特征库：WireGuard 握手固定 148/92 字节，libprotoident 2019 年起就有规则；Geedge TSG 集成 libprotoident 和 Qosmos（约 4700 种协议） | 没用，看首包 | `2026-geedge-tsg.txt:597-598,687-700`；[lpi_wireguard](https://github.com/LibtraceTeam/libprotoident/blob/master/lib/udp/lpi_wireguard.cc) |
| QUIC Initial 解密 + SNI 黑名单：只看首包，命中后丢 180 s；Hysteria 用户的自定义域名已被列入 | 新域名不在名单上时无效；域名一旦被识别就会被加入 | `2025-quic-sni.txt:261,520,2066-2071` |
| 主动探测：被动可疑（首包长度、熵）触发重放或随机探针 | 没用，按连接触发 | `2020-shadowsocks-detection.txt:33,116` |
| IP 信誉 + 热门 SNI 白名单：TSG 按服务器 IP 识别 Psiphon（埃塞俄比亚站点的配置，不等于中国已部署） | 部分有用 | `2026-geedge-tsg.txt:668-672` |
| 主机级累积检测：单流分类器在真实基率下精度从 97% 跌到 3%；按主机累积后最多 38 条流即可判定 | 很有用 | `2024-host-level-cumulative.txt:78,145` |
| TLS-in-TLS 分类：单条不复用的流检出率高，多路复用会大幅降低 | 很有用；L3 隧道天然把所有内层流复用在一条连接里 | `2024-encapsulated-tls.txt:1417-1454,1540-1544` |

所以伪装要做到"是真实协议，背后有真实网站"，统计层面的伪装不需要。

### 4.2 各种外观的结论

| 外观 | 结论 | 理由 |
|---|---|---|
| 不伪装（随机 AEAD 字节，即"简单 AES"） | 否决 | TCP 上会被全加密检测抓住，UDP 上也没有好处 |
| WireGuard 格式 | 否决 | 有现成的静态特征规则 |
| AmneziaWG 式随机 UDP | 只作对照 | 在大陆没有公开测量；UDP 被整体封时同样失效 |
| 标准 TLS 1.3（TCP）/ QUIC v1（UDP），背后是真站点（自有域名或 IP 证书） | **采用** | 是真协议；主动探测者看到的是普通网站；同一站点同时提供 H3 和 HTTPS，UDP 不通时回落 TCP，和浏览器对同一站点的行为一致 |
| REALITY（借用热门站握手） | 否决 | 重放探测差分（Xray #6121）在最新版仍未修复；SNI 与服务器 IP 对不上（RPRX 本人把"偷苹果 SNI"列为被封原因之一）；还需要 fork 并一直跟着 Chrome 指纹走 |
| QUIC v2 | 否决 | 实际流量里罕见；自己的域名或 IP 本来就不在 SNI 黑名单上 |
| 完整 MASQUE（CONNECT-IP） | 否决 | 被动看起来和普通 QUIC 一样，反而要通告更多扩展，给探测者多一个差异点 |

现原型要改的四处：
- ALPN `"kerntun"`（`tunnel.go:32`）在每个 QUIC Initial 里都能被任何人解密读到，等于一个固定特征。
- mTLS 会让探测者看到服务器要求客户端证书，普通网站不会这样。
- UDP 4433 不是常用端口。
- 开启 `EnableDatagrams` 会向探测者暴露 DATAGRAM 能力。

### 4.3 推荐方案

- **UDP 外观**：标准 QUIC v1，ALPN `h3`，UDP 443。用 quic-go/http3 在同一端口提供真实静态站。
  - 客户端握手后发一次 H3 请求完成认证，之后由内核在同一四元组上发 QUIC 1-RTT 短头包。
  - 用户态的 QUIC 连接保留，负责保活和最后的 CONNECTION_CLOSE。
- **TCP 外观**：TLS 1.3，TCP 443，同一域名、证书和站点。
  - 客户端 ALPN 只报 `http/1.1`，发同样的认证请求。
  - 服务端回普通页面后，两端把 socket 交给内核，之后的记录都由内核收发。
- **握手**：标准库 TLS 1.3，不用 0-RTT，不用会话恢复。
  - 客户端要求协商结果确实是 X25519MLKEM768（Go 1.25 起可读 `ConnectionState().CurveID`），否则不发认证。
  - 服务端不检查：key_share 受 TLS 1.3 签名 transcript 保护，中间人改不了；服务端检查反而会让不支持 ML-KEM 的普通访问者在握手后被断开，一探便知。
- **服务器认证**：客户端只认钉住的服务器公钥，不依赖 CA。证书只决定外人（探测者、审查者）看到的样子，所以**域名不是必需的**：

  | 外观 | 探测者看到的 | 结论 |
  |---|---|---|
  | 自有域名 + 公共 CA 证书 | 一个普通网站 | 最像真站，推荐但不强制 |
  | **Let's Encrypt IP 证书**（无域名） | 按 IP 访问的 HTTPS 站，证书由公共 CA 签发且有效；客户端不发 SNI | **无域名时的推荐**。2026-01-15 起正式提供，只有 160 小时的短期证书，需自动续期（[公告](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability)）。续期失败只影响外观，不影响我们的客户端 |
  | 自签证书 | 证书无效的站 | 可用但最弱：自签加 QUIC 加大流量，正是常见 Hysteria2 部署的样子，而 hy2 在家宽上被针对过（§3.1） |
  | REALITY | 被转发到的真实热门站 | 仍不推荐（§4.2） |

  - 不论哪种外观，续期时都要复用同一把私钥，钉扎才一直有效。
  - IP 证书 2026 年才普及，"罕见"本身会不会成为特征，目前没有证据【推】。
  - 无 SNI 的 QUIC 比带域名的少见，同样没有针对性封锁的证据【推】。
- **客户端认证**：每台客户端一个 32 字节 PSK。认证值是 `HMAC(auth_key, TLS-Exporter)`，放在普通的 Cookie 头里；服务端对每个已配置客户端逐一尝试，不在线上暴露客户端编号。不用 mTLS。
- **数据面密钥**：不导出 TLS 的流量密钥，而是两端各自从 exporter 和 PSK 派生。
  - 派生方式：`HKDF(salt=kdf_key, IKM=TLS-Exporter)`，再按方向展开出 key、iv、头保护 key 和内核用的连接 ID。
  - 好处一：混入 PSK，相当于 WireGuard 的可选 psk，是对量子计算的额外保险。
  - 好处二：Go 和 Rust 都不需要 fork TLS 库，也不需要自己实现 QUIC 握手。
- **AEAD**：内核只实现 AES-256-GCM。
  - 数据面密钥是自己派生的，可以不管握手协商了哪个套件；线上两者的 tag 都是 16 字节，看不出区别。
  - 选 AES-256 而不是 AES-128，是按 CNSA 2.0 的要求。
  - 两端 CPU 都有 AES-NI：客户端有 aes/vaes/avx2【证】，VPS 未核验。
- **换钥**：不在会话内换钥，而是每条连接 25–35 分钟（随机）或 2^26 个包后换新连接，"先建后切"。
  - 依据是 RFC 9001 附录 B.1.1：包不超过 2 KB 时，AES-GCM 每把钥的保密性上限是 2^28 个包（`rfc9001.txt:2636-2641`，已抽查）。2^26 留了 4 倍余量，约等于 90 GB。
  - 这样内核不需要 key phase 或 KeyUpdate 代码；同一机制还提供了前向保密的时间粒度和源端口轮换。
- **nonce 与重放**：nonce = IV ⊕ 64 位包号或记录号，严格递增、永不复用。
  - UDP 用 WireGuard 式滑动窗口，tag 验证通过后才更新窗口。
  - TCP 记录号严格连续，任何一条验证失败就断开。
- **填充和整形**：只让认证那一来一回的大小与普通 HTTP 请求和页面一致。不做随机填充、掩护流量或时序抖动。

### 4.4 内核接管后能否以假乱真

**QUIC 侧**：被动观察者能看到的只有首字节的固定位和 spin 位（其余 5 位受头保护）、DCID、包长和时序。

- 头保护必须按 RFC 9001 §5.4 做，否则包号是明文。
- 内核包的 DCID 长度与 quic-go 的连接 ID 长度一致（4 字节），值由密钥派生。同一路径上出现握手里没出现过的 DCID 是正常的：对端随时可以换用 NEW_CONNECTION_ID 里给的新 ID，而这个帧是加密的。
- spin 位和 quic-go 一样恒为 0。
- 真实协议栈约 25 ms 内会回 ACK。所以内核在收到数据后，如果 25 ms 内本方向没发过包，就补一个与纯 ACK 包等长的小包（内容在密文里，不需要真的编码 ACK 帧）。
  - 这样内层是单向流时，反方向也有小包；
  - 这个包同时是 §3.2 断流检测的依据。
- 服务端不通告 `max_datagram_frame_size` 和 H3 DATAGRAM。内核的数据帧只在两端之间传，外人看不到帧类型；探测者看到的传输参数和 SETTINGS 与普通 quic-go H3 站一样。

**TLS 侧**：线上每条记录都是 `17 03 03` 加长度，内容类型和填充都在密文里。

- 一个 IP 包对应一条记录，会把内层包长原样暴露。这是已知的残余特征：长连接、记录不超过约 1.3 KB，而普通 HTTPS 下载多为 16 KB 记录。
- 多包合并成一条记录可以削弱它，但 cake 定速下合并机会很少。首版不做，等出现针对它的检测证据再做。

### 4.5 必须接受的残余风险

- **IP 被封**（信誉、机房段、流量大）：任何外观都救不了，只能准备换 IP 和域名。
- **域名一旦被识别**就会进 QUIC 和 TLS 的 SNI 黑名单。证书会进入 CT 公开日志，域名本身是公开的。
- **使用形态无法伪装**：长时间、大流量、双向对称，加上 nmap 的小包突发，不像普通人访问网站。累积检测虽然慢，但不是零。
- **固定速率不退避在 TCP 上可被被动测出**【推】。
- **热门 SNI 白名单制**若在大陆真正落地，自有域名和 IP 证书方案都会失效。
- **ClientHello 是 Go 标准库的指纹**，不是 Chrome。没有证据表明 Go 指纹被整体封锁【推】；仿冒 Chrome 的 utls 会带来跟版本和仿冒不全的新风险。
- **证书签名不是后量子的**：只影响握手当时的伪造，不影响"先存后解"。
- **全局观察者**可以把家宽和 VPS 两端的流量按时间关联起来，VPN 解决不了。

### 4.6 REALITY 现状（今日核验）

- 本地 pin `4a26e87`（2026-11-08）是 Go 模块代理上的[最新版本](https://pkg.go.dev/github.com/xtls/reality?tab=versions)。
- client Finished 校验失败时，代码仍然先发 `decrypt_error` 告警再断开（`reference/REALITY/handshake_server_tls13.go:1245-1247`），即 #6121 的差分没有修。
- issue 截至 2026-09-23 仍是 open。

## 5. DNS：要不要整合 DoH/DoT

### 5.1 决定性事实

1. **注入发生在路径上。**【证】
   - GFW 在路径上注入，看 53 端口，双向都注入。
   - TCP 查询不会收到假答案，而是被 RST。
   - 假 IPv4 全属于境外机构（Facebook 占 44%），假 AAAA 全在 Teredo 2001::/32。
   
   来源：GFWatch，USENIX Sec'21，`reference/topics/dns/sec21-hoang-dns-censorship.txt:296-307,788-795`。

   所以"填 8.8.8.8"不解决问题；**只要家宽到境外这一段被加密，注入就无从下手，而隧道已经做到了这一点。**
2. **境外公共解析器的缓存也被污染过。**【证】
   - 7.7 万个被审查域名的污染记录进入过所有主流公共解析器的缓存（Google 74,715 个，Cloudflare 71,560 个）。
   - 原因是 38% 的被审查域名至少有一台权威 NS 在境内（同上，`:1251-1258,1299-1308`）。
   
   这是换哪个解析器都消除不了的残余风险。Cloudflare 和 Google 都做 DNSSEC 验证，签名的区不受影响。
3. **被注入的假 IP 里有的能完成 TCP 握手。**【证】部分是 GFW 冒充，部分是真实服务器（[FOCI 2025](https://gfw.report/publications/foci25/en/)）。所以"能连上就是对的"这种验证是错的，这也是否决 smartdns 式测速选 IP 的依据。
4. **从国内直连 DoH 不可靠。**【报】cloudflare-dns.com 被报告按 SNI 封锁（`reference/materials/gfw-events/net4people-bbs-529.json`，2025-09-29）。
5. **systemd-resolved 的相关行为。**【证】
   - 某条链路配了 `~.` 之后，其他链路不再参与查询，除非它们也配了 `~.`。
   - 每条链路的路由域上限是 256（`LINK_SEARCH_DOMAINS_MAX`），装不下约 10 万条的国内名单。
   - 默认不缓存来自 127/8 的回答（`CacheFromLocalhost=no`）。
   - 相同的查询会合并成同一个进行中的请求。
   - 本机 `FallbackDNS=` 为空。
6. **Cloudflare 1.1.1.1 在 2025-07-14 全球中断 62 分钟。**【证】所以上游要同时配 Google。

### 5.2 全局模式：四种做法

R 指客户端到 VPS 的隧道往返时间。

| 做法 | 热查询 | 冷连接 | VPS→解析器 | 客户端代码 |
|---|---|---|---|---|
| A 客户端 DoH，经隧道 | R+几 ms | 3R（TCP+TLS+查询） | 加密 | DoH 客户端 + 缓存（旧原型 `dns.go` 有 420 行） |
| B VPS 上 unbound 全递归 | R + 未命中时的递归时间 | 同左 | 发往各权威服务器，明文 | 无 |
| C 明文经隧道，由 NAT 直接发到 1.1.1.1 | R+几 ms | 同左 | **明文** | 无 |
| **D 明文进隧道 → VPS 上的 unbound → DoT 到 1.1.1.1/8.8.8.8（采用）** | R+几 ms | R + VPS 侧几个毫秒级往返 | 加密并验证证书名 | **无** |

D 比 A 好在两点：
- TLS 握手发生在 VPS 到解析器这段 1–5 ms 的链路上，而不是在 R 上，所以没有空闲断开后重连的 2R 代价。
- 不会把一条复用所有查询的 TCP 连接放进有丢包的隧道【推】。

D 在客户端只需要两项设置：`kt0` 的链路 DNS 指向 VPS 的隧道地址，路由域设为 `~.`。

### 5.3 智能模式：按名单二选一

- **数据流**：应用 → resolved → `kt0` 链路 DNS（守护进程里的转发器，监听 `kt0` 自己的地址，这样 resolved 会缓存它的回答）→ 二选一：
  - 查询名命中 [felixonmars/dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) 的 accelerated-domains 后缀 → 发往 223.5.5.5:53。这是 CN 地址，内核按目的 IP 自动直连。
  - 其余所有查询（包括全部境外域名，以及两份名单都没收录的域名）→ 发往 VPS 上的 unbound，走隧道，再由 unbound 用 DoT 发给 1.1.1.1/8.8.8.8。
  - 所以境外域名从不以明文离开本机，也从不经过国内解析器，不会被注入，也拿不到国内解析器缓存里的错误记录。
  - 发给 223.5.5.5 的只有名单内的国内域名，这些域名本来就不受审查。
  - 默认走隧道是有意的：名单没收录的国内站点只会稍慢（走境外解析，拿到的若是 CN 地址仍然直连），不会被污染。
- **转发器做什么**：原样转发，保留 ID、EDNS 和 TC 位；同时监听 UDP 和 TCP；不缓存；上游出错就回 SERVFAIL。直连还是走隧道只由内核按目的 IP 决定，DNS 不安装路由。
- **否决"国内外同时查，国内答案是 CN IP 就采用"**（ChinaDNS-NG 默认、mosdns fallback 式）：
  - 所有名单外的境外和敏感域名都会以明文发给国内解析器，ChinaDNS-NG 作者自己也承认这是泄漏；
  - 国内解析器返回的 CN 段拦截页地址会被当真；
  - 它唯一的好处是名单外的国内长尾站点能拿到国内 CDN 节点，而名单的缺口只会让访问变慢（走隧道），不会打不开。
- **IP 数据源用 [china-operator-ip](https://github.com/gaoyifan/china-operator-ip)**，不用旧原型的 APNIC 快照：
  - 依据是 BGP 上经国内运营商宣告的前缀，正好对应"直连会快"这个含义；
  - v4 和 v6 都有，每日更新，MIT 许可。
  
  名单和前缀随重跑 `install.sh` 更新。
- **国内上游用明文 UDP**：比阿里 DoH 简单，也不受阿里免费版 DoH 每 IP 20 QPS 的限制【报】。

### 5.4 两种模式共同的行为

- **缓存只有两层**：客户端 resolved 和 VPS 上的 unbound，都按 TTL 缓存并缓存否定回答。
- **不做的事**：
  - serve-stale 和 prefetch：resolved 的 stale 不降低延迟，VPS 侧 prefetch 只省几毫秒；
  - ECS：境外 CDN 本来就该按 VPS 位置调度；
  - FakeIP、劫持 53 端口：`dig @x` 和 nmap 指定的 DNS 都要保持真实行为。
- **透传**：AAAA 不过滤，HTTPS/SVCB（type 65）原样透传，ECH 可以端到端使用。
- **Bootstrap 没有任何明文解析**：VPN 端点只接受字面 IP（现原型 `net.go:66` 和 `tunnel.go:104` 遇到主机名会走系统 DNS，要改）；unbound 上游写成 `IP@853#名字`。注意不写 `#名字` 时 unbound 不校验证书名。
- **失败时**：
  - 全局模式隧道断开时查询超时，不会退回 ISP DNS。
  - Cloudflare 中断时 unbound 自动改用 Google。
  - 智能模式隧道断开时，境外域名解析失败，名单内的域名照常解析、照常直连。
  - 国内上游故障时，名单内域名回 SERVFAIL，不交叉回退到境外上游。

### 5.5 智能模式剩余的污染风险

- **名单误收被封域名**：国内解析器给出的假 IP 大多不在 CN 集，会走隧道然后连接失败；删掉对应那行即可。
- **境外解析器缓存被污染（5.1 第 2 条）**：假 IP 不在 CN 集，走隧道后失败，不会泄漏。
- **按 IP 分流的固有缺陷**：境外或敏感站点合法地解析到 CN 段的 IP（共享 CDN、国内镜像）时会直连，暴露给 ISP。只有全局模式能避免。
- **国内域名查询是明文的**：这本来就是智能模式定义里接受的暴露面。

### 5.6 对旧研究的修正

- `reference/topics/dns/report.md` 的"客户端自带 DoH + 自写缓存"被推翻：VPS 侧 DoT 加 resolved 更快，代码也更少。
- 旧报告 §7.5"智能模式不做国内 DNS"被你这次的要求推翻。
- 旧报告 §8.2"APNIC 内嵌快照 + 30 天过期"改为 china-operator-ip 每周更新。

## 6. 泄漏与全局模式

### 6.1 威胁模型

**在范围内：**
- **敌意 LAN / Wi-Fi / DHCP / RA**：伪造 option 121 路由、DNS、NTP、hostname；ARP/ND 欺骗；向本机注入包；强制门户。
- **敌意或审查的 ISP + GFW**：看得见并能篡改全部外层流量；DNS 投毒；主动探测；封锁。
- **有 bug 或好奇的本地程序**：浏览器（WebRTC、自带 DoH）、读取网卡信息的 Electron 遥测、带 CAP_NET_RAW 的容器/VM、扫描器。

**全局模式目标：**
- **G1**：物理口上除外层隧道流和链路维护（DHCP、ARP、ND、EAPOL）外，零个包。
- **G2**：应用通过网络栈读不到 LAN IP、公网 IPv6 地址（GUA）、MAC。
- **G3**：LAN 最多能让我们断网，不能改路由，也不能注入包。
- **G4**：启动、崩溃、卸载模块、休眠、换网，每种状态都 fail-closed（出问题时断网，而不是直连）。

**不在范围内**：客户端 root 或内核被控（root 可以 setns 进 physical）；关联两端流量的全局被动对手；浏览器和账号指纹；VPS 提供商；网卡固件层旁路（如 Intel ME）。

### 6.2 布局：physical netns

| 方案 | 结论 |
|---|---|
| **physical netns**：物理网卡、Wi-Fi phy、NM、wpa_supplicant 进 `physical` ns；主 ns 只有 `lo`、`kt0` 和本地虚拟网桥 | **采用**。任何进程、容器、raw/packet socket、内核自发包在拓扑上都没有物理出口；LAN 和 DHCP 路由只影响 physical 的路由表，最多造成断网 |
| nft 防火墙 + 策略路由（wg-quick、Mullvad 式） | 退路。原理上能做到不漏，但每一项都要一条规则写对：output/forward 默认丢弃、每个物理口一条 netdev egress 链、防注入的 preraw、v6 对等、热插拔新网卡。AF_XDP 仍然挡不住，应用照样能列出 LAN IP、GUA 和 MAC |
| 上一轮的"倒置 ns"（主 ns 留物理侧，应用进受保护 ns） | 否决。保护是主动加入制：chronyd、dnf、PackageKit、fwupd、geoclue、容器、VM，以及以后新装的东西都默认直连 |

physical 布局唯一的代价是 NM 必须跑在非初始 ns 里：
- 网卡的 uevent 只投递到设备所在的 ns，init 里的 udevd 收不到 physical 中设备的事件。
- NM 只有在"处于自身起始 ns 且 /sys 可写"时才使用 udev；用了 udev 却等不到通告，设备会卡在 not-init 状态（NM 邮件列表 2023-05）。

设计让 NM 带 `ReadOnlyPaths=/sys` 运行，从而进入不用 udev 的模式【推】。这必须先在本机做否决实验（DESIGN.md 的 V0），失败就退回 nft 方案，并把它的残余风险写明。

### 6.3 关键内核事实

- **AF_PACKET、AF_XDP、SO_BINDTODEVICE 都按 socket 所在 ns 查找设备。**【证，`af_packet.c` 的 `packet_do_bind`/`packet_snd`】
  - 主 ns 里没有物理网卡，这几类发包手段在结构上就够不着物理口。
  - 同 ns 时，inet 的 output/postrouting 钩子看不到 AF_PACKET 包；netdev egress 钩子在 qdisc 之前；`__dev_direct_xmit`（AF_XDP 走的路径）没有任何 netfilter 钩子。这是否决 nft 方案的硬伤。
- **netns 销毁时，物理设备回到 init_net，但先被 `netif_close`，即处于 down 状态。**【证】
  - wiphy 也被推回 init_net。
  - 无线 netdev 被标为 `netns_immutable`，只能用 `iw phy … set netns` 整个 phy 一起移。
- **本机网卡可以移动。**【证】网卡是 Intel CNVi，驱动 iwlwifi（mac80211 架构），`iw phy phy0 info` 列出了 `set_wiphy_netns`。
- **WireGuard 只在出生 ns 建 socket，出生 ns 退出时置 carrier off，不回退。**【证，已抽查 `socket.c:375-392`、`device.c:414-431`】
  - kerntun 的外层 socket 由用户态在 physical 中创建再交给内核，效果相同。
  - 用户 socket 持有其 ns 的引用，会话存在时 physical 不会被销毁。
- **wg-quick 的规则正好是 TunnelVision 和 LocalNet 的入口。**【证】
  - `suppress_prefixlength 0` 让 main 表里任何前缀长度大于 0 的路由都优先（`reference/wireguard-tools/src/wg-quick/linux.bash:224-225`）。
  - Leviathan 称 Linux 用 netns 可完全修复 TunnelVision，靠防火墙只能把它降成选择性断网。

### 6.4 泄漏矩阵

| 向量 | 全局模式 | 智能模式 |
|---|---|---|
| 系统 DNS（resolved 按链路的 DNS、LLMNR、mDNS） | 主 ns 唯一出口是 `kt0`；physical 里的 NM 不把 DHCP 下发的 DNS 交给 resolved；resolved 关闭 LLMNR 和 mDNS | 见 §5 |
| 浏览器自带 DoH | 普通 443 流量，进隧道 | DoH 服务器若在 CN 段会直连：让浏览器用境外 DoH 或关闭 |
| IPv6（RA、SLAAC、临时地址） | RA 只到达 physical。VPS 没有 v6，所以主 ns 不给 v6 地址和路由，连接立即 ENETUNREACH，应用退回 v4 | 同全局 |
| WebRTC | STUN/TURN 进隧道，srflx 候选是 VPS 地址；即使授权摄像头，host 候选也只有 `kt0` 和本地网桥的私有地址，因为主 ns 里根本没有 LAN IP 和 GUA | **防不住**：网页引用任何 CN 段的 STUN 或资源就会直连，暴露家宽 IP。智能模式对网站没有 IP 匿名性 |
| TunnelVision（option 121）、TunnelCrack LocalNet | 这些路由只写进 physical 的路由表，只影响外层密文，最多断网 | 同全局 |
| TunnelCrack ServerIP、隧道自身路由环路 | 外层 socket 在 physical；主 ns 里没有服务器例外路由、fwmark 或 ip rule；服务器地址写字面 IP，不走 DNS | 同全局 |
| CVE-2019-14899（注入/推断连接） | 物理口收到的包在 physical 处理，那里不拥有隧道地址 | physical 的 forward 链只放行 veth 方向的已建立连接 |
| 休眠、换网、热插拔网卡 | Wi-Fi 的 phy 在 physical 里由 NM 管理；新插的网卡出生在 init 时是 down，init 里没人配置它 | 同全局 |
| 守护进程崩溃、`kt0` 被删、模块卸载、physical 被删 | 崩溃后没人保活，服务端约 30 秒后因 QUIC 空闲超时删除会话，隧道断开（期间 kt0 仍只走隧道）；删除或卸载后没有路由，ENETUNREACH；physical 被删时网卡回到 init 但是 down | CN 直连继续，其余同全局 |
| 容器、VM、其他 netns | 网桥在主 ns，出口只有 `kt0` 和直连旁路（私网段）；macvlan/ipvlan 在主 ns 没有父设备 | 另加 CN 目的地经 veth |
| CAP_NET_RAW / AF_PACKET / AF_XDP | 只能看到本 ns 的设备，结构上不可能泄漏 | veth 上的任何帧都要经过 physical 的 forward 过滤 |
| 多播、广播、LAN 发现、内核自发包 | 主 ns 没有 LAN 接口。多播只能进隧道，服务端丢弃 224/4、ff00::/8 和链路本地目的地址；发往私网段的定向广播到了 physical 也不会被转发（Linux 默认 `bc_forwarding=0`） | 同全局 |
| NTP | chrony 在主 ns 经隧道同步；去掉 `/etc/chrony.conf` 里接受 DHCP 下发 NTP 的 sourcedir | 同全局 |
| NM 维护流量、主机名、定位 | 关闭 NM 连通性检查（Fedora 默认每 300 s 明文 HTTP 访问 fedoraproject.org）；DHCP 不发主机名；关闭 GeoClue 的 Wi-Fi 定位（会把周围 BSSID 发给 BeaconDB） | 同全局 |
| 跨 ns 通道（路径型 AF_UNIX、D-Bus） | physical 里只放 NM 和 wpa_supplicant。残余：NM 的 D-Bus 对本地用户公开 MAC、BSSID、IP，原生应用能读到，网页读不到 | 同全局 |
| 指纹：MSS≈MTU−40、TTL 多一跳 | 目的端能看出"在隧道后面"。要隐藏就得终止 TCP 或改 TTL，会破坏扫描透明，所以接受。TCP 时间戳每连接随机偏移，跨连接无法关联 | 同全局 |

**局域网直连（已定：标准私网段，两种模式都开）**

- **做法**：复用智能模式的 veth。标准私网段 10/8、172.16/12、192.168/16 经 veth 到 physical，再 NAT 到局域网；其余一切照旧走隧道。
  - 路由装在主路由表里，按最长前缀匹配。隧道地址（VPS 上的 DNS 10.99.0.1）和本机 podman/libvirt 网桥的路由更具体，自动优先。
- **为什么仍然安全**：
  - 主 ns 里仍然没有真实的 LAN IP 和 GUA，WebRTC 照样读不到。
  - physical 的 forward 链只放行这些网段。它们是固定的 RFC 1918 三段，不取自 DHCP，所以 TunnelCrack 的 LocalNet 攻击无效：它要把公网网段宣称为本地网段，而公网地址永远进不了这个名单。
  - TunnelVision 同样无效。
- **残余风险**：这是"任何网络上私网段都直连"的必然代价，纯隧道时这两类暴露不存在：
  - 在咖啡馆、酒店等任何网络上，发往私网段的连接（NAS 自动挂载、SMB 登录、打印）都会到达当前所在的局域网；
  - 网页能让浏览器去访问局域网设备，比如路由器管理页。这一类只靠浏览器的 Private Network Access 防护。
- **限制**：
  - 走的是三层转发，mDNS、SSDP 这类多播发现不可用，打印机和投屏要直接填 IP；
  - DNS 全部走隧道，局域网主机名（如 `router.lan`）不解析，用 IP 或 `/etc/hosts`；
  - nmap 扫局域网能做 L3 扫描，但看不到 ARP 和 MAC，完整的局域网扫描仍用 `physexec`。

### 6.5 本机现状（只读核验）

全局模式上线前，需要关掉或接管下面这些：

- 唯一的物理口是 Wi-Fi `wlp0s20f3`。它同时有 LAN 地址 192.168.2.7 和电信 IPv6（240e::/20），即 IPv6 泄漏在这台机器上是现实问题。
- 同时在跑：`tailscale0`（它的 ip rule 是 5210–5270，路由表 52）、一个默认路由指向它的 `wg0`、原型 `kt0`、firewalld、avahi-daemon（mDNS）。
- resolved 在 `wlp0s20f3` 上开着 LLMNR；全局 DNS 指向 127.0.0.1:53 上的一个本地服务。
- 装有 podman 和 libvirt。按 physical 布局，它们的网桥自动只能经 `kt0` 出去，不需要单独处理。

## 7. Go 还是 Rust

**结论：Go。** 用户态不在逐包路径上（数据面在内核），所以 Rust 在延迟、内存、无 GC 方面的优势用不上。剩下比的是库和维护面：

| 工作 | Go | Rust |
|---|---|---|
| HTTP/3 站点 + QUIC 握手 | quic-go/http3：成熟，是 Caddy 用的实现 | quinn + h3：h3 仍在快速演进 |
| TLS exporter（数据面密钥派生） | 标准库有 `ExportKeyingMaterial` | rustls 有 `export_keying_material` |
| 只要 QUIC 1-RTT 原始 secret 时（本设计不需要） | 标准库 `tls.QUICConn` 通过事件给出（`/usr/lib/golang/src/crypto/tls/quic.go:68-75`，已抽查） | rustls 的 QUIC secret 字段是 `pub(crate)`，没有公开导出 |
| PQ 混合 | 默认 X25519MLKEM768 | 默认 aws-lc-rs 后端支持，但要编 C/汇编 |
| genetlink / rtnetlink | mdlayher/genetlink v1.4、vishvananda/netlink：纯 Go，v1 稳定 | 尚未到 1.0，基于 tokio |
| nftables | google/nftables（也可以直接 `nft -f`） | rustables（GPL-3、文档约 6%）、nftnl（绑定 C）、或调用 `nft` |
| netns | setns 只作用于当前线程：用一个锁定线程、用完即弃的 goroutine 创建外层 socket（约 15 行） | 同样要处理线程问题 |
| DNS | `x/net/dns/dnsmessage` + `net/http`，不需要第三方库 | hickory 0.26，未到 1.0 |
| 构建 | `CGO_ENABLED=0` 即静态单二进制，一套工具链 | musl 静态链接加 aws-lc 需要 C 工具链 |

**决定性理由：**
1. HTTP/3 站点和 QUIC 握手直接用成熟的 quic-go/http3。
2. netlink 和 nft 生态 Go 更稳。
3. 单静态二进制、单工具链；现原型和参考库里可借的 MIT 代码大多是 Go。
4. 用户态不在数据路径上，Rust 的性能优势不改变结果。

TLS 库这一项打平：用 exporter 派生密钥后，两边都不需要导出 TLS 流量密钥。

**会改选 Rust 的情况：**
- 数据面最终留在用户态（方案 B），并且在同一线路上实测 Go 的 GC 或每包开销决定了 p99 延迟。参照：wireguard-go 加 GSO/GRO 后已超过 10 Gb/s（[Tailscale 2023](https://tailscale.com/blog/more-throughput)）。
- Rust 的 HTTP/3 和 netlink 库成熟到 1.0。

## 8. 决定事项

**已定（2026-11-19）：**
1. **服务器外观**：有域名就用域名证书，没有就用 Let's Encrypt 的 IP 证书（§4.3）。客户端只认钉住的公钥。
2. **443 端口**：VPS 的 UDP/TCP 443 让给 kerntun。部署当天停用 hysteria 和 `vpn`，在此之前保持原样。
3. **局域网**：标准私网段在两种模式下都直连（§6.4 末尾）。
4. **速率**：部署时配置服务端总出口带宽和每台客户端的下行/上行带宽，单位 Mbit/s；不再写死 100（2026-11-21）。
5. **部署**：`./deploy.sh root@VPS_IP [-p 端口] 服务端带宽` 部署服务端；每台客户端运行 `./install.sh root@VPS_IP [-p 端口] 下行/上行 [地址] [名字]` 自动注册并安装。地址和名字可省略，分别自动分配和使用 hostname。SSH 认证使用本机 ssh 配置。客户端用 `sudo kerntun-up` 和 `sudo kerntun-up down` 启停，布局只在运行时建立：开机到 `kerntun-up` 之前是原来的网络，不阻断（2026-11-21）。

**按推荐执行，除非你反对：**
6. **VPS 内核**：在现有 Ubuntu 上装 Zabbly 主线稳定内核（≥7.3），不用重装系统（§2.4）。
7. **关闭两项系统功能**：
   - NM 连通性检查（`kerntun-up` 期间，两种模式）：不会再自动弹出门户登录页；
   - GeoClue 的 Wi-Fi 定位（全局模式，手动）：自动时区和天气定位会失效。

**仍待你定：**
8. **智能模式的国内上游**：用 223.5.5.5 还是你所在运营商的 DNS？取决于运营商是否劫持 DNS、哪个给的 CDN 节点更近，只能在你的线路上测。
9. **全局模式更防谁？**
   - 更防 VPS 机房网络里的观察者：用 DoT 转发（默认），代价是 Cloudflare 和 Google 能看到全部境外查询。
   - 更防解析器运营方：把 unbound 改成全递归，代价是权威服务器和机房网络能看到明文。

## 9. 主要来源

- **本地**：
  - 内核源码：`reference/linux`（主线 7.4-rc3 稀疏检出）、`reference/lxin-quic`、`reference/ktls-utils`、`reference/tcp-brutal`、`reference/REALITY`、`reference/wireguard-tools`。
  - 论文：`reference/materials/papers/*.txt`；RFC：`reference/materials/rfc`。
  - 事件快照：`reference/materials/gfw-events`。
- **ovpn**：[tcp.c](https://raw.githubusercontent.com/torvalds/linux/master/drivers/net/ovpn/tcp.c)、[ovpn.yaml](https://raw.githubusercontent.com/torvalds/linux/master/Documentation/netlink/specs/ovpn.yaml)、[README.dco.md](https://github.com/OpenVPN/openvpn/blob/master/README.dco.md)、[LWN](https://lwn.net/Articles/1017530/)。（本地稀疏检出拉取 `drivers/net/ovpn` 失败，需在线阅读。）
- **泄漏**：
  - [TunnelCrack 论文](https://papers.mathyvanhoeef.com/usenix2023-tunnelcrack.pdf)、[Leviathan TunnelVision](https://www.leviathansecurity.com/blog/tunnelvision)、[CVE-2019-14899](https://lwn.net/ml/oss-security/6bfd4935c64c76dcdaa1b7be0c7f4c47ea6104ff.camel@breakpointingbad.com/)。
  - [WebRTC mDNS 候选](https://groups.google.com/g/discuss-webrtc/c/4Yggl6ZzqZk)、[systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)、[NM not-init 讨论](https://lists.freedesktop.org/archives/networkmanager/2023-May/000086.html)。
  - 内核源码：[af_packet.c](https://raw.githubusercontent.com/torvalds/linux/master/net/packet/af_packet.c)、[dev.c](https://raw.githubusercontent.com/torvalds/linux/master/net/core/dev.c)。
- **语言与库**：
  - [rustls kernel](https://docs.rs/rustls/latest/rustls/kernel/index.html)、[golang/go#44506](https://github.com/golang/go/issues/44506)。
  - [mdlayher/genetlink](https://pkg.go.dev/github.com/mdlayher/genetlink)、[google/nftables](https://pkg.go.dev/github.com/google/nftables)。
  - [shoes CHANGELOG](https://raw.githubusercontent.com/cfal/shoes/master/CHANGELOG.md)（Rust 唯一的 REALITY 实现，已放弃 Chrome 指纹）。
- **其余链接**：随正文给出。
