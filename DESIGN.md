# kerntun 设计

kerntun 是一台 Fedora 客户端与一台 VPS 之间的三层加密隧道。内核模块 `kerntun.ko`（C）做逐包的封装、解封和加解密；同一个 Go 二进制 `kerntun`（`client` 和 `server` 两种角色）做握手、认证、密钥派生、承载切换、路由和 DNS。外层在 UDP 上是 QUIC 1-RTT 短头包（HTTP/3 外观），在 TCP 上是 TLS 1.3 记录（HTTPS 外观），两者背后是同一个真实的静态网站。

## 0. 取舍

- 原样搬运 IPv4 包，不终止 TCP、不合成 ICMP，所以 nmap 之类的工具照常工作。内外层都只支持 IPv4：VPS 没有 IPv6。
- 隧道层不做拥塞控制、不补包、不双发。客户端在 kt0 上、服务端在 WAN 和每个客户端的 kt 设备上用 cake 按配置带宽整形；TCP 承载用模块自带的固定速率拥塞控制；拥塞由内层 TCP 自己处理。
- 外观只靠真协议加真网站，不做填充或掩护流量，不用 REALITY。TLS 1.3 用 X25519MLKEM768；不开 0-RTT，因为它会让内层包可被重放。
- 线上的人为规律要尽量小：没有时间驱动的重连，没有固定节拍的心跳。QUIC 连接只负责握手和认证，之后约 30 秒空闲自然过期，五元组上只剩内核会话自己的包。
- fail-closed：没有可用会话时 kt0 回 ICMP 不可达，不回落到直连。开机到 `kerntun-up` 完成之前不在此列。
- 没有 status 命令：切换和故障写日志，计数看 `ip -s link`。

## 1. 总体结构

```
客户端
┌────────────────── init ns ──────────────────┐   ┌────────── physical ns ───────────┐
│ 应用、容器、VM、chrony、resolved…              │   │ wlp0s20f3 (phy0)                  │
│        │ default route                        │   │ NetworkManager, wpa_supplicant    │
│        ▼                                      │   │                                   │
│ kt0 (kerntun, MTU 1280, cake <up>) ────────┼──▶│ 外层 UDP/TCP socket（守护进程在   │──▶ ISP ──▶ VPS
│ kerntun 守护进程：握手、genetlink、DNS、切换    │   │ 这里创建，交给内核）              │
│ 私网段[+CN] 直连路由 → kv0 ══ veth ════════════┼──▶│ kv1 → forward(@direct4) → NAT     │──▶ LAN / ISP（直连）
└──────────────────────────────────────────────┘   └───────────────────────────────────┘

服务端（VPS，单 netns）
UDP/TCP 443 ── kerntun 守护进程：quic-go/http3 + net/http 静态站，认证后建立内核会话
内核会话 ──▶ kt-<客户端>（cake <down>）──▶ forward / masquerade ──▶ WAN
```

两种模式都把物理网卡移进 `physical` netns，init 里不再有物理网卡，只能经 kt0 或通往 physical 的 veth 出去：
- **全局**：私网段和服务器地址直连，其余全部走隧道。
- **智能**：再加 CN 前缀直连；名单内的域名用国内 DNS 直接解析。

## 2. 内核模块 kerntun.ko

结构照主线 ovpn 和 WireGuard，只支持当前主线内核（≥7.3）。`main.c` 是设备、收发和会话生命周期，`udp.c`、`tcp.c` 是两种承载，`crypto.c` 是 AES-GCM 与头保护，`cc.c` 是拥塞控制，`netlink.c` 是 genetlink；`uapi.h` 是用户态接口，`kernel.go` 照抄。

### 2.1 设备

- 创建：`ip link add kt0 type kerntun`。
- 属性：`ARPHRD_NONE`，`IFF_POINTOPOINT | IFF_NOARP`，**不带 `IFF_MULTICAST`**（避免 mDNS、LLMNR、MLD 往隧道里发），`lltx`，MTU 1280。守护进程对 kt 设备设 `disable_ipv6=1`，否则内核会给它配 IPv6 link-local，并往隧道里发路由请求。`needed_headroom` 为外层 IPv4 + UDP + 10 字节，`needed_tailroom` 为 17（TCP 的内层类型字节 + tag）。
- 发送（`ndo_start_xmit`）：
  1. 非 IPv4 包丢弃。取设备的发送会话；没有、或会话已 `LIMIT`/`DEAD`，就回 ICMP 不可达并丢弃。这就是 fail-closed：不会回落到别的路径。
  2. GSO 包先 `skb_gso_segment`（同 WireGuard），再逐个交给 UDP 或 TCP 承载。
- 接收：解密后的内层包按 IPv4 经 `gro_cells` 送入 kt 设备，非 IPv4 由 `ip_rcv` 拒绝。
- 源地址校验不在模块里做，服务端用 nft 的 `fib` 规则（§6.1）。
- 卸载：`rtnl_link_unregister` 删掉所有 kt 设备和会话。还有 TCP socket 在用 `kerntun` 拥塞控制时 `rmmod` 返回 EBUSY，这是正常的。

### 2.2 会话

结构在 `kmod/kerntun.h`（`kt_session`、`kt_dev`）和 `kmod/uapi.h`（`kt_dir_keys`）。

- 会话持有用户态交来的 socket（file 引用直到会话释放）、两个方向的密钥（AES-GCM 密钥、IV，UDP 另有头保护密钥和连接 ID）、`tx_seq` 和 `rx_packets`/`rx_lost` 计数。承载由 socket 类型决定。
- UDP 会话：对端地址放在一个 `atomic64` 里，随通过认证的包更新；另有 dst 缓存、重放窗口、回包定时器和保活定时器。TCP 会话：strparser，以及已加密、按记录号排队的 `tx_queue`、正在攒包的 `tx_tail` 和队首的部分写入偏移。
- **会话表**：一个设备可同时有多个会话。先建后切时新旧会话并存，旧会话只收不发，直到用户态删除它。
- **follow**：设备默认 follow：每解密一个含数据的包，就把 `tx` 设为该会话（只在变化时写）。服务端一直如此，所以总是从客户端正在用的那条承载回包。客户端每次 `DEV_SET` 选中会话后不再 follow，否则先建后切时，旧会话收到的回包会把 `tx` 拉回旧会话。
- **共享 UDP socket**：服务端所有会话共用 443 端口的 UDP socket。
  - 第一次在某个 socket 上建会话时，用 `setup_udp_tunnel_sock` 挂上 `encap_rcv`，`sk_user_data` 指向按本端 cid 查会话的小表。会话可能分属不同的 kt 设备。
  - 表变空时，照 ovpn 的 UDP detach 清掉 `encap_type`、`encap_rcv` 和 `sk_user_data`。quic-go 还在用这个 socket，钩子不能残留，否则 `rmmod` 后下一个数据报会跳进已释放的代码。
  - 每个会话都持有 socket 的 file 引用，表不空时 socket 不会关闭，不需要 `encap_destroy`。
- **释放**：删除会话、删除设备都在进程上下文里同步释放 socket 引用。服务端重启时靠这一点让出 443 端口（§6.1）。删除时 `kfree_sensitive` 清掉密钥。
- **唤醒发送队列**：`DEV_SET`、会话 `DEAD`、删除会话时都 `netif_wake_queue`。设备队列可能是被某个 TCP 会话的背压停住的（§2.4）；那个会话没了，就再也不会有 `sk_write_space` 来唤醒它。

### 2.3 UDP 承载（QUIC 1-RTT 短头）

**接收（`encap_rcv`，softirq）：**
1. 首字节最高位为 1（长头）、载荷不足 9+1+16 字节、或者 DCID 不在本 socket 的表里 → `return 1`，交给同一 socket 上的 quic-go。
2. 去头保护：取 offset 9 起的 16 字节作 sample，`mask = AES-256(hp, sample)`；首字节低 5 位异或 `mask[0]`，4 字节包号异或 `mask[1..4]`。
3. 4 字节包号就是完整包号：发送在 2^27 就停止，RFC 9000 附录 A.3 的还原在这个范围内退化为恒等。
4. 原地解密：nonce = `rx.iv ⊕ pn`，AAD = 去掉保护后的 9 字节头。tag 不对就静默丢弃。
5. tag 通过后才查重放窗口（2048 个包），早于窗口或已见过的丢弃；包号跳跃时 `rx_lost` 加上跳过的数量，迟到的包补回时减一。
6. 认证通过的包 `rx_packets` 加一；源地址变了就更新对端地址（NAT 重绑定）。
7. 明文首字节是 `0x30`（DATAGRAM，无长度）的，其后就是内层 IP 包：送入内层，`follow` 设备切换 `tx`，回包定时器未启动就启动（25 ms）。其他（PADDING，即被动回包或心跳）只在 `follow` 设备上安排回包定时器：服务端回应客户端的心跳，客户端不回，否则两端会互相回包、永不停止。

**发送：**
1. `pn = atomic64_fetch_inc(&tx_seq)`。达到 2^27 → 置 `LIMIT`，丢包；达到 2^26 → 置 `ROTATE`，只是告诉用户态该换连接了。
2. 组包 `[0x43][对端 cid 4B][pn 4B][0x30][IP 包][tag 16B]`，nonce = `tx.iv ⊕ pn`，AAD = 9 字节明文头，加密后加头保护。
3. `udp_tunnel_xmit_skb` 发出：路由在 `sock_net(sk)` 里查，用 socket 绑定的源地址，置 DF，外层 DSCP/ECN 为 0；每个会话缓存一个 dst。

**被动回包与心跳**：回包定时器到期时，如果本会话在上次收到包之后没有发过包，就发一个载荷为 4–10 字节随机长度 PADDING 的包（整包 29–35 字节），与真实 QUIC 的纯 ACK 包形状相同。它让单向流的反方向也有小包，像真实 QUIC 一样；对端"有发送却无回包"的断流检测（§5）也靠它。内容在密文里，所以不需要编码真正的 ACK 帧。

保活定时器每 5 秒跑一次：90 秒没有收到认证包就把会话标 `DEAD`（`ETIMEDOUT`）；客户端（非 follow）另有空闲心跳——15–20 秒（随机，按 5 秒粒度检查）没有发过包就发一个 PADDING 包，保住家宽 NAT 的 UDP 映射（常见超时约 30 秒）。服务端（follow）从不主动发包：它的回包既喂客户端的存活判定，也让客户端"有发送却无回包"的 UDP→TCP 切换检测在 c2s 被单向封死时依然成立。quic-go 的连接约 30 秒空闲过期后，五元组上只剩内核 cid 的包。

**GRO 不需要处理**：内核对挂了 `encap_rcv` 的 socket 会先把 GRO 合并的 skb 分段，再逐个交给 `encap_rcv`（`include/linux/udp.h` 的 `udp_unexpected_gso`）。

### 2.4 TCP 承载（TLS 1.3 记录）

照 ovpn 的 `tcp.c`：

- **接管**（进程上下文，处理 `SESSION_NEW` 时）：
  1. `sockfd_lookup` 并持有 file 引用；`lock_sock`，确认是已建立的 TCP 连接。
  2. 设 `sk_allocation = GFP_ATOMIC`、`sk_use_task_frag = false`（同 `net/xfrm/espintcp.c`）：发送发生在 softirq 里，否则会借用被打断进程的 `task_frag`，或在原子上下文里睡眠。
  3. 设置 `sk_user_data`；替换 `sk_data_ready`、`sk_write_space`、`sk_state_change` 和 proto 的 `release_cb`。
  4. strparser 的 `parse_msg` 读 5 字节头，要求 `17 03 03`、长度不超过 2^14+256，返回 `5 + len`。接管时 socket 里可能已有数据，立刻驱动一次。
- **接收**：nonce = `rx.iv ⊕ rx_seq++`，AAD = 5 字节头。解密后去掉尾部的 0，最后一个非 0 字节必须是 `0x17`，其余是首尾相接的若干个 IPv4 包，按 IP 首部的总长度字段切分（不需要额外分帧），逐个送入内层；最后一个包原地交付，前面的包各复制一份。任何失败 → 会话 `DEAD`（`EBADMSG`）。模块不主动关 socket：守护进程 `SESSION_DEL` 释放最后一个 file 引用时才关闭。TCP 有序，不需要重放窗口。
- **发送（记录合并）**：距上一条记录已满 2 ms 的稀疏流量维持一包一记录、立即封发，不加任何延迟；密集流量把内层包追加进未密封的队尾缓冲 `tx_tail`（内层字节上限 16 KB，即一条满 TLS 记录），攒满或 2 ms 定时器到期就封成一条记录 `17 03 03 len | AEAD(内层包… | 0x17) | tag`，nonce = `tx.iv ⊕ tx_seq++`，放进 `tx_queue`；缓冲分配失败回退到立即封。于是线上记录尺寸和真实 HTTPS 一样随负载变化：批量下载以 16 KB 记录为主，不再暴露内层 MTU，也没有"上传方向全是 62 字节微记录"（内层 TCP ACK 逐包成记录）的指纹。用量上限同 UDP。socket 没被用户态占用时，在 `sk_lock.slock` 下用 `skb_send_sock_locked` 从队首写；被占用时由替换的 `release_cb` 来写。部分写入记下 `tx_head_off`，下次接着写。已分配记录号的记录一律不能丢，否则对端的 `rx_seq` 会错位；只有会话死掉时才清空队列。
- **流控**：用户态把 `TCP_NOTSENT_LOWAT` 设为 128 KB，满载时短写是常态。短写或 `-EAGAIN` 时 `netif_stop_queue(kt)`，此时内核已经置了 `SOCK_NOSPACE`，之后会调 `sk_write_space`，在那里（经 workqueue）继续写，队列写空后 `netif_wake_queue`。模块不要自己比较 notsent 的大小：那样不会置这一位，`sk_write_space` 就永远不会来。效果是积压回到 kt 上的 cake，由它做主动队列管理，而不是堆在 socket 缓冲里。
- **断开**：`sk_state_change` 发现连接不在已建立状态时，会话 `DEAD`（记录 `sk_err`）。`tx` 指针不清空，由发送路径检查会话状态，避免与收包路径改写 `tx` 竞争。
- **保活与超时**全用 socket 选项（§4.3）。

### 2.5 加密

- 两个方向、两种承载都用 lib/crypto 的 AES-256-GCM：`aes_gcm_preparekey`，然后原地 `aes_gcm_encrypt`/`aes_gcm_decrypt`。它在任意上下文可调、不分配，没有 request 和 scatterlist；AES 和 GHASH 都走架构加速。收发前 `skb_linearize`，包不超过 1.3 KB，代价可以忽略。
- 头保护用 lib/crypto 的 `aes_prepareenckey` + `aes_encrypt`，每包一个块。
- nonce = `iv ⊕ (0⁴ ‖ seq_be64)`，每个方向的 seq 从 0 起严格递增。会话内不换钥，靠连接轮换（§5）。

### 2.6 固定速率拥塞控制（cc.c）

- `init`：`snd_ssthresh` 设为无穷，打开 pacing。
- `cong_control`（每个 ACK）：pacing rate = `SO_MAX_PACING_RATE`（用户态设为该方向配置速率的 1.05 倍）；cwnd = 2 × rate × srtt / mss，下限 4，上限 `snd_cwnd_clamp`。拿到首个 RTT 样本前沿用内核的初始窗口。
- `ssthresh`、`undo_cwnd` 都返回当前 cwnd：丢包不降窗。
- 不需要处理空闲重启：有 `cong_control` 时内核不做空闲后的窗口重启（`include/net/tcp.h` 的 `tcp_slow_start_after_idle_check`）。

### 2.7 genetlink 接口

family `kerntun`，版本 1，所有命令要求 `GENL_ADMIN_PERM`。`ifindex` 在调用者的 netns 里解析。没有组播事件：用户态每秒 `DEV_GET`。

| 命令 | 请求属性 | 回复 |
|---|---|---|
| `SESSION_NEW` | `IFINDEX` u32；`FD` u32（AF_INET 的已连接 TCP 或已绑定 UDP socket）；`TX`、`RX`（各一个 `struct kt_dir_keys`：key 32B、hp 32B、iv 12B、cid 4B，TX 的 cid 是对端的、RX 的是自己的）；`REMOTE`（`struct sockaddr_in`，UDP 对端，TCP 填零） | `SESSION_ID` u32 |
| `SESSION_DEL` | `IFINDEX`，`SESSION_ID` | — |
| `DEV_SET` | `IFINDEX`，`TX_SESSION` u32 | — |
| `DEV_GET` | `IFINDEX` | 每个会话一个嵌套 `SESSION`：`SESSION_ID`、`TX_PACKETS`（= `min(tx_seq, 2^27)`）、`RX_PACKETS`、`RX_LOST`、`STATE`，`DEAD` 时另有 `ERROR`（errno） |

**fd 交接**：模块在调用者的进程上下文里 `sockfd_lookup` 并持有 file 引用，之后用户态关掉自己的 fd 也不会关闭 socket。TCP 交接后用户态立即关闭 fd，关的是底层 `net.Conn` 而不是 `tls.Conn`，否则会发出 close_notify；UDP 上 Go 的 socket 留到 QUIC 连接空闲过期才关（§4.2）。

## 3. 线格式

**UDP**（RFC 9000 §17.3.1 的 1-RTT 包）：

```
byte 0     0b0100_0011：固定位 1，spin 0，保留位 00，key phase 0，包号长度 4（低 5 位受头保护）
1..4       DCID：内核连接 ID，由会话密钥派生（§4.1）
5..8       包号（受头保护）
9..        AEAD 密文，后跟 16 字节 tag
  数据包     0x30 | IP 包
  回包/心跳  PADDING 4–10 字节（长度随机），整包 29–35 字节
UDP 载荷最大 = 9 + 1 + 1280 + 16 = 1306 字节
```

**TCP**（RFC 8446 §5.2 的记录）：

```
0x17 | 0x03 0x03 | length(2) | AEAD(IP 包… | 0x17) | tag(16)
每条记录是首尾相接的若干个 IPv4 包（稀疏时仍是一个包），内层字节 ≤ 16384；
记录最大 = 5 + 16384 + 1 + 16 = 16406 字节
```

帧和记录本身都是合法的 QUIC/TLS 结构。模块从不输出密钥。

## 4. 握手、认证与交接（用户态）

### 4.1 共用部分

- **服务器证书**：默认是 `<VPS_IP>.nip.io` 的 Let's Encrypt 域名证书——nip.io 把 `<IP>.nip.io` 解析到该 IP，零注册、certbot 走 HTTP-01 即可签发，比罕见的 IP 短期证书更不像代理，也避免在 CT 日志里留下"每 6 天换一张 IP 证书"的可枚举信标。有自己的域名时换成它即可。续期复用同一把私钥，客户端的钉扎不受影响；`GetCertificate` 每次握手都从文件读，续期不用重启。
- **服务器认证只靠钉扎**：客户端设 `InsecureSkipVerify`，在 `VerifyConnection` 里比对 SPKI 的 SHA-256（跳过链校验时 Go 仍会调它），所以不依赖任何 CA。
- **只有客户端检查** `CurveID == X25519MLKEM768`，不满足就断开。key_share 受 TLS 1.3 transcript 签名保护，服务端再查是多余的；而且会把不支持 ML-KEM 的普通访问者在握手后断开，一探便知。

**从 PSK（32 字节随机数，直接当 PRK）派生：**
```
auth_key = HKDF-Expand(PSK, "kerntun auth", 32)
kdf_key  = HKDF-Expand(PSK, "kerntun kdf", 32)
ekm      = TLS ExportKeyingMaterial("EXPORTER-kerntun", nil, 32)
```

**认证**：客户端发 `GET /`，带 `Cookie: sid=<base64url(HMAC-SHA256(auth_key, ekm)[:16])>; down=<本线下行 Mbit/s>`。服务端对每个已注册客户端逐一做常数时间比较，认出是谁；不论成败都返回同一个静态首页。

**会话密钥：**
```
prk = HKDF-Extract(salt=kdf_key, ikm=ekm)
对 dir ∈ {c2s, s2c}：Expand(prk, dir, 80)，依次是 key 32、hp 32、iv 12、cid 4（struct kt_dir_keys）
c2s 是客户端的发送方向；c2s 的 cid 是服务端的本端 cid。
```

### 4.2 UDP：quic-go + http3

**服务端**：自己 `ListenUDP("<WAN 地址>:443")`，在上面跑 `http3.Server`（ALPN `h3`）。认证成功时派生密钥、`SESSION_NEW`（该客户端的 kt 设备、443 socket 的 fd、对端地址），照常返回首页。绑定具体地址而不是 `0.0.0.0`：内核发的包和 quic-go 的包源地址必须相同，否则客户端家里的 NAT 会丢弃回包（1:1 NAT 的云主机上绑的是内网地址）。

**客户端**（socket 建在 physical 里，§6.2）：`ListenUDP` + `quic.Transport` 拨号，TLS 钉扎同上，不设 keep-alive；用 `http3` 发认证请求并读完响应，然后派生密钥、`SESSION_NEW`、`DEV_SET`。

QUIC 只负责握手和认证。交接后 quic-go 没有自己的数据要发，但它的 socket 要留到这条连接空闲过期（约 30 秒）：服务端最后几个包还需要它确认，否则服务端会一直重传到自己的空闲超时。内核的包走另一组 cid，到不了 quic-go，所以两端都是静默过期，不发 CONNECTION_CLOSE；之后五元组上只有内核会话自己的包，看上去像一次连接迁移。Go 的 fd 随连接一起释放。服务端的会话清理由内核的 90 秒无包判定和每秒 sweep 负责。

### 4.3 TCP：crypto/tls + net/http

**交接前的 socket 选项**（两端相同，R 是该方向的配置速率）：`TCP_CONGESTION=kerntun`；`SO_MAX_PACING_RATE` = 1.05R；`SO_SNDBUFFORCE`、`SO_RCVBUFFORCE` = 2×R×300 ms；`TCP_NOTSENT_LOWAT` = 128K；`TCP_USER_TIMEOUT` = 15 s；`SO_KEEPALIVE`，`TCP_KEEPIDLE` 每会话随机 20–40、`TCP_KEEPINTVL` 5、`TCP_KEEPCNT` 3。客户端发送用 `up`、接收用 `down`；服务端发送用该客户端的 `down`（不超过 `bandwidth`）、接收用 `bandwidth`。

**服务端**：`http.Server` 加 TLS（ALPN `h2,http/1.1`，给浏览器用），处理函数与 H3 共用。TCP 响应带 `Alt-Svc: h3=":443"`，像真站一样把来访者引向 H3。HTTP/1.1 请求认证成功时：先 `Hijack`（它会中止 net/http 对无请求体请求启动的后台 1 字节读），再把首页响应（头部与普通请求得到的一致，带 `Content-Length`）写进劫持的连接并 Flush，然后取底层 TCP，设置 socket 选项，`SESSION_NEW`，关闭 Go 侧的 fd。

**客户端**：拨号，`tls.Client`（ALPN 只报 `http/1.1`），握手，发认证请求，按 `Content-Length` 读完响应后立即停止读取，然后设置 socket 选项、`SESSION_NEW`、关闭 Go 侧的 fd、`DEV_SET`。

### 4.4 交接不变式

1. Go 的 TLS 层不得读入数据面记录。服务端靠"先 Hijack 再写响应"，加上客户端收到响应前不发送；客户端靠第 4 条：它读响应时线上还没有数据面字节，所以不需要限制 Go 的预读。
2. 交接后 Go 不再写 TCP socket；UDP 上 Go 只发 quic-go 自己的包，它们用另一组 cid。
3. 安装顺序：UDP 服务端先装会话再回响应，客户端读完响应再装；TCP 服务端写完响应再装，内核接管写入前 Go 不能还有待写的数据。
4. 服务端设备是 follow：只在某条承载上收到客户端的数据后，才在这条承载上发，所以不存在"对端还没装好就收到数据"的窗口。

## 5. 会话生命周期与承载切换（客户端）

启动时先连 UDP，3 秒内没完成握手和认证就连 TCP。之后每秒 `DEV_GET` 一次，按下表处理：

| 条件 | 动作 |
|---|---|
| `STATE=ROTATE`；或 `RX_PACKETS + RX_LOST ≥ 2^26`（服务端的发送包号接近上限，服务端不处理 ROTATE）。没有定时轮换：可见的 QUIC 连接反正 30 秒就过期，轮换不再承担伪装连接寿命的作用 | 在同一承载上建新连接并切过去 |
| 当前是 UDP，且最近 5 秒内 `rx_lost / (rx_packets + rx_lost) > 20%`（期望包数 ≥ 200），或者 5 秒内发送 ≥10 包而 `rx_packets` 完全没涨（阈值 10 避免一个心跳回包丢失就误判） | 切到 TCP，1 分钟后回试 UDP |
| 回试时间到 | 切到新的 UDP 会话，按同样的规则观察 10 秒：达标就留下；不达标就切回 TCP，回试间隔翻倍（最多 30 分钟） |
| 当前会话 `DEAD` 或 `LIMIT` | 立即在当前承载上重连，失败就换另一种；两种都连不上时每 5 秒交替重试，这期间 kt0 一直回 ICMP 不可达 |

只有一个原语 `promote`：把新会话设为发送会话，旧会话保留 10 秒再删。轮换、UDP→TCP、UDP 回试及其失败回退都是它。每秒的 `DEV_GET` 顺带删掉既不是当前也不是保留的会话（上一个进程的残留）。

**重启**：启动步骤全部幂等（kt0 和 veth 已存在就沿用，地址用 `replace`，直连路由在一个 `ip -batch` 里先清后装，nft 表在一个事务里 add/delete/重新定义——Debian 12 的 nftables 没有 `destroy`）。新进程建好会话并 `DEV_SET` 后删掉其余会话；服务端的旧会话在 90 秒无包后收割。所以客户端重启只让隧道停顿几秒。

**reload**（SIGHUP）只重新应用模式（§7），不动隧道和会话。

**服务端**：每次认证成功就 `SESSION_NEW`；每秒检查发现会话 `DEAD` 时 `SESSION_DEL`（UDP 由内核的 90 秒无包判定驱动，TCP 由 socket 状态驱动）。

## 6. 路由与网络命名空间

### 6.1 服务端

**启动时先删除所有 kt-* 设备，再 bind 443**：上一个进程的会话还持有 443 的 UDP socket，删除设备会同步释放这些引用，否则 bind 会得到 EADDRINUSE。被删的会话会让客户端重连。

然后为每个注册的客户端建 `kt-<地址最后一段>`（本端 10.99.0.1，对端客户端地址，MTU 1280），开转发。WAN 上挂总出口 cake（`bandwidth`）；客户端每次认证时，再按它的 `down`（不超过 `bandwidth`）在它的 kt 设备上挂 cake。

nft 表 `inet kerntun`（`net.go`）：
- input：从 kt 设备进来的只放行到 10.99.0.1 的 53 端口（unbound，§7）。
- forward：`fib` 严格源地址校验，每个 kt 设备只认它对端的内层地址；不许去私网、回环、组播等保留地址；只放行 kt → WAN 和回程，其余涉及 kt 设备的转发一律丢弃，所以从服务器别的接口（私网、WireGuard）主动连入隧道客户端的包进不来。
- postrouting：kt → WAN 做 masquerade。

### 6.2 客户端：physical netns（`kerntun-up`）

整个布局由 `kerntun-up`（`up.sh`）在运行时建立，全部写在 `/run`。`kerntun-up.service` 拥有布局、NetworkManager 和客户端的生命周期；`down` 或重启都回到原来的网络。`systemctl enable kerntun-up` 后开机执行同样的启动和自检，但启动前和失败回滚后仍是普通直连。

`kerntun-up` 命令是这个单元的 CLI 前端：启动后打印本次 `kerntun-up` 和 `kerntun-client` 的日志；单元用 `--service` 执行脚本主体，网络切换让终端或 SSH 掉线也不会中断它。上次拆除被打断、physical 还在时，先完成回滚。

**启动路径：**
1. 找出所有有物理设备的网卡（有线和 Wi-Fi）。
2. `modprobe kerntun`，`ip netns add physical`。
3. 写 `/run` 下的 drop-in，让 NetworkManager 和 wpa_supplicant 跑在 physical 里；NM 另加 `ReadOnlyPaths=/sys`，进入不用 udev 的模式。目录用 `mkdir -Z` 建：开机时脚本可能先于 NM 建出 `/run/NetworkManager`，普通 `mkdir` 给的 SELinux 标签 NM 读不了。
4. 写 NM 配置：不碰 init 的 resolved、共用的 `/etc/resolv.conf` 和主机名（`dns=default` 不能省：resolv.conf 指向 resolved 的 stub 时，NM 会自动选 `systemd-resolved`，把 ISP 的 DNS 按 ifindex 推进 init）；DHCP 不发主机名；不接管 kv1；关闭连通性检查。
5. 停掉 NM 和 wpa_supplicant，把有线网卡和 Wi-Fi 的整个 phy 移进 physical，再启动 NM。运行中新插入的网卡由 `/run/udev/rules.d/90-kerntun.rules` 移入。
6. physical 里 ping 通 `cn_dns` 后启动 `kerntun-client`。它是 `Type=notify`：第一个隧道会话建立后才 `READY=1`，30 秒内没连上算失败；失败时自动重启。
7. 自检：国内站直连、国外站走隧道。任一步失败都执行 `down`。

单元不声明对 NetworkManager 的 Wants/After：ExecStop 最后要启动 NM，声明依赖会让两个 job 互相等待。也不设启动超时：oneshot 默认没有，脚本里的每个等待都有上限，而超时杀掉脚本会跳过回滚。`down` 把网卡交还 init 里的 NM 后就返回，不等它重新联网。

**守护进程**（init ns）：建 kt0（已存在就沿用，内核里的会话还在），地址 `10.99.0.<n> peer 10.99.0.1`，默认路由指向 kt0，按 `up` 挂 cake，不给 IPv6。外层 socket 由 `inPhysical` 建在 physical 里：在一个锁定线程、用完即弃的 goroutine 里 `setns`，不解锁线程，goroutine 结束时运行时销毁它，切换过 ns 的线程不会留下。

**全局模式不泄漏，还要求 init 里**：没有别的 VPN 的 `~.` 路由域（如 wg0、Tailscale）和全局 `DNS=`，resolved 设 `LLMNR=no`、`MulticastDNS=no`；chrony 不用 DHCP 给的 NTP（去掉 `sourcedir /run/chrony-dhcp`）；GeoClue 关闭 `[wifi]`。

**LAN 访问**：私网段始终直连（§6.3）；要看 ARP/MAC 时用 `sudo ip netns exec physical <命令>`，里面解析域名仍走 init 的 resolved，所以强制门户要用 IP 打开。

### 6.3 客户端：直连旁路

一对 veth：`kv0` 在 init（10.98.0.2/30），`kv1` 在 physical（10.98.0.1/30）。

**直连前缀** = 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16，加上服务器地址 /32（隧道重启时到它的 SSH 不断）；智能模式再加 china-operator-ip 的 CN 前缀。路由和 nft 集合用同一份前缀生成。

- **init 里**：直连前缀经 kv0 的路由（`proto 98`）装在 main 表，靠最长前缀匹配：隧道的 peer 路由（10.99.0.1）、podman/docker/libvirt 网桥等更具体的路由自动优先，其余落到 `default dev kt0`。放进单独的表再用 `ip rule` 先查的话，10/8 会抢走隧道 DNS 和本机网桥的流量。
- **physical 里**（`ip netns exec physical nft`，开转发）：从 kv1 进来的只转发源为 10.98.0.2、目的在直连集合里的包，其余丢弃；回程放行；出去做 masquerade；kv1 不能访问 physical 本身。这是唯一执法点：init 里用 raw socket 或 `SO_BINDTODEVICE` 发到 kv0 的非直连包一律在这里丢弃。
- 私网段是写死的 RFC 1918 三段，不取自 DHCP，所以恶意网络无法把公网网段宣称为"本地"（TunnelCrack LocalNet）。代价是在任何网络上，发往私网段的流量都会到达当前所在的局域网。
- 多播发现（mDNS、SSDP）不可用，局域网主机名不解析，用 IP 或 `/etc/hosts`。
- 隧道断开时直连前缀照常直连，其余回 ICMP 不可达。

## 7. DNS

客户端不做 DoH/DoT：家宽到 VPS 这一段在隧道里，VPS 到公共解析器这一段由 VPS 上的 unbound 用 DoT 加密（`deploy.sh` 配置：监听 10.99.0.1，只许 10.99.0.0/24，转发到 1.1.1.1 和 8.8.8.8 的 853 端口）。

**全局模式**：守护进程只用 `resolvectl` 把 kt0 的 DNS 设为 `dns`（默认 10.99.0.1），路由域 `~.`，关 LLMNR 和 mDNS。init 里只有 kt0 能出网，ISP 下发的 DNS、搜索域、LLMNR、`.local` 查询在结构上都没有出口。这些是运行时设置，守护进程死掉也不影响；隧道断开时查询只会超时。

**智能模式**：守护进程把 kt0 的 DNS 设为 `dns.go` 的转发器。
- 在 kt0 自己的地址（如 10.99.0.2:53）上监听 UDP 和 TCP。不用 127.x，因为 resolved 不缓存来自 127/8 的回答。
- 只解析问题段的名字，按标签从长到短查名单（felixonmars 的 `accelerated-domains.china.conf`）：命中就转发到 `cn_dns`（默认 223.5.5.5，在 CN 前缀里，直连）；否则转发到 `dns`，经隧道到 VPS 的 unbound。境外域名从不以明文离开本机，也从不经过国内解析器。
- 原样转发字节，保留 ID、EDNS 和 TC 位；TCP 查询用 TCP 转发；上游出错回 SERVFAIL；不缓存，不交叉回退。
- 转发器两种模式都在运行，只有智能模式让 resolved 用它，所以切换模式不用重启进程。

**模式**存在 `/var/lib/kerntun/mode`（`smart` 或 `global`，所有人可读）。`kerntun-mode@smart.service` / `kerntun-mode@global.service` 写入它，再 `systemctl try-reload-or-restart kerntun-client`；隧道关着时，它还经 `Wants=`/`Before=` 在写完之后拉起 `kerntun-up`。客户端收到 SIGHUP 后在单独的 goroutine 里重跑 `setupClient`，所以正在重连时也立即生效：直连路由在一个 `ip -batch` 里换掉，nft 表原子替换，`resolvectl` 改 DNS 并清缓存。隧道和会话不动；客户端没在运行时只改文件。

**名单**：`accelerated-domains.china.conf` 和 `china.txt` 放在 `/var/lib/kerntun/`，由 `install.sh` 让 VPS 下载再经 SSH 取回（隧道建立前家宽常常连不上 GitHub）。守护进程启动时读入域名名单，每次应用智能模式时读 `china.txt`；文件缺失或损坏就报错退出。

### 7.1 桌面控制

没有自己的控制服务：扩展直接用 systemd 的 D-Bus 接口，授权由一条 polkit 规则给出。菜单三选一：全局、智能、关闭；开关本身在开和关之间切换，开时用当前模式。
- **全局 / 智能**：`StartUnit("kerntun-mode@<模式>.service", "replace")`。开着时只换模式；关着时就按这个模式开启。
- **关闭**：`StopUnit("kerntun-up.service", "replace")`，再 `ResetFailedUnit`：stop 清不掉一次失败的启动，不清的话面板会一直显示失败。
- 调用都立即返回，job 由 systemd 执行，不因调用方退出而取消。
- **状态**：订阅 `kerntun-up.service` 和 `kerntun-client.service` 单元对象的 `ActiveState`（`PropertiesChanged`，没有轮询）。`kerntun-up` 决定开、关、启动中、停止中和失败；只有它 active 时客户端没在运行才算失败。模式读 `/var/lib/kerntun/mode`，用文件监视跟踪。CLI、开机启动和扩展看到的是同一份 systemd 状态。
- **授权**：`/etc/polkit-1/rules.d/kerntun.rules` 只给本地活动会话的用户放行 `org.freedesktop.systemd1.manage-units`，单元只能是 `kerntun-up.service`、`kerntun-mode@smart.service`、`kerntun-mode@global.service`。不暴露 PSK、pin 或任意命令执行。

`extension/` 是 GNOME Shell 50 的 Quick Settings 扩展 `kerntun@nex-s.github.io`：顶栏的盾形图标、一个开关、全局/智能/关闭三个菜单项和状态副标题。图标是扩展内 `icons/` 下的 `-symbolic` SVG，和 Adwaita 的盾一样用 16 px 画布、2 px 墙和 1 px 间隙，内部填充表示走隧道的流量：全局实心、智能半实心、关闭空心，失败是带"!"的空心盾；启动和停止中把要去的状态调暗。Shell 会给 symbolic SVG 的所有 `path` 强制填充前景色，所以墙必须是 `fill-rule="evenodd"` 的环形路径，用 `stroke` 画的线框会被填成实心。

## 8. 实现选择

- Go 依赖：quic-go（含 http3）、BurntSushi/toml、mdlayher/genetlink、golang.org/x/sys、golang.org/x/net/dns/dnsmessage；其余用标准库（`crypto/hkdf`、`crypto/hmac`、`crypto/tls`、`net/http`）。
- 网络设置 exec `ip`、`tc`、`nft`、`resolvectl`：nft 用整表脚本 `nft -f -` 原子替换，规则一眼可读。
- 配置：客户端 `/etc/kerntun/client.toml`，服务端 `/etc/kerntun/server.toml` 加每个客户端一个 `clients/<地址>.toml`（名字和 PSK）；字段见 `config.go`。

## 9. 构建、部署与使用

- **模块**：`make -C /lib/modules/$(uname -r)/build M=$PWD/kmod`；部署时装成 DKMS，内核更新后自动重编。
- **用户态**：`CGO_ENABLED=0 go build`，单个静态二进制。
- **服务端**：`./deploy.sh root@VPS_IP [-p 端口] 带宽`，带宽是 VPS 的总出口 Mbit/s。SSH 认证交给本机 ssh。
  - 前提：Ubuntu/Debian；UDP/TCP 443 和 TCP 80 空闲，云防火墙放行。
  - 内核低于 7.3 时，核对 Zabbly 签名密钥指纹后装 `linux-zabbly`，用 `grub-reboot` 只启动一次新内核，确认正常后再设为默认。
  - 装 DKMS 模块、unbound、snap 版 certbot、诱饵站点 `/srv/www`（也是 ACME 的 webroot；80 端口其余请求 301 到 https）、`server.toml` 和 `kerntun.service`（启动前 `modprobe`，停止后卸载模块）。重跑即升级，证书和已注册的客户端保留。
- **客户端**（Fedora）：`./install.sh root@VPS_IP [-p 端口] 下行/上行 [地址] [名字]`，只给 `100` 表示上下行都是 100。
  - 不给地址就分配下一个空闲的 `10.99.0.x`，不给名字就用主机名；服务端以 `clients/<地址>.toml` 注册 PSK，重跑不换地址和 PSK。
  - 装 DKMS 模块、服务端编译好的 `kerntun`、`kerntun-up`、systemd 单元、polkit 规则、两份名单和 `client.toml`；没有模式文件时写入 `smart`。重跑保留模式、`cn_dns`、`dns` 和开机自启。
  - 以当前用户装 GNOME 扩展；Shell 只在登录时加载扩展代码，所以首次安装和升级后要重新登录。
- **使用**：`sudo kerntun-up` 启动，`sudo kerntun-up down` 停止，`sudo systemctl enable kerntun-up` 开机自启；开关和模式也可在 Quick Settings 里操作。服务器地址始终直连，VPN 开着时也能重跑两个脚本。
- **多设备**：每台设备各跑一次 `install.sh`，各有地址和 PSK；服务端为每台建 `kt-<地址最后一段>`。
- **有域名时**：服务端证书和 `client.toml` 的 `sni`（证书上的名字，install.sh 写入 `<VPS_IP>.nip.io`）一起换成它；客户端仍只认钉住的公钥。

## 10. 测试

- `go test`：真实的 TLS 和 QUIC 握手跑通认证与密钥派生，错误的 PSK、钉扎和非 ML-KEM 密钥交换都被拒绝。
- 模块只在一次性 VM 里加载：`test/vm.sh 脚本` 用 virtme-ng 启动宿主内核，以 root 在仓库目录里运行脚本。
- `test/vm.sh test/e2e.sh`（先编译模块和 `kerntun`）在一个 VM 里搭出客户端、physical、ISP、局域网、VPS 和第二个客户端，检查连通、源地址、限速、nmap 透明、100 秒空闲后会话仍存活（QUIC 连接早已过期，靠内核心跳）、外层 socket 上没有无人读取的包、UDP 被封时切 TCP 再回到 UDP 及服务端 90 秒收割旧会话、TLS 记录外观与线上 ≥8KB 的合并记录、Wi-Fi 侧零泄漏、fail-closed、诱饵站点、从 WAN 侧主动连入隧道的数据报被丢弃、智能模式的直连和 DNS 分流、reload 切换模式，以及模块干净卸载。
