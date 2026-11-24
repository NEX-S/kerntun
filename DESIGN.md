# kerntun 实现文档

依据见 [RESEARCH.md](RESEARCH.md)。本文只写怎么做；为什么这样选，看报告里对应的章节。

## 0. 范围

**首版包含：**
- 内核模块 `kerntun.ko`。
- Go 守护进程 `kerntun`（同一个二进制，client 和 server 两种角色）。
- 两种承载：UDP（QUIC/HTTP/3 外观）和 TCP（TLS/HTTPS 外观），单活自动切换，连接定期轮换。
- `cake` 定速，加上固定速率的 TCP 拥塞控制。
- 两种模式：全局（physical netns，标准私网段直连）和智能（再加 CN 直连）。
- DNS（§7）。
- 服务端转发与 NAT。
- 可选开机自启、polkit 授权的系统 D-Bus 控制，以及 GNOME Shell Quick Settings 扩展。

**只支持 IPv4**：内层和外层都是。VPS 没有 IPv6，客户端主 ns 也不给 IPv6；等 VPS 有了 IPv6 再加。

**首版不包含**：见 RESEARCH §1.4。另外不做：多包合并成一条记录、IPv6 内层出口（VPS 没有 v6）、`status` 命令（切换和故障写日志，计数看 `kerntun` 日志和 `ip -s link`）。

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
内核会话 ──▶ kt-<客户端>（cake <down>）──▶ forward / masquerade ──▶ eth0
```

## 2. 内核模块 kerntun.ko

结构照搬主线 ovpn 和 WireGuard 的写法，约 1.15K 行 C，只支持当前主线内核（≥7.3）。

```
kmod/
  Makefile    obj-m := kerntun.o；kerntun-y := main.o udp.o tcp.o crypto.o netlink.o cc.o
  dkms.conf
  kerntun.h   内部结构
  uapi.h      genetlink 命令、属性与 struct kt_dir_keys（kernel.go 照抄）
  main.c      模块入口、rtnl_link_ops、netdev 收发、会话生命周期       约 260 行
  udp.c       QUIC 短头收发、头保护、重放窗口、被动回包                 约 240 行
  tcp.c       TLS 记录收发、socket 接管与归还、strparser、流控          约 260 行
  crypto.c    lib/crypto 的 AES-256-GCM 与头保护、nonce                  约 40 行
  netlink.c   genetlink                                                  约 170 行
  cc.c        固定速率拥塞控制                                           约 40 行
```

### 2.1 设备

- 创建：`ip link add kt0 type kerntun`。
- 属性：`ARPHRD_NONE`，`IFF_POINTOPOINT | IFF_NOARP`，**不带 `IFF_MULTICAST`**（避免 mDNS、LLMNR、MLD 往隧道里发），`lltx`，默认 MTU 1280。守护进程会对 kt 设备设 `disable_ipv6=1`，否则内核会给它自动配 IPv6 link-local，并往隧道里发路由请求。`needed_headroom` 为外层 IPv4 + UDP + 10 字节，`needed_tailroom` 为 16。
- 发送（`ndo_start_xmit`）：
  1. GSO 包先 `skb_gso_segment`（同 WireGuard）。
  2. 非 IPv4 包直接丢弃。取设备的发送会话；没有就回 ICMP 不可达并丢弃。这就是 fail-closed：不会回落到别的路径。
  3. 交给 UDP 或 TCP 承载。
- 接收：解密后的内层包按 IPv4 经 `gro_cells` 送入 kt 设备，非 IPv4 由 `ip_rcv` 拒绝。
- 源地址校验：服务端不在模块里做，用 nft 的 `fib` 规则（§6.1）。
- 卸载：`rtnl_link_unregister` 会删掉所有 kt 设备和会话。还有 TCP socket 在用 `kerntun` 拥塞控制时，`rmmod` 返回 EBUSY，这是正常的。

### 2.2 会话

确切的结构在 `kmod/kerntun.h`（`kt_session`、`kt_dev`）和 `kmod/uapi.h`（`kt_dir_keys`）里。要点：

- 会话持有用户态交来的 socket（file 引用直到会话释放）、两个方向的 `kt_key`（AES-GCM 密钥、IV、UDP 的头保护密钥和连接 ID）、`tx_seq` 以及 `rx_packets`/`rx_lost` 计数。
- 承载由 socket 类型决定，不单独传。
- UDP 会话：对端地址放在一个 `atomic64` 里，随通过认证的包更新；另有 dst 缓存、重放窗口和回包定时器。
- TCP 会话：strparser，以及已加密、按记录号排队的 `tx_queue` 和队首的部分写入偏移。
- 设备：会话链表（RCU）、当前发送会话 `tx`、`follow` 标志、`gro_cells`。

- **会话表**：一个设备可同时有多个会话。"先建后切"时，新旧会话并存，旧会话只收不发，直到用户态删除它。
- **follow**：只用于服务端。服务端设备在每个含数据的包解密成功时，把 `tx` 设为该会话（只有变化时才写）。客户端绝不 follow，否则先建后切时，旧会话收到的回包会把 `tx` 拉回旧会话。
- **共享 UDP socket**：服务端所有会话共用 443 端口的 UDP socket。
  - 第一次在某个 socket 上建会话时，用 `setup_udp_tunnel_sock` 挂上 `encap_rcv`，`sk_user_data` 指向一个小表（`local_cid → 会话`）。会话可能分属不同的 kt 设备。
  - 表变空时，照 ovpn 的 UDP detach 清掉 `encap_type`、`encap_rcv` 和 `sk_user_data`，再 `synchronize_rcu`。quic-go 还在用这个 socket，钩子不能残留，否则 `rmmod` 后下一个数据报就会跳进已释放的代码。
  - 每个会话都持有 socket 的 file 引用，所以表不空时 socket 不会关闭，不需要 `encap_destroy`。
- **释放**：删除会话、删除设备都在进程上下文里同步释放 socket 引用（`fput`）。服务端重启时靠这一点让出 443 端口（§6.1）。
- **唤醒发送队列**：`DEV_SET`、会话 `DEAD`、删除会话时都调用 `netif_wake_queue`。设备队列可能是被某个 TCP 会话的背压停住的（§2.4）；那个会话没了，就再也不会有 `sk_write_space` 来唤醒它。

### 2.3 UDP 承载（QUIC 1-RTT 短头）

**接收（`encap_rcv`，softirq）：**
1. 首字节最高位为 1（长头）、长度不足 9+16 字节、或者 DCID 不在本 socket 的表里 → `return 1`，交给同一 socket 上的 quic-go。
2. 去头保护：取 offset 9 起的 16 字节作 sample，`mask = AES-256(hp, sample)`；首字节低 5 位异或 `mask[0]`，4 字节包号异或 `mask[1..4]`。
3. 4 字节包号就是完整包号：发送在 2^27 就停止，RFC 9000 附录 A.3 的还原在这个范围内退化为恒等。早于窗口或已见过的包，丢弃。
4. 原地解密：nonce = `rx.iv ⊕ pn`，AAD = 去掉保护后的 9 字节头。tag 不对就静默丢弃（不交给用户态）。
5. tag 验证通过后才更新窗口和 `rx_largest`；包号跳跃时 `rx_lost += 跳过的数量`，迟到的包回补时 `rx_lost -= 1`。
6. 所有认证通过的包：`rx_packets` 加一；源地址变了就更新对端地址（NAT 重绑定）。
7. 明文首字节是 `0x30`（DATAGRAM，无长度）的，之后的全部内容就是内层 IP 包：送入内层；`follow` 设备切换 `tx`；回包定时器未启动就启动它（25 ms）。
8. 其他（被动回包是全 PADDING）：计数之后吞掉。被动回包不触发定时器，否则两端会互相回包、永不停止。

**发送：**
1. `pn = atomic64_fetch_inc(&tx_seq)`。达到 2^27 → 置 `LIMIT`，丢包；达到 2^26 → 置 `ROTATE`（只是告诉用户态该换连接了）。
2. 组包：`[0x43][remote_cid 4B][pn 4B][0x30][IP 包][tag 16B]`。
3. 加密：nonce = `tx.iv ⊕ pn`，AAD = 9 字节明文头。
4. 加头保护（同接收第 2 步）。
5. 发出：`udp_tunnel_xmit_skb` 或 `udp_tunnel6_xmit_skb`。路由在 `sock_net(sk)` 里查，用 socket 绑定的源地址，置 DF，外层 DSCP/ECN 置 0；每个会话缓存一个 dst。

**被动回包**：回包定时器（`timer_list`，softirq 上下文）到期时，如果本会话在上次收到数据之后没有发过任何包，就发一个载荷为 4 字节 PADDING 的包（QUIC 包长 29 字节），与真实 QUIC 的纯 ACK 包等长。
- 它让单向内层流的反方向也有小包，像真实 QUIC 一样。
- 对端"有发送却 5 秒无回包"的断流检测（§5）也靠它。
- 包里的内容在密文中，没人解析，所以不需要编码真正的 ACK 帧。

**GRO 不需要处理**：7.x 对挂了 `encap_rcv` 的 socket，会先把 GRO 合并的 skb 分段，再逐个交给 `encap_rcv`（`include/linux/udp.h` 的 `udp_unexpected_gso`）。

### 2.4 TCP 承载（TLS 1.3 记录）

照 ovpn `tcp.c` 的写法：

- **接管**（进程上下文，处理 `SESSION_NEW` 时）：
  1. `sockfd_lookup` 并持有 file 引用；`lock_sock`，确认是已建立的 TCP 连接。
  2. 设 `sk->sk_allocation = GFP_ATOMIC`、`sk->sk_use_task_frag = false`（同 `net/xfrm/espintcp.c:479-481`）。发送发生在 softirq 里，否则会借用被打断进程的 `task_frag`，或在原子上下文里睡眠。
  3. 设置 `sk_user_data`；替换 `sk_data_ready`、`sk_write_space`、`sk_state_change`，以及 proto 的 `release_cb`。
  4. 初始化 strparser：`parse_msg` 读 5 字节头，要求是 `17 03 03`，长度不超过 2^14+256，返回 `5 + len`。
  5. 接管时 socket 里可能已有排队的数据，要立刻驱动 strparser 处理一次。
- **接收**（`rcv_msg`）：
  1. nonce = `rx.iv ⊕ rx_seq++`，AAD = 5 字节头，解密。
  2. 去掉尾部的 0 字节，最后一个非 0 字节必须是 `0x17`，其余部分是一个内层 IP 包。
  3. 任何失败 → 会话 `DEAD`（`-EBADMSG`）。模块不主动关 socket：守护进程 `SESSION_DEL` 释放最后一个 file 引用时，socket 才关闭。TCP 有序，不需要重放窗口。
- **发送**：
  1. 组记录 `17 03 03 len | AEAD(IP 包 | 0x17) | tag`，nonce = `tx.iv ⊕ tx_seq++`，放到 `tx_queue` 末尾。用量上限同 UDP。
  2. 冲刷：socket 没被用户态占用时，在 `sk_lock.slock` 下用 `skb_send_sock_locked` 从队首开始写。
     - 部分写入时，记下 `tx_head_off`，下次从这里接着写（照 `espintcp.c:198-208`）。
     - 已分配记录号的记录一律不能丢，只有会话死掉时才清空队列，否则对端的 `rx_seq` 会错位。
  3. socket 被用户态占用时不写，由覆盖的 `release_cb` 冲刷。
- **流控**：
  - 用户态把 `TCP_NOTSENT_LOWAT` 设为 128 KB。未发出的数据达到这个值时，`tcp_sendmsg_locked` 不再接收新数据。所以满载时短写是常态。
  - 冲刷遇到短写或 `-EAGAIN` 时 `netif_stop_queue(kt)`。此时内核已经置了 `SOCK_NOSPACE`，之后会调 `sk_write_space`。模块不要自己去比较 notsent 的大小，那样不会置这一位，`sk_write_space` 也就永远不会来。
  - `sk_write_space` 时冲刷；队列写空后 `netif_wake_queue`。
  - 效果：积压回到 kt 上的 cake，由它做主动队列管理，而不是堆在 socket 缓冲里。
- **断开**：`sk_state_change` 发现连接不在已建立状态时，会话 `DEAD`（记录 `sk_err`）。`tx` 指针不清空，由发送路径检查会话状态：`DEAD` 会话上的发送回 ICMP 不可达，直到用户态装上新会话。这样避免与收包路径改写 `tx` 竞争。
- **保活与超时**：全用 socket 选项（§4.3），模块不写定时器。

### 2.5 加密

- 两个方向、两种承载都用 lib/crypto 的 AES-GCM：`aes_gcm_preparekey(key, 32, 16)`，然后原地 `aes_gcm_encrypt` / `aes_gcm_decrypt`。
  - 它可在任意上下文调用，不需要分配，也没有 request 和 scatterlist。
  - 本机 `CONFIG_CRYPTO_LIB_AES_GCM=y`，AES 和 GHASH 都有架构实现（`CONFIG_CRYPTO_LIB_AES_ARCH`、`CONFIG_CRYPTO_LIB_GF128HASH_ARCH`）。
  - 收发前先 `skb_linearize`；包不超过 1.3 KB，代价可以忽略。
  - 本机 `/proc/crypto` 显示，lib 版（`gcm-aes-lib`，优先级 110）是"架构 AES + 架构 GHASH"的组合，不是融合实现。融合的 VAES 实现（`generic-gcm-vaes-avx2`，优先级 600，同步）目前只能经 crypto API 使用。
  - M1 用 iperf3 实测：lib 版吞吐不到目标 R 的 2 倍时，改用 `crypto_alloc_aead("gcm(aes)", 0, CRYPTO_ALG_ASYNC)`。家宽速率下预计用不着。
- 头保护用 lib/crypto 的 `aes_prepareenckey` + `aes_encrypt`（7.x 的接口，可在任意上下文调用），每包一个块。
- nonce = `iv ⊕ (0⁴ ‖ seq_be64)`，每个方向的 seq 从 0 起、严格递增。
- 会话内不换钥。连接级的轮换见 §5。删除会话时 `memzero_explicit` 清掉密钥。

### 2.6 固定速率拥塞控制（cc.c）

```c
static void kt_cc_init(struct sock *sk)
{
	tcp_sk(sk)->snd_ssthresh = TCP_INFINITE_SSTHRESH;
	cmpxchg(&sk->sk_pacing_status, SK_PACING_NONE, SK_PACING_NEEDED);
}

static void kt_cc_update(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u64 rate = READ_ONCE(sk->sk_max_pacing_rate);     /* 字节/秒，用户态设为该方向配置速率的 1.05 倍 */
	u64 cwnd = div_u64(2 * rate * (tp->srtt_us >> 3), USEC_PER_SEC * tp->mss_cache);

	tcp_snd_cwnd_set(tp, clamp_t(u64, cwnd, 4, tp->snd_cwnd_clamp));
	WRITE_ONCE(sk->sk_pacing_rate, rate);
}

static void kt_cc_control(struct sock *sk, u32 ack, int flag, const struct rate_sample *rs)
{
	kt_cc_update(sk);
}

static u32 kt_cc_keep(struct sock *sk) { return tcp_snd_cwnd(tcp_sk(sk)); }  /* 丢包不降窗 */

static struct tcp_congestion_ops kt_cc = {
	.name = "kerntun", .owner = THIS_MODULE,
	.init = kt_cc_init, .cong_control = kt_cc_control,
	.ssthresh = kt_cc_keep, .undo_cwnd = kt_cc_keep,
};
```

- 签名按当前主线写（6.10 后 `cong_control` 有 `ack, flag` 参数）。
- 拿到首个 RTT 样本前，沿用内核的初始窗口。
- 不需要处理空闲重启：有 `cong_control` 时，内核根本不做空闲后的窗口重启（`include/net/tcp.h` 的 `tcp_slow_start_after_idle_check`）。

### 2.7 genetlink 接口

- **family** `kerntun`，版本 1，所有命令要求 `GENL_ADMIN_PERM`。
- **netnsok**：`ifindex` 在调用者的 ns 里解析，所以守护进程要在 kt 设备所在的 ns 里发命令。
- **没有组播事件**：用户态每秒 `DEV_GET` 一次。

| 命令 | 请求属性 | 回复 |
|---|---|---|
| `SESSION_NEW` | `IFINDEX` u32；`FD` u32（AF_INET 的已连接 TCP 或已绑定 UDP socket）；`TX`、`RX`（各一个 `struct kt_dir_keys`：key 32B、hp 32B、iv 12B、cid 4B，TX 的 cid 是对端的、RX 的是自己的）；`REMOTE`（`struct sockaddr_in`，UDP 对端，TCP 填零） | `SESSION_ID` u32 |
| `SESSION_DEL` | `IFINDEX`，`SESSION_ID` | — |
| `DEV_SET` | `IFINDEX`，`TX_SESSION` u32（0 表示 follow） | — |
| `DEV_GET` | `IFINDEX` | 每个会话一个嵌套 `SESSION`：`SESSION_ID`、`TX_PACKETS`、`RX_PACKETS`、`RX_LOST`、`STATE`，`DEAD` 时另有 `ERROR`（errno） |

`TX_PACKETS` 取 `min(tx_seq, 2^27)`，发送热路径上不再单独计数。

**fd 交接**：在调用者的进程上下文里 `sockfd_lookup`，模块持有 file 引用。之后用户态关掉自己的 fd 也不会关闭 socket：
- **TCP**：交接后用户态立即关闭 fd。关的是底层 `net.Conn`，不是 `tls.Conn`，否则会发出 close_notify。
- **UDP**：用户态继续持有，因为 quic-go 还在用这个 socket。

## 3. 线格式

**UDP**（RFC 9000 §17.3.1 的 1-RTT 包）：

```
byte 0     0b0100_0011：固定位 1，spin 0，保留位 00，key phase 0，包号长度 4（低 5 位受头保护）
1..4       DCID：内核连接 ID，4 字节，由会话密钥派生（§4.1）
5..8       包号（受头保护）
9..        AEAD 密文：帧序列，后跟 16 字节 tag
  数据包     0x30 | IP 包
  被动回包   0x00 0x00 0x00 0x00（PADDING），整包 29 字节
UDP 载荷最大 = 9 + 1 + 1280 + 16 = 1306 字节
```

**TCP**（RFC 8446 §5.2 的记录）：

```
0x17 | 0x03 0x03 | length(2) | AEAD(IP 包 | 0x17) | tag(16)
每条记录一个 IP 包；记录最大 = 5 + 1280 + 1 + 16 = 1302 字节
```

帧和记录本身都是合法的 QUIC/TLS 结构。模块从不输出任何密钥。

## 4. 握手、认证与交接（用户态）

### 4.1 共用部分

**配置：**
- 服务端：证书和私钥、静态站目录、客户端列表（名称、PSK、内层地址）。
  - 有域名就用域名证书，没有就用 Let's Encrypt 的 IP 证书（RESEARCH §4.3）；续期时复用同一把私钥。
  - `tls.Config.GetCertificate` 每次握手都从文件读证书：IP 证书约 6 天换一次，这样不用重启；握手很少，读文件的代价可以忽略。
- 客户端：服务器的字面 IP、可选的 `sni`（有域名时填域名，空则不发 SNI）、服务器公钥钉扎（SPKI SHA-256）、PSK、内层地址、模式。

**服务器认证只靠钉扎**：
- 客户端设 `InsecureSkipVerify: true`，在 `VerifyConnection` 里比对 SPKI 哈希（Go 在跳过链校验时仍会调用 `VerifyConnection`）。
- 这样不依赖任何 CA，证书过期或换 CA 都不影响连接。

**从 PSK 派生两把钥：**
```
auth_key = HKDF-Expand(PSK, "kerntun auth", 32)
kdf_key  = HKDF-Expand(PSK, "kerntun kdf", 32)
```
PSK 是 32 字节随机数，可以直接当 PRK 用。

**TLS 握手完成后：**
1. **只有客户端检查** `ConnectionState().CurveID == tls.X25519MLKEM768`，不满足就不发认证、直接断开。
   - 服务端不检查。key_share 受 TLS 1.3 的签名 transcript 保护，中间人改不了，所以服务端检查是多余的。
   - 服务端检查反而有害：不支持 ML-KEM 的普通访问者（旧 curl、多数扫描器）会在握手后被断开，一探便知。
2. 两端各自取 `ekm = ExportKeyingMaterial("EXPORTER-kerntun", nil, 32)`。

**认证：**
- 客户端发 `GET /`，带 `Cookie: sid=<base64url(HMAC-SHA256(auth_key, ekm)[:16])>`。
- 服务端对每个已配置的客户端逐一做常数时间比较，从而认出是哪个客户端。
- 不论认证成败，服务端都返回同一个静态首页。

**会话密钥：**
```
prk = HKDF-Extract(salt=kdf_key, ikm=ekm)
对 dir ∈ {c2s, s2c}：
  key = Expand(prk, dir+" key", 32)
  iv  = Expand(prk, dir+" iv",  12)
  hp  = Expand(prk, dir+" hp",  32)    仅 UDP
  cid = Expand(prk, dir+" cid", 4)     仅 UDP；c2s 方向的包用 c2s cid 作 DCID，即服务端的 local_cid
```

### 4.2 UDP：quic-go + http3

**服务端：**
1. 自己 `net.ListenUDP("<本机地址>:443")`，交给 `quic.Transport{Conn: udp}`，再用 `http3.Server` 在它上面服务（ALPN `h3`，不开 `EnableDatagrams`）。用 `ConnContext` 把 `*quic.Conn` 放进请求上下文。
   - 绑定具体地址而不是 `0.0.0.0`，这样内核发出的包和 quic-go 的包源地址必然相同；否则客户端家里的 NAT 会丢弃源地址不同的回包。
   - 云主机常见的 1:1 NAT 下，这里绑的是内网地址。
2. 处理函数认证成功时：
   1. 派生密钥；
   2. `SESSION_NEW`（该客户端的 kt 设备、443 socket 的 fd、`remote = conn.RemoteAddr()`、local/remote cid）；
   3. 照常返回首页。
3. 该 QUIC 连接关闭时 `SESSION_DEL`。

**客户端**（外层 socket 在 physical 中创建，见 §6.2）：
1. 创建 `net.ListenUDP` 和 `quic.Transport`，然后 `Dial(服务器 IP:443)`。TLS 配置：`ServerName = sni`（空则不发 SNI），ALPN `h3`，钉扎同 §4.1；quic 配置：`KeepAlivePeriod` 15 s。
2. 用 `http3.Transport.NewClientConn(conn)` 发出认证请求，读完响应。
3. 派生密钥，`SESSION_NEW`，`DEV_SET tx=新会话`。

之后这条 QUIC 连接继续由 quic-go 维护：保活、对端的 NEW_CONNECTION_ID，以及最后的 CONNECTION_CLOSE。内核的包用自己的 cid，两者在 `encap_rcv` 里按 DCID 分流。

### 4.3 TCP：crypto/tls + net/http

**交接前的 socket 选项（两端相同）：**
- `TCP_CONGESTION=kerntun`
- `SO_MAX_PACING_RATE` = 1.05R
- `SO_SNDBUFFORCE`、`SO_RCVBUFFORCE` = 2×R×300 ms

R 来自配置：客户端的 `up`/`down` 分别是本线的上行/下行速率，服务端的 `bandwidth` 是总出口速率；单位都是 Mbit/s。
- `TCP_NOTSENT_LOWAT=128K`
- `TCP_USER_TIMEOUT=15s`
- `SO_KEEPALIVE`，`TCP_KEEPIDLE=25`，`TCP_KEEPINTVL=5`，`TCP_KEEPCNT=3`

**服务端：**
1. `http.Server` 加 TLS（ALPN `h2,http/1.1`，给浏览器用），处理函数与 H3 共用。
2. 请求是 HTTP/1.1 且认证成功时：
   1. **先** `Hijack`：对没有请求体的请求，net/http 已经启动了后台的 1 字节读，Hijack 会中止它；
   2. 把首页响应（`http.Response.Write`，头部与普通请求得到的一致，带 `Content-Length`）写进劫持后的连接并 Flush；
   3. 用 `NetConn()` 取底层 TCP，设置 socket 选项，`SESSION_NEW`，然后关闭 Go 侧的 fd。
3. 客户端在收完响应之前不会发任何东西，Hijack 之后 Go 侧也没有任何读操作，所以服务端的 TLS 层不会读进数据面记录。

**客户端：**
1. 拨号后设置 socket 选项。
2. `tls.Client(tcp, ...)`：`ServerName = sni`，ALPN 只报 `http/1.1`，钉扎同 §4.1。
3. 握手，检查 `CurveID`，发出认证请求。
4. 按 `Content-Length` 读完响应后立即停止读取。
5. 派生密钥，`SESSION_NEW`，关闭 Go 侧的 fd，`DEV_SET`。

客户端读响应时，线上还没有任何数据面字节：服务端是 follow，收到客户端的第一条数据面记录之前不会发（§4.4 第 4 条）。所以不需要限制 Go 的预读。

### 4.4 交接不变式

1. Go 的 TLS 层不得读入数据面记录。
   - 服务端：靠"先 Hijack 再写响应"，加上客户端在收到响应前不发送。
   - 客户端：靠第 4 条，它读响应时线上还没有数据面字节。
2. **TCP**：交接后 Go 不再写这个 socket。**UDP**：交接后 Go 只发 quic-go 自己的包，它们用另一组 cid。
3. 安装顺序：
   - **UDP**：服务端先装会话再回响应；客户端读完响应后再装会话。
   - **TCP**：服务端写完响应后再装会话，内核接管写入之前 Go 不能还有待写的数据。
4. 服务端设备是 follow：只在某条承载上收到客户端的数据之后，才在这条承载上发数据，所以不存在"对端还没装好就收到数据"的窗口。

## 5. 会话生命周期与承载切换（客户端守护进程）

- **启动**：先连 UDP；3 秒内没完成握手和认证，就连 TCP。
- **每秒一次**：`DEV_GET`，然后按下表处理。

| 条件 | 动作 |
|---|---|
| 会话年龄超过随机 25–35 分钟；或 `STATE=ROTATE`；或 `RX_PACKETS + RX_LOST ≥ 2^26`（服务端的下行包号接近上限，而服务端守护进程不处理 ROTATE） | 在同一承载上建新连接；`DEV_SET tx=新`；10 秒后 `SESSION_DEL` 旧会话，关闭旧连接 |
| 当前是 UDP，且最近 5 秒内：`rx_lost / (rx_packets + rx_lost) > 10%`（期望包数 ≥ 200），或者 `tx_packets` 在涨而 `rx_packets` 不涨 | 连 TCP，`DEV_SET tx=tcp`，关闭 UDP；安排 1 分钟后回试 UDP |
| 回试时间到 | 建 UDP，`DEV_SET tx=udp`，按同样的规则观察 10 秒：达标就关闭 TCP；不达标就切回 TCP、关闭 UDP，回试间隔翻倍（最多 30 分钟） |
| 当前会话 `DEAD` 或 `LIMIT` | 立即在当前承载上重连；失败就换另一种承载 |
| 两种都连不上 | 每 5 秒交替重试；这期间 kt0 一直回 ICMP 不可达（fail-closed） |

阈值（5 秒、10%、200 包、回试间隔）是初值，到你的线路上实测后再调。

实现上只有一个原语 `promote`：把新会话设为发送会话，旧会话保留 10 秒再删。轮换、UDP→TCP 切换、UDP 回试（UDP 为当前、TCP 为保留）及其失败回退，都是它。每秒一次的 `DEV_GET` 顺带删掉既不是当前也不是保留的会话（上一个进程的残留）。

**重启：**
- 启动步骤全部幂等：
  - kt0、veth 已存在就沿用；地址用 `ip addr replace`；
  - 每份 nft 脚本先 `add table inet kerntun`、`delete table inet kerntun`，再定义新表，三步在同一个事务里原子替换（Debian 12 的 nftables 1.0.6 没有 `destroy`）；
  - 直连路由先 `ip route flush proto 98` 再装。
- 旧进程死后，它的 quic-go 不再保活，服务端约 30 秒后会因空闲超时删除对应会话。新进程在这之前就能建好新会话，并 `DEV_SET`，再把 `DEV_GET` 里列出的其他会话全部删掉。
- 所以客户端重启（包括每周更新名单那一次）只会让隧道停顿几秒，不会断开。

服务端：每次认证成功就 `SESSION_NEW`，连接关闭或会话 `DEAD` 就 `SESSION_DEL`；设备创建时设为 follow。

## 6. 路由与网络命名空间

### 6.1 服务端

**启动时先删除所有 kt-* 设备，再 bind 443。** 上一个进程留下的会话还持有 443 的 UDP socket；删除设备会在进程上下文里同步释放这些引用，否则新进程 bind 会得到 EADDRINUSE。删掉的会话会让客户端重连，服务端重启很少见，可以接受。

然后对每个客户端（设备名取地址最后一段，例如 `10.99.0.2` → `kt-2`）：
```
ip link add kt-2 type kerntun
ip addr add 10.99.0.1/32 peer 10.99.0.2/32 dev kt-2
ip link set kt-2 mtu 1280 up
sysctl -w net.ipv4.ip_forward=1
```
服务端的 `bandwidth` 在 WAN 上挂一个总出口 cake；每次客户端认证时，再按它的 `down` 在对应 kt 设备上挂 cake，取两者较小值。

`nft -f`（先用 add/delete 删旧表，再定义新表，同一个事务里原子替换）：
```
add table inet kerntun
delete table inet kerntun
table inet kerntun {
  chain input { type filter hook input priority 0;
    iifname "kt-*" ip daddr 10.99.0.1 meta l4proto { udp, tcp } th dport 53 accept   # unbound，§7
    iifname "kt-*" drop
  }
  chain forward { type filter hook forward priority 0;
    iifname "kt-*" fib saddr . iif oif missing drop        # 严格源地址校验：只认该设备 peer 的内层地址
    iifname "kt-*" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
                              172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } drop
    iifname "kt-*" oifname "<wan>" accept
    oifname "kt-*" ct state established,related accept
    iifname "kt-*" drop
  }
  chain postrouting { type nat hook postrouting priority srcnat;
    iifname "kt-*" oifname "<wan>" masquerade
  }
}
```

### 6.2 客户端：physical netns（`kerntun-up`）

整个布局由 `kerntun-up`（仓库里的 `up.sh`）在运行时建立，全部写在 `/run`。`kerntun-up.service` 统一拥有布局、NetworkManager 和客户端的生命周期；未 enable 时，`down` 或重启都回到原来的网络。`systemctl enable kerntun-up` 后开机自动执行同样的启动和自检，但服务启动前、启动失败回滚后仍是普通直连，不是从开机第一包起 fail-closed。

`kerntun-up` 命令只是这个持久单元的 CLI 前端；单元用 `--service` 直接执行脚本主体。手工启动时的一次性 `KEEP` 经 `/run/kerntun-up.env` 传入，D-Bus 和开机启动不继承。启动或停止留下残缺状态时，以 `/run/kerntun-routes` 和客户端实际状态判断，重试会完成回滚，不会只凭 netns 存在就报“已启动”。

**`sudo kerntun-up` 的服务执行路径依次：**
1. 找出所有有物理设备的网卡（有线和 Wi-Fi），记下它们上面不归 NM 管的路由（`/run/kerntun-routes`）：离开 init 时内核会删掉它们，`down` 时恢复。
2. `modprobe kerntun`，`ip netns add physical`。
3. 在 `/run/systemd/system` 给 NetworkManager 和 wpa_supplicant 写 drop-in：`NetworkNamespacePath=/run/netns/physical`；NM 另加 `ReadOnlyPaths=/sys`，让它进入不用 udev 的模式（V0 验证）。
4. 在 `/run/NetworkManager/conf.d` 写 NM 配置：
```
[main]
dns=default                 # 不把 physical 的 DNS 推给 init 的 resolved
rc-manager=unmanaged        # /etc/resolv.conf 两个 ns 共用
systemd-resolved=false
hostname-mode=none

[connection]
ipv4.dhcp-send-hostname=0   # 三态属性，全局默认只认数字，写 false 不生效
ipv6.dhcp-send-hostname=0

[keyfile]
unmanaged-devices=interface-name:kv1   # 否则 NM 把 kv1 当有线网卡接管，冲掉 10.98.0.1

[connectivity]
enabled=false
```
   `dns=default` 不能省：本机 `/etc/resolv.conf` 指向 resolved 的 stub，NM 会自动选 `dns=systemd-resolved`，按 ifindex 把 ISP 的 DNS 推给 init 里的 resolved；现在只是碰巧 init 里没有同号的接口才失败。
5. 停掉 NM 和 wpa_supplicant，把有线网卡直接移入 physical，把 Wi-Fi 的整个 phy 移入 physical，再启动 NM，它和 wpa_supplicant 都跑在 physical 里。运行中新插入的网卡由 `/run/udev/rules.d/90-kerntun.rules` 自动移入。
6. physical 里 ping 通配置的 `cn_dns` 后，通过持久单元 `kerntun-client` 启动 `kerntun client /etc/kerntun/client.toml`；它只在失败时自动重启，不随开机独立 enable。
7. 自检：国内站直连、国外站走隧道；设置了 `KEEP=主机:端口` 时再检查它可达。任一步失败都执行 `down`。

脚本在 systemd 服务进程里执行，网络切换让终端或 SSH 掉线也不会中断它。单元不声明对 NetworkManager 的 Wants/After：ExecStop 最后要启动 NM，声明依赖会让两个 systemd job 互相等待。启停超时分别放宽到 120 和 90 秒，覆盖脚本自身的等待。有线网卡和 Wi-Fi 都处理；没有物理网卡时启动会失败并回滚。

**全局模式另需的一次性系统设置（手动）：**
- 删掉 `/etc/chrony.conf` 的 `sourcedir /run/chrony-dhcp`。
- GeoClue 关闭 `[wifi]`。
- 清理现有的 `wg0` 和 Tailscale；它们留着也只会经隧道出去，但 `wg0` 的 `~.` 会和 kt0 一起收到查询。
- `resolved.conf`：去掉现在的全局 `DNS=127.0.0.1`，并停掉它背后那个本地 DNS 服务；设置 `LLMNR=no`、`MulticastDNS=no`。

**守护进程**（`kerntun-client`，跑在 init ns）：
1. 打开 `/run/netns/physical`。
2. 建 kt0：
   - 已存在就沿用（重启后内核里的会话还在）；
   - `ip addr replace 10.99.0.<n> peer 10.99.0.1 dev kt0`，MTU 1280；
   - `ip route replace default dev kt0`；
   - `tc qdisc replace … cake bandwidth <up>mbit overhead 54`。
3. 不给 IPv6 地址和路由。
4. 外层 socket 用下面这个函数在 physical 中创建。它用一个锁定线程、用完即弃的 goroutine：goroutine 结束时 Go 运行时会销毁这个线程，被切换过 ns 的线程不会留下来。

```go
func inPhysical(f func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // 不解锁：goroutine 结束时线程随之销毁
		if err := unix.Setns(physicalFd, unix.CLONE_NEWNET); err != nil {
			errc <- err
			return
		}
		errc <- f() // 在这里 net.ListenUDP / Dialer.Dial
	}()
	return <-errc
}
```

**LAN 访问有两种方式：**
- 标准私网段（10/8、172.16/12、192.168/16）始终直连（§6.3）。
- 逃生口 `sudo ip netns exec physical <命令>`：单次进入 physical，例如要看到 ARP/MAC 的 `nmap -sn 192.168.2.0/24`。里面解析域名仍走 init 的 resolved（经隧道），所以强制门户要用 IP 打开。

### 6.3 客户端：直连旁路（两种模式都有）

两种模式都在 physical 布局上加一对 veth：`kv0` 在 init（10.98.0.2/30），`kv1` 在 physical（10.98.0.1/30）。

**直连前缀** = 标准私网段 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16；智能模式下再加上 CN 前缀。

**init 里：**
```
ip route flush proto 98                                      # 只清掉自己装的直连路由（前缀会增删）
ip route add <直连前缀> via 10.98.0.1 dev kv0 proto 98         # 装进 main 表，用 ip -batch 一次装入
```

**直连路由必须放在 main 表**，靠最长前缀匹配，不能放进单独的表再用 `ip rule` 先查：
- main 表里更具体的路由会自动优先：隧道的 peer 路由（10.99.0.1/32，即 VPS 上的 DNS）、podman/docker/libvirt 网桥（10.88/16、172.17/16、192.168.122/24）。
- 不在任何直连前缀里的流量落到 `default dev kt0`。
- 如果改用单独的表并优先查，10/8 会抢走隧道 DNS 和本机网桥的流量。

**physical 里**（`ip netns exec physical nft -f`，并开启 `net.ipv4.ip_forward=1`）：
```
add table inet kerntun
delete table inet kerntun
table inet kerntun {
  set direct4 { type ipv4_addr; flags interval; elements = { <直连前缀> } }
  chain input { type filter hook input priority 0;
    iifname "kv1" drop
  }
  chain forward { type filter hook forward priority 0; policy drop;
    iifname "kv1" ip saddr 10.98.0.2 ip daddr @direct4 accept
    oifname "kv1" ct state established,related accept
  }
  chain postrouting { type nat hook postrouting priority srcnat;
    iifname "kv1" masquerade
  }
}
```

- **数据来源**：路由和 nft 集合用同一份直连前缀生成：私网段是固定的三条；CN 前缀取自 china-operator-ip 的 `china.txt`。首版只用 v4，因为 init 里没有 v6。
- **唯一执法点**：physical 的 forward 链。init 里用 raw socket 或 `SO_BINDTODEVICE` 发到 kv0 的非直连包，一律在这里被丢弃。
- **为什么私网段写死**：直连的是固定的 RFC 1918 三段，不取自 DHCP，所以恶意网络无法把公网网段宣称为"本地"（TunnelCrack LocalNet）。
- **残余风险**：在任何网络上，发往私网段的流量都会到达当前所在的局域网（RESEARCH §6.4）。
- **局域网访问的限制**：多播发现（mDNS、SSDP）不可用；局域网主机名不解析，用 IP 或 `/etc/hosts`。
- **隧道断开时**：直连前缀照常直连，其余回 ICMP 不可达。

## 7. DNS

客户端不集成 DoH/DoT。理由见 RESEARCH §5：家宽到 VPS 这一段由隧道加密，VPS 到公共解析器这一段由 unbound 用 DoT 加密。

**服务端**（unbound，约 10 行配置，客户端的全部查询都到这里）：
```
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
```
`#名字` 必须写，否则 unbound 不校验证书名。

**全局模式**：守护进程建好 kt0 后执行以下命令，客户端没有其他 DNS 代码：
```
resolvectl dns kt0 10.99.0.1
resolvectl domain kt0 '~.'
resolvectl llmnr kt0 no
resolvectl mdns kt0 no
```
- init 里只有 kt0 能出网，ISP 下发的 DNS、搜索域、LLMNR、`.local` 查询在结构上都没有出口。
- 这几项是运行时设置，kt0 不删就一直有效，守护进程死掉也不影响。
- 隧道断开时查询只会超时（`FallbackDNS=` 为空）。

**智能模式**：`dns.go`，约 150 行。
- **监听**：在 kt0 自己的地址 `10.99.0.2:53` 上同时监听 UDP 和 TCP。不用 127.x，因为 resolved 不缓存来自 127/8 的回答。设置 `resolvectl dns kt0 10.99.0.2`。
- **分流**：用 `golang.org/x/net/dns/dnsmessage` 只解析问题段的名字，按标签从长到短查名单 map（最多约 5 次）：
  - 命中 → 转发到配置的 `cn_dns:53`（默认 `223.5.5.5`）。它在 CN 前缀里，经直连路由 → kv0 直连。
  - 未命中（全部境外域名，以及名单没收录的域名）→ 转发到配置的 `dns:53`（默认 `10.99.0.1`），经隧道到 VPS 上的 unbound，再由它用 DoT 发出。境外域名从不以明文离开本机，也从不经过国内解析器。
- **转发**：原样转发字节，保留 ID、EDNS 和 TC 位；TCP 查询用 TCP 转发；上游出错就回 SERVFAIL（把查询的 QR 置位、RCODE 设为 2 原样返回）；不缓存，不交叉回退。
- **名单**：felixonmars 的 `accelerated-domains.china.conf`，从 `server=/域名/…` 行里取出域名。
- **切换模式时**：D-Bus 的 `SetMode` 原子更新 TOML 后只重启 `kerntun-client`，不拆 physical、不动 NetworkManager，也不主动换隧道会话。`setupClient` 重建直连路由/nft 和 DNS 地址，并执行 `resolvectl flush-caches`。进程重启会中断几秒，不是无感切换；停止时调用只改配置。

**数据更新**（只有智能模式需要）：
- 文件：`accelerated-domains.china.conf`（域名）和 china-operator-ip 的 `china.txt`（v4 前缀），放在 `/var/lib/kerntun/`。
- 更新方式：重跑 `install.sh`。它让 VPS 下载这两个文件再经 SSH 取回（隧道建立前家宽常常连不上 GitHub），然后 `sudo kerntun-up down && sudo kerntun-up` 生效。
- 守护进程启动时读入这两个文件，生成直连路由、physical 里的 nft 集合和名单 map。文件缺失或损坏就直接报错退出。

### 7.1 桌面控制

`kerntun control /etc/kerntun/client.toml` 是按需 D-Bus 激活的 root 控制服务，总线名和接口均为 `io.github.nex_s.kerntun`，对象路径 `/io/github/nex_s/kerntun`：
- `SetEnabled(bool)` 立即返回，后台串行执行 `kerntun-up.service` 的 start/stop；长任务不因调用方退出而取消。
- `SetMode(string)` 只接受 smart/global，原子替换配置中的 mode 行并保留 0600 权限；运行中只重启客户端。
- 只读属性 `State`、`Mode`、`LastError`。状态为 off/starting/on/stopping/error：systemd 每次对 `kerntun-up.service` 或 `kerntun-client.service` 发出 `PropertiesChanged`，就按两个单元的 ActiveState 校准一次（同一突发合并为一次），因此 CLI、开机启动和 D-Bus 看到同一状态，平时没有轮询，也没有周期性进程。on 只在启动自检完成且客户端 active 时出现。总线连接断开时进程退出，由 systemd 重启后重新持有名称。
- 修改操作都用 polkit 的 `system-bus-name` subject 做 `CheckAuthorization`，action 为 `io.github.nex_s.kerntun.control`；活动本地用户允许，any/inactive 拒绝。D-Bus policy 只允许 root 拥有名称，不暴露 PSK、pin 或任意命令执行。

`extension/` 是 GNOME Shell 50 的 Quick Settings 扩展 `kerntun@nex-s.github.io`：顶栏常驻的盾形图标、一个 Kerntun 开关、智能/全局两个菜单项和状态副标题。它用异步 Gio.DBusProxy 订阅属性，不执行 systemctl、不读日志、不修改配置；没有偏好设置、统计或 NetworkManager 插件。

图标用 `Gio.FileIcon` 加载扩展内 `icons/` 下带 `-symbolic` 后缀的 SVG，同一个盾形按状态变化：智能是空心、全局是实心、关闭和过渡中把空心盾调暗（opacity 110）、错误保持原亮度。Shell 加载 symbolic SVG 时会给所有 `path` 强制 `fill: 前景色 !important`，所以空心必须写成 `fill-rule="evenodd"` 的环形路径；用 `stroke` 画的线框会被填成实心。

## 8. 用户态程序

```
main.go       kerntun client|server|control CONFIG
config.go     TOML 配置、地址与速率定义
handshake.go  PSK/HKDF 派生、认证 cookie、钉扎与客户端的 CurveID 检查
kernel.go     genetlink：SESSION_NEW / SESSION_DEL / DEV_SET / DEV_GET；TCP 交接前的 socket 选项
server.go     443 上的 H3 与 HTTPS 监听、处理函数（认证 → 会话）、静态站、证书热加载、死会话清理；
              80 端口只提供 site 目录下的 /.well-known/acme-challenge/，其余 301 到 https（普通网站也这样）
client.go     连接、交接、每秒循环（§5）
net.go        kt 设备、cake、路由、veth 直连旁路、physical 与服务端的 nft、resolvectl、inPhysical
dns.go        智能模式的按名单转发器（§7）
control.go    系统 D-Bus、polkit、模式持久化和 systemd 状态同步（§7.1）
up.sh         客户端启停，装为 kerntun-up（§6.2）
systemd/      kerntun-up、kerntun-client、kerntun-control 单元
dbus/         D-Bus 激活与访问策略；polkit/ 是授权 action
extension/    GNOME Shell Quick Settings 扩展（§7.1）
deploy.sh     服务端一键部署（§9）
install.sh    客户端注册与一键安装（§9）
test/vm.sh    在 virtme-ng 启动的一次性 VM 里以 root 运行脚本
test/e2e.sh   单个 VM 里的完整拓扑端到端测试（§10）
```

**依赖：**
- 保留：quic-go（含 http3）、BurntSushi/toml、golang.org/x/sys。
- 新增：godbus/dbus/v5（D-Bus 与 polkit）；mdlayher/genetlink、golang.org/x/net/dns/dnsmessage（x/net 已经是 quic-go 的间接依赖）。
- 其余用标准库：`crypto/hkdf`、`crypto/hmac`、`crypto/tls`、`net/http`。
- 网络设置继续 exec `ip`、`tc`、`nft`：nft 用整表脚本 `nft -f -` 原子替换，规则一眼可读。

**客户端配置示例：**
```toml
mode = "global"                 # global | smart
server = "203.0.113.10"         # 字面 IP，不走 DNS
sni = ""                        # 有域名时填域名；空 = 按 IP 访问，不发 SNI
pin = "base64(SHA-256(SPKI))"   # 服务器认证只看它
psk = "base64(32 字节)"
address = "10.99.0.2"
down = 300                      # 本线下行 Mbit/s，服务端按它整形
up = 30                         # 本线上行 Mbit/s，客户端按它整形
cn_dns = "223.5.5.5"           # 智能模式名单内域名的国内 DNS，直连
dns = "10.99.0.1"               # 其他域名经隧道查询的 DNS
```

**服务端配置示例：**
```toml
cert = "/etc/kerntun/fullchain.pem"   # 有域名用域名证书，没有用 IP 证书
key = "/etc/kerntun/privkey.pem"
site = "/srv/www"
wan = "eth0"
bandwidth = 100                 # 服务端总出口 Mbit/s

# 每个客户端一个文件：/etc/kerntun/clients/10.99.0.2.toml
# name = "laptop"
# psk = "base64(32 字节)"
```

## 9. 构建与部署

- **模块**：`make -C /lib/modules/$(uname -r)/build M=$PWD/kmod`；装 DKMS（`dkms.conf` 5 行），内核更新后自动重编。服务端单元启动前自动 `modprobe kerntun`，停止时卸载模块。保留上一个可启动内核。
- **用户态**：`CGO_ENABLED=0 go build`，单静态二进制。
- **服务端一键部署**：`./deploy.sh root@VPS_IP [-p 端口] 服务端带宽`，带宽单位 Mbit/s，例如 `./deploy.sh root@203.0.113.10 -p2222 100`。SSH 认证交给本机 ssh（密钥或它自己的密码提示），不把密码放进脚本或命令行。
  - **前提**：VPS 是 Ubuntu/Debian；UDP/TCP 443 和 TCP 80 空闲，且云防火墙放行。
  - **内核低于 7.3 时**：核对 Zabbly 签名密钥指纹后装 `linux-zabbly`，用 `grub-reboot` 只启动一次新内核，确认正常后恢复 `GRUB_DEFAULT=0`。
  - **安装内容**：DKMS 模块、unbound（DoT 转发）、snap 版 certbot、诱饵站点 `/srv/www`、`/etc/kerntun/server.toml` 和 `kerntun.service`。证书和 `clients/` 中已注册的设备在重跑时保留。
- **客户端一键安装**：在每台 Fedora 客户端运行 `./install.sh root@VPS_IP [-p 端口] 下行/上行 [内网地址] [名字]`，例如 `./install.sh root@203.0.113.10 -p2222 300/30`。只给 `100` 表示上下行都为 100。
  - 不给地址时自动分配下一个空闲的 `10.99.0.x`；不给名字时用本机 hostname。服务端以 `clients/<地址>.toml` 注册 PSK，重跑同一台不会换地址或 PSK。
  - 安装 DKMS 模块、服务端编译好的 `/usr/local/bin/kerntun`、`/usr/local/sbin/kerntun-up`、持久 systemd 单元、D-Bus/polkit 资源、两份名单和 `/etc/kerntun/client.toml`。`mode`、`cn_dns`、`dns` 和已有 enablement 在重跑时保留。
  - 同时以当前用户安装 GNOME 扩展，不用 sudo，不改 enabled-extensions；首次安装若 Shell 尚未扫描到它，需要重新登录。不要替换或重启正在使用的 Shell。
  - 安装后启动：`sudo kerntun-up`；停止：`sudo kerntun-up down`。开机自启：`sudo systemctl enable kerntun-up`；取消用 `disable`。模式和启停也可由 Quick Settings 操作。
- **多设备**：每台设备独立运行 `install.sh`，使用独立地址和 PSK；服务端为每台设备建立 `kt-<地址最后一段>`。服务端 `bandwidth` 是 WAN 总出口上限，客户端 `down` 是单设备下行上限，`up` 是该设备上行上限。
- **VPN 开着时重跑**：服务器地址始终直连，SSH 不经隧道；客户端随后自动重连。
- **有域名时**：把服务端证书路径换成域名证书，客户端 `sni` 填域名；客户端仍只认钉住的公钥。
- **V0 结论**：2026-11-20 在本机实测，NetworkManager 在 physical 里 4 秒内重连 Wi-Fi，通过。有线网卡使用同一套移动和回滚路径，热插拔由运行时 udev 规则处理。

## 10. 实施顺序与验收

每一步都在前一步通过之后再做。本机测试一律在 virtme-ng 启动的一次性 VM 里进行（`test/vm.sh`），不动宿主网络。`test/e2e.sh` 在一个 VM 里搭出客户端、physical、ISP、局域网、VPS 的完整拓扑，覆盖下表 M1–M5 的核心检查，以及 V2、V8 和 DNS 分流。M6（VPS 实测）和 V0、V3–V7（真机与真实网络）仍要手工做。

| 步骤 | 内容 | 验收 |
|---|---|---|
| M1 | 模块：设备 + UDP 承载 + genetlink。用一个临时测试命令装固定密钥（交付前删掉） | 两个 netns 之间 ping、iperf3 双向；`nmap -sS -sU -O` 穿过隧道，结果与直连一致；tcpdump 看到的是 1306 字节以内的 QUIC 短头包；iperf3 吞吐说明 lib AES-GCM 走了架构加速；删光会话后 `rmmod` 干净，同一 UDP socket 上 quic-go 照常收包 |
| M2 | TCP 承载 + `kerntun` 拥塞控制 | 同 M1；netem 加 2% 丢包时，外层速率保持在 R 附近，不坍塌 |
| M3 | 握手、认证、交接（UDP 和 TCP），本地用测试证书 | 正确 cookie 建会话；错误或缺失 cookie 得到普通首页；`curl --http3` 和普通 curl 都看到静态站；交接前后不丢第一个包 |
| M4 | 切换与轮换 | 在 veth 上丢弃全部 UDP：5 秒内转到 TCP；恢复后回试成功；轮换时持续 ping 不丢包 |
| M5 | cake 与 R | iperf3 稳定在 R；满载时隧道内 ping 的延迟增量是十几毫秒级，不是数百毫秒 |
| M6 | VPS 部署 | 家宽实测：吞吐、空载和满载延迟、UDP 被限时的切换 |
| M7 | 全局模式 | 先做 **V0**，再做 V1–V7（见下文） |
| M8 | 智能模式与 DNS | V8 + §7 的 DNS 验收 |

**全局与智能模式的验收（来自泄漏专题）：**

- **V0（否决实验，最先做）**：NM 和 wpa_supplicant 跑在 physical 里时，检查以下各项：
  - Wi-Fi（含 WPA3）连接正常；
  - GNOME 的 Wi-Fi 菜单可用；
  - 休眠恢复、热插拔正常；
  - `nmcli dev` 里没有 not-init 状态的设备。

  失败就退回 nft 防火墙方案（RESEARCH §6.2），并写明它的残余风险。回滚就是 `kerntun-up down`。
- **V1 拓扑**：init 里 `ip -br link`、`ip route`、`ip -6 route` 中没有任何物理设备；physical 里能看到全部物理口。
- **V2 零泄漏**：在 AP 侧（或者 `ip netns exec physical tcpdump`）抓包。去掉外层五元组、ARP、DHCP、ICMPv6 RS/RA/NS/NA/MLD、EAPOL 之后，计数必须为 0。抓包期间同时进行：
  - 浏览网页、`dig @8.8.8.8`、`curl -4`、`curl -6`；
  - WebRTC 测试页（授予摄像头权限）；
  - 容器和 VM 里的 curl；
  - `nmap -sS -sU`；
  - scapy 的 `send()` 和 `sendp(iface=物理口)`，后者应报 ENODEV；
  - `chronyc makestep`。
- **V3 故障**：以下每一项期间都重跑 V2：
  - `kill -9` 守护进程；
  - `ip link del kt0`；
  - `rmmod kerntun`；
  - 停掉 NM 后 `ip netns del physical`；
  - 休眠恢复；
  - 切换 SSID；
  - 插拔 USB 网卡。
- **V4 敌意 LAN**（自建 AP + dnsmasq）：
  - 攻击手段：下发 option 121 的 `0.0.0.0/1` 和 `128.0.0.0/1`；把一个公网 /8 当子网分配；下发恶意 DNS 和 NTP；发伪造 RA。
  - 预期：init 的路由、`resolvectl`、`chronyc sources` 都不变，V2 仍为 0。
  - 另外，从 LAN 发目的地址为隧道地址的 SYN/ACK，本机不得有任何回应。
- **V5 冷启动**：从开机到隧道建立，AP 侧只看到链路维护流量和外层流，没有连通性检查的 HTTP 请求，DHCP 请求里没有主机名（option 12/81）。
- **V6 身份**：init 里看不到物理 MAC、LAN IP 和 GUA；WebRTC 的 host 候选只有私有地址，srflx 是 VPS；GeoClue 不发请求。
- **V7 nmap**：对自有目标做三点抓包（客户端 kt0、服务端、目标）；LAN 扫描只能经过 physical。
- **V8 智能模式**：
  - CN 目的地从物理口经 NAT 出去，非 CN 的计数为 0；
  - 隧道断开时 CN 仍通、非 CN 断开；
  - 两种模式下：局域网私网段可直达；podman/libvirt 网桥和隧道 DNS（10.99.0.1）仍走各自的路由；init 里 `ip addr` 看不到真实的 LAN IP；
  - 从 LAN 发往 kv0 地址的包没有回应。
- **DNS**：
  - 全局模式下，物理口上没有任何 53 或 853 端口的流量；`resolvectl query google.com docker.com` 得到正确地址（与在 VPS 上直接查询的结果比对）。
  - 智能模式下，物理口上只出现发往 223.5.5.5、且查询名在名单内的查询；`baidu.com` 解析到国内 CDN 节点；`google.com` 不经过 223.5.5.5。
  - 隧道断开时：全局模式查询超时；智能模式下名单内的域名照常解析。
