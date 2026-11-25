// SPDX-License-Identifier: GPL-2.0
#include <crypto/aes.h>
#include <linux/unaligned.h>
#include <net/udp.h>
#include <net/udp_tunnel.h>

#include "kerntun.h"

#define KT_ENCAP_TYPE	0x4b	/* any value the kernel does not use; non-zero enables encap_rcv */
#define KT_SHORT_HDR	0x43	/* QUIC 1-RTT: fixed bit, 4-byte packet number */
#define KT_HDR_LEN	9	/* first byte, DCID, packet number */
#define KT_DATAGRAM	0x30
#define KT_ACK_DELAY	msecs_to_jiffies(25)
#define KT_KA_CHECK	msecs_to_jiffies(5000)	/* liveness timer period */
#define KT_KA_MIN	msecs_to_jiffies(15000)	/* heartbeat after 15-20s of tx idleness */
#define KT_KA_JIT	msecs_to_jiffies(5000)
#define KT_LIVENESS	msecs_to_jiffies(90000)	/* no authenticated rx for this long: dead */

/* RFC 9001 5.4: header protection, sample = the first 16 bytes after the packet number */
static void kt_hp(const struct kt_key *k, u8 *hdr)
{
	u8 mask[16];
	int i;

	aes_encrypt(&k->hp, mask, hdr + KT_HDR_LEN);
	hdr[0] ^= mask[0] & 0x1f;
	for (i = 0; i < 4; i++)
		hdr[5 + i] ^= mask[1 + i];
}

/* Packet numbers are sent as 4 bytes and stay below 2^27, so there is nothing to reconstruct. */
static bool kt_replay_accept(struct kt_session *s, u32 pn)
{
	bool ok = true;
	u64 i;

	spin_lock(&s->rx_lock);
	if (pn < s->rx_next) {
		ok = s->rx_next - pn <= KT_WINDOW && !__test_and_set_bit(pn % KT_WINDOW, s->rx_window);
		if (ok)
			atomic64_dec(&s->rx_lost);
	} else {
		atomic64_add(pn - s->rx_next, &s->rx_lost);
		for (i = s->rx_next; i < pn && i < s->rx_next + KT_WINDOW; i++)
			__clear_bit(i % KT_WINDOW, s->rx_window);
		__set_bit(pn % KT_WINDOW, s->rx_window);
		s->rx_next = (u64)pn + 1;
	}
	spin_unlock(&s->rx_lock);
	return ok;
}

/* encap_rcv, softirq. Returns 1 for everything that is not ours: it goes to the socket's reader. */
static int kt_udp_rcv(struct sock *sk, struct sk_buff *skb)
{
	struct list_head *socks = rcu_dereference_sk_user_data(sk);
	struct kt_session *s;
	u64 remote;
	u8 *hdr;
	u32 pn;

	if (!socks || skb->len < sizeof(struct udphdr) + KT_HDR_LEN + 1 + KT_TAG ||
	    !pskb_may_pull(skb, sizeof(struct udphdr) + 5))
		return 1;
	hdr = skb->data + sizeof(struct udphdr);
	if (hdr[0] & 0x80)
		return 1;
	list_for_each_entry_rcu(s, socks, sock_node)
		if (!memcmp(s->rx.cid, hdr + 1, 4))
			break;
	if (list_entry_is_head(s, socks, sock_node))
		return 1;

	if (skb_linearize(skb) || skb_unclone(skb, GFP_ATOMIC))
		goto drop;
	__skb_pull(skb, sizeof(struct udphdr));
	hdr = skb->data;
	kt_hp(&s->rx, hdr);
	pn = get_unaligned_be32(hdr + 5);
	if (kt_open(&s->rx, pn, hdr + KT_HDR_LEN, skb->len - KT_HDR_LEN - KT_TAG, hdr, KT_HDR_LEN) ||
	    !kt_replay_accept(s, pn))
		goto drop;

	atomic64_inc(&s->rx_packets);
	WRITE_ONCE(s->last_rx, jiffies);
	remote = kt_remote(ip_hdr(skb)->saddr, udp_hdr(skb)->source);
	if (remote != atomic64_read(&s->remote)) {
		atomic64_set(&s->remote, remote);
		dst_cache_reset(&s->dst_cache);
	}

	if (hdr[KT_HDR_LEN] != KT_DATAGRAM) {
		/* A heartbeat or a passive reply: all padding. Only the server (follow)
		 * answers padding; the client would ping-pong with its own heartbeat. */
		if (READ_ONCE(s->kt->follow)) {
			WRITE_ONCE(s->ack_mark, atomic64_read(&s->tx_seq));
			if (!timer_pending(&s->ack_timer))
				mod_timer(&s->ack_timer, jiffies + KT_ACK_DELAY);
		}
		consume_skb(skb);
		return 0;
	}

	skb_trim(skb, skb->len - KT_TAG);
	__skb_pull(skb, KT_HDR_LEN + 1);
	WRITE_ONCE(s->ack_mark, atomic64_read(&s->tx_seq));
	if (!timer_pending(&s->ack_timer))
		mod_timer(&s->ack_timer, jiffies + KT_ACK_DELAY);
	kt_recv(s, skb);
	return 0;
drop:
	kfree_skb(skb);
	return 0;
}

/* skb holds the frames. Seals them into a short-header packet and sends it; consumes skb. */
static int kt_udp_send(struct kt_session *s, struct sk_buff *skb)
{
	struct sock *sk = s->sock->sk;
	u64 remote = atomic64_read(&s->remote);
	struct flowi4 fl = {
		.saddr = inet_sk(sk)->inet_saddr,
		.daddr = htonl(remote >> 16),
		.fl4_sport = inet_sk(sk)->inet_sport,
		.fl4_dport = htons(remote),
		.flowi4_proto = IPPROTO_UDP,
		.flowi4_oif = sk->sk_bound_dev_if,
		.flowi4_mark = READ_ONCE(sk->sk_mark),
	};
	unsigned int len = skb->len;
	struct rtable *rt;
	u8 *hdr;
	u64 pn;

	if (!kt_tx_seq(s, &pn)) {
		kfree_skb(skb);
		return -ENOSPC;
	}
	WRITE_ONCE(s->last_tx, jiffies);
	skb_put(skb, KT_TAG);
	hdr = skb_push(skb, KT_HDR_LEN);
	hdr[0] = KT_SHORT_HDR;
	memcpy(hdr + 1, s->tx.cid, 4);
	put_unaligned_be32(pn, hdr + 5);
	kt_seal(&s->tx, pn, hdr + KT_HDR_LEN, len, hdr, KT_HDR_LEN);
	kt_hp(&s->tx, hdr);

	rt = dst_cache_get_ip4(&s->dst_cache, &fl.saddr);
	if (!rt) {
		rt = ip_route_output_flow(sock_net(sk), &fl, sk);
		if (IS_ERR(rt)) {
			kfree_skb(skb);
			return PTR_ERR(rt);
		}
		dst_cache_set_ip4(&s->dst_cache, &rt->dst, fl.saddr);
	}
	udp_tunnel_xmit_skb(rt, sk, skb, fl.saddr, fl.daddr, 0, ip4_dst_hoplimit(&rt->dst),
			    htons(IP_DF), fl.fl4_sport, fl.fl4_dport, true, false, 0);
	return 0;
}

int kt_udp_xmit(struct kt_session *s, struct sk_buff *skb)
{
	*(u8 *)skb_push(skb, 1) = KT_DATAGRAM;
	return kt_udp_send(s, skb);
}

/* A PADDING packet of 29-35 bytes, like a QUIC ACK-only packet. */
static void kt_udp_pad(struct kt_session *s)
{
	struct sk_buff *skb;

	skb = alloc_skb(KT_HEADROOM + 10 + KT_TAG, GFP_ATOMIC);
	if (!skb)
		return;
	skb_reserve(skb, KT_HEADROOM);
	skb_put_zero(skb, 4 + get_random_u32_below(7));
	skb->dev = s->kt->dev;
	kt_udp_send(s, skb);
}

/* Answers a packet that got no packet in return, like a QUIC ACK-only packet. */
static void kt_udp_ack(struct timer_list *t)
{
	struct kt_session *s = timer_container_of(s, t, ack_timer);

	if (atomic64_read(&s->tx_seq) == READ_ONCE(s->ack_mark))
		kt_udp_pad(s);
}

/* Every 5s: declare the session dead after 90s of silence, and on the client
 * heartbeat once tx has been idle for ka_after. The server (follow) never
 * originates packets: its replies keep the client's last_rx fresh, and the
 * client's rx-driven switch to TCP still notices a dead upstream. */
static void kt_udp_ka(struct timer_list *t)
{
	struct kt_session *s = timer_container_of(s, t, ka_timer);
	unsigned long now = jiffies;

	if (time_after(now, READ_ONCE(s->last_rx) + KT_LIVENESS)) {
		kt_session_dead(s, ETIMEDOUT);
		return;
	}
	if (!READ_ONCE(s->kt->follow) &&
	    time_after_eq(now, READ_ONCE(s->last_tx) + s->ka_after)) {
		kt_udp_pad(s);
		s->ka_after = KT_KA_MIN + get_random_u32_below(KT_KA_JIT);
	}
	mod_timer(&s->ka_timer, now + KT_KA_CHECK);
}

int kt_udp_attach(struct kt_session *s)
{
	struct sock *sk = s->sock->sk;
	struct udp_tunnel_sock_cfg cfg = {
		.encap_type = KT_ENCAP_TYPE,
		.encap_rcv = kt_udp_rcv,
	};
	struct list_head *socks;
	int err;

	spin_lock_init(&s->rx_lock);
	timer_setup(&s->ack_timer, kt_udp_ack, 0);
	timer_setup(&s->ka_timer, kt_udp_ka, 0);
	s->last_rx = s->last_tx = jiffies;
	s->ka_after = KT_KA_MIN + get_random_u32_below(KT_KA_JIT);
	err = dst_cache_init(&s->dst_cache, GFP_KERNEL);
	if (err)
		return err;

	lock_sock(sk);
	socks = sk->sk_user_data;
	if (socks ? udp_sk(sk)->encap_type != KT_ENCAP_TYPE : udp_sk(sk)->encap_type) {
		err = -EBUSY;
	} else if (!socks) {
		socks = kmalloc(sizeof(*socks), GFP_KERNEL);
		if (!socks) {
			err = -ENOMEM;
		} else {
			INIT_LIST_HEAD(socks);
			cfg.sk_user_data = socks;
			setup_udp_tunnel_sock(sock_net(sk), sk, &cfg);
		}
	}
	if (!err) {
		s->socks = socks;
		list_add_rcu(&s->sock_node, socks);
		mod_timer(&s->ka_timer, jiffies + KT_KA_CHECK);
	}
	release_sock(sk);
	if (err)
		dst_cache_destroy(&s->dst_cache);
	return err;
}

/* The socket stays in use by userspace, so the hook must not outlive the last session. */
void kt_udp_detach(struct kt_session *s)
{
	struct sock *sk = s->sock->sk;

	lock_sock(sk);
	list_del_rcu(&s->sock_node);
	if (list_empty(s->socks)) {
		inet_dec_convert_csum(sk);
		WRITE_ONCE(udp_sk(sk)->encap_type, 0);
		WRITE_ONCE(udp_sk(sk)->encap_rcv, NULL);
		rcu_assign_sk_user_data(sk, NULL);
	}
	release_sock(sk);
}

void kt_udp_free(struct kt_session *s)
{
	timer_shutdown_sync(&s->ack_timer);
	timer_shutdown_sync(&s->ka_timer);
	dst_cache_destroy(&s->dst_cache);
	if (list_empty(s->socks))
		kfree(s->socks);
}
