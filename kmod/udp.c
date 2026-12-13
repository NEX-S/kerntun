// SPDX-License-Identifier: GPL-2.0
#include <linux/hashtable.h>
#include <linux/unaligned.h>
#include <net/udp.h>
#include <net/udp_tunnel.h>

#include "kerntun.h"

#define KT_ENCAP_TYPE	0x4b	/* any value the kernel does not use; non-zero enables encap_rcv */
#define KT_SHORT_HDR	0x43	/* QUIC 1-RTT: fixed bit, 4-byte packet number */
#define KT_HDR_LEN	9	/* first byte, DCID, packet number */
#define KT_DATAGRAM	0x30
#define KT_REPORT	0x01
#define KT_IDLE		(15 * HZ)
#define KT_LIVENESS	(90 * HZ)

struct kt_udp_sock {
	DECLARE_HASHTABLE(sessions, 6);
};

static void kt_udp_report(struct kt_session *s);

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

static bool kt_replay_accept(struct kt_session *s, u32 pn)
{
	bool ok = true;
	u32 i;

	spin_lock(&s->rx_lock);
	if (pn < s->rx_next) {
		ok = s->rx_next - pn <= KT_WINDOW && !__test_and_set_bit(pn % KT_WINDOW, s->rx_window);
	} else {
		for (i = s->rx_next; i < pn && i < s->rx_next + KT_WINDOW; i++)
			__clear_bit(i % KT_WINDOW, s->rx_window);
		__set_bit(pn % KT_WINDOW, s->rx_window);
		s->rx_next = pn + 1;
	}
	if (ok)
		s->rx_packets++;
	spin_unlock(&s->rx_lock);
	return ok;
}

/* encap_rcv, softirq. Returns 1 for everything that is not ours: it goes to the socket's reader. */
static int kt_udp_rcv(struct sock *sk, struct sk_buff *skb)
{
	struct kt_udp_sock *table = rcu_dereference_sk_user_data(sk);
	struct kt_session *s;
	u64 remote;
	u8 *hdr;
	u32 cid, pn;

	if (!table || skb->len < sizeof(struct udphdr) + KT_HDR_LEN + 1 + KT_TAG ||
	    !pskb_may_pull(skb, sizeof(struct udphdr) + 5))
		return 1;
	hdr = skb->data + sizeof(struct udphdr);
	if (hdr[0] & 0x80)
		return 1;
	cid = get_unaligned((u32 *)(hdr + 1));
	hash_for_each_possible_rcu(table->sessions, s, sock_node, cid)
		if (s->rx.cid == cid)
			break;
	if (!s)
		return 1;

	if (skb->len > sizeof(struct udphdr) + KT_HDR_LEN + 1 + KT_MTU + KT_TAG ||
	    skb_linearize_cow(skb))
		goto drop;
	__skb_pull(skb, sizeof(struct udphdr));
	hdr = skb->data;
	kt_hp(&s->rx, hdr);
	pn = get_unaligned_be32(hdr + 5);
	if (pn >= KT_UDP_LIMIT || kt_open(s, pn, skb, KT_HDR_LEN) || !kt_replay_accept(s, pn))
		goto drop;

	if (s->kt->death_event)
		WRITE_ONCE(s->last_rx, jiffies);
	remote = kt_remote(ip_hdr(skb)->saddr, udp_hdr(skb)->source);
	if (remote != atomic64_read(&s->remote)) {
		atomic64_set(&s->remote, remote);
		dst_cache_reset(&s->dst_cache);
	}

	if (hdr[KT_HDR_LEN] == KT_REPORT && skb->len == KT_HDR_LEN + 1 + KT_MTU + KT_TAG) {
		if (s->kt->death_event) {
			kt_select(s, false);
			kt_udp_report(s);
		} else {
			u32 rx = get_unaligned_be32(hdr + KT_HDR_LEN + 1);
			u32 next = get_unaligned_be32(hdr + KT_HDR_LEN + 5);

			spin_lock(&s->rx_lock);
			if (next >= s->peer_next && rx > s->peer_rx && rx <= next && next <= KT_UDP_LIMIT) {
				s->peer_rx = rx;
				s->peer_next = next;
				s->missed = 0;
				s->last_rx = jiffies;
			}
			spin_unlock(&s->rx_lock);
		}
		consume_skb(skb);
		return 0;
	}
	if (hdr[KT_HDR_LEN] != KT_DATAGRAM)
		goto drop;

	skb_trim(skb, skb->len - KT_TAG);
	__skb_pull(skb, KT_HDR_LEN + 1);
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
	__be32 saddr, daddr = htonl(remote >> 16);
	__be16 sport = inet_sk(sk)->inet_sport, dport = htons(remote);
	u64 pn = atomic64_fetch_inc_relaxed(&s->tx_seq);
	struct rtable *rt;
	u8 *hdr;
	int err;

	if (pn >= KT_UDP_LIMIT) {
		err = -ENOSPC;
		goto drop;
	}
	skb_put(skb, KT_TAG);
	hdr = skb_push(skb, KT_HDR_LEN);
	hdr[0] = KT_SHORT_HDR;
	put_unaligned(s->tx.cid, (u32 *)(hdr + 1));
	put_unaligned_be32(pn, hdr + 5);
	err = kt_seal(s, pn, skb, KT_HDR_LEN);
	if (err)
		goto drop;
	kt_hp(&s->tx, hdr);

	rt = dst_cache_get_ip4(&s->dst_cache, &saddr);
	if (!rt) {
		struct flowi4 fl = {
			.saddr = inet_sk(sk)->inet_saddr,
			.daddr = daddr,
			.fl4_sport = sport,
			.fl4_dport = dport,
			.flowi4_proto = IPPROTO_UDP,
			.flowi4_oif = sk->sk_bound_dev_if,
			.flowi4_mark = READ_ONCE(sk->sk_mark),
		};

		rt = ip_route_output_flow(sock_net(sk), &fl, sk);
		if (IS_ERR(rt)) {
			err = PTR_ERR(rt);
			goto drop;
		}
		saddr = fl.saddr;
		dst_cache_set_ip4(&s->dst_cache, &rt->dst, saddr);
	}
	udp_tunnel_xmit_skb(rt, sk, skb, saddr, daddr, 0, ip4_dst_hoplimit(&rt->dst),
			    htons(IP_DF), sport, dport, true, false, 0);
	return 0;
drop:
	kfree_skb(skb);
	return err;
}

int kt_udp_xmit(struct kt_session *s, struct sk_buff *skb)
{
	int err = kt_writable(skb);

	if (err) {
		kfree_skb(skb);
		return err;
	}
	/* No inner offload after encryption. iptunnel_xmit counts from the
	 * inner offset to the end, so exclude the tag as well as the header.
	 */
	skb->encapsulation = 0;
	skb_set_inner_network_header(skb, KT_TAG);
	*(u8 *)skb_push(skb, 1) = KT_DATAGRAM;
	return kt_udp_send(s, skb);
}

/* The request and reply must both exercise the full device MTU. */
static void kt_udp_report(struct kt_session *s)
{
	struct sk_buff *skb;
	u8 *data;

	skb = alloc_skb(KT_HEADROOM + KT_MTU + KT_TAG, GFP_ATOMIC);
	if (!skb)
		return;
	skb_reserve(skb, KT_HEADROOM - 1);
	data = skb_put_zero(skb, KT_MTU + 1);
	data[0] = KT_REPORT;
	if (s->kt->death_event) {
		spin_lock(&s->rx_lock);
		put_unaligned_be32(s->rx_packets, data + 1);
		put_unaligned_be32(s->rx_next, data + 5);
		spin_unlock(&s->rx_lock);
	}
	kt_udp_send(s, skb);
}

static void kt_udp_ka(struct timer_list *t)
{
	struct kt_session *s = timer_container_of(s, t, ka_timer);
	unsigned long now = jiffies;
	bool probe;

	if (s->kt->death_event) {
		unsigned long expires = READ_ONCE(s->last_rx) + KT_LIVENESS;

		if (time_after_eq(now, expires))
			kt_session_dead(s, ETIMEDOUT);
		else
			mod_timer(t, expires);
		return;
	}

	/* Only the client originates reports. During idle periods keep the NAT
	 * mapping alive without mistaking the last report for new traffic. */
	if (rcu_access_pointer(s->kt->tx) != s)
		return;
	scoped_guard(spinlock, &s->rx_lock) {
		u32 tx = atomic64_read(&s->tx_seq);

		probe = !s->peer_next || s->missed || tx != s->probe_tx ||
			time_after_eq(now, s->last_rx + KT_IDLE);
		if (probe) {
			s->missed++;
			s->probe_tx = tx + 1;
		}
	}
	if (probe)
		kt_udp_report(s);
	mod_timer(t, now + HZ);
}

int kt_udp_attach(struct kt_session *s)
{
	struct sock *sk = s->sock->sk;
	struct udp_tunnel_sock_cfg cfg = {
		.encap_type = KT_ENCAP_TYPE,
		.encap_rcv = kt_udp_rcv,
	};
	struct kt_udp_sock *table;
	struct kt_session *other;
	int err;

	spin_lock_init(&s->rx_lock);
	timer_setup(&s->ka_timer, kt_udp_ka, 0);
	s->last_rx = jiffies;
	err = dst_cache_init(&s->dst_cache, GFP_KERNEL);
	if (err)
		return err;

	lock_sock(sk);
	table = sk->sk_user_data;
	if (udp_sk(sk)->encap_type != (table ? KT_ENCAP_TYPE : 0)) {
		err = -EBUSY;
		goto out;
	}
	if (table) {
		hash_for_each_possible(table->sessions, other, sock_node, s->rx.cid) {
			if (other->rx.cid == s->rx.cid) {
				err = -EEXIST;
				goto out;
			}
		}
	} else {
		table = kzalloc_obj(*table, GFP_KERNEL);
		if (!table) {
			err = -ENOMEM;
			goto out;
		}
		cfg.sk_user_data = table;
		setup_udp_tunnel_sock(sock_net(sk), sk, &cfg);
	}
	hash_add_rcu(table->sessions, &s->sock_node, s->rx.cid);
	if (s->kt->death_event)
		mod_timer(&s->ka_timer, jiffies + KT_LIVENESS);
out:
	release_sock(sk);
	if (err)
		dst_cache_destroy(&s->dst_cache);
	return err;
}

/* The socket stays in use by userspace, so the hook must not outlive the last session. */
void kt_udp_detach(struct kt_session *s)
{
	struct sock *sk = s->sock->sk;
	struct kt_udp_sock *table;

	lock_sock(sk);
	table = sk->sk_user_data;
	hash_del_rcu(&s->sock_node);
	if (hash_empty(table->sessions)) {
		inet_dec_convert_csum(sk);
		WRITE_ONCE(udp_sk(sk)->encap_type, 0);
		WRITE_ONCE(udp_sk(sk)->encap_rcv, NULL);
		rcu_assign_sk_user_data(sk, NULL);
	} else {
		table = NULL;
	}
	release_sock(sk);

	synchronize_rcu();
	kfree(table);
	timer_shutdown_sync(&s->ka_timer);
	dst_cache_destroy(&s->dst_cache);
}
