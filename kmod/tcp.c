// SPDX-License-Identifier: GPL-2.0
#include <linux/ip.h>
#include <linux/unaligned.h>
#include <net/tcp.h>

#include "kerntun.h"

#define KT_REC_HDR	5
#define KT_REC_MAX	((1 << 14) + 256)
#define KT_APPDATA	0x17	/* TLS content type application_data, also the inner content type */
/* Include headroom, tag and skb metadata in a 16 KiB allocation on both ends. */
#define KT_COALESCE_MAX	(SKB_WITH_OVERHEAD(1 << 14) - NET_SKB_PAD - NET_IP_ALIGN - KT_TAILROOM)
#define KT_COALESCE	msecs_to_jiffies(2)	/* burst packets wait at most this for coalescing */
/* lockdep: xmit can run inside the rx path of another TCP socket, whose slock is held */
#define KT_SLOCK_NESTING	2

static struct proto kt_tcp_prot;

static void kt_tcp_fail(struct kt_session *s)
{
	strp_stop(&s->strp);
	kt_session_dead(s, EBADMSG);
}

/* Writes sealed records to the socket, resuming a partial write. Caller holds sk_lock.slock or owns the socket. */
static void kt_tcp_flush(struct kt_session *s)
{
	struct sock *sk = s->sock->sk;
	struct kt_dev *kt = s->kt;
	struct sk_buff *skb;
	int n;

	if (skb_queue_empty(&s->tx_queue))
		return;
	if (READ_ONCE(s->error)) {
		__skb_queue_purge(&s->tx_queue);
		return;
	}
	while ((skb = skb_peek(&s->tx_queue))) {
		n = skb_send_sock_locked(sk, skb, 0, skb->len);
		if (n < 0 && n != -EAGAIN) {
			kt_session_dead(s, -n);
			__skb_queue_purge(&s->tx_queue);
			return;
		}
		if (n < (int)skb->len) {
			if (n > 0)
				skb_pull(skb, n);
			/* the kernel has set SOCK_NOSPACE, sk_write_space will come */
			guard(spinlock_bh)(&kt->tx_lock);
			if (rcu_access_pointer(kt->tx) == s && !kt_exhausted(s))
				netif_stop_queue(kt->dev);
			return;
		}
		__skb_unlink(skb, &s->tx_queue);
		consume_skb(skb);
	}
	if (netif_queue_stopped(kt->dev)) {
		guard(spinlock_bh)(&kt->tx_lock);
		if (rcu_access_pointer(kt->tx) == s)
			netif_wake_queue(kt->dev);
	}
}

/* Queues skb's contents as one sealed record. The record number is taken here,
   so queue order and record numbers always agree. Consumes skb. Caller holds slock. */
static int kt_tcp_seal(struct kt_session *s, struct sk_buff *skb)
{
	unsigned int len = skb->len;
	u8 *hdr;
	u64 seq = atomic64_read(&s->tx_seq);
	int err;

	if (seq >= KT_TCP_LIMIT) {
		kfree_skb(skb);
		return -ENOSPC;
	}
	atomic64_set(&s->tx_seq, seq + 1);
	*(u8 *)skb_put(skb, 1) = KT_APPDATA;
	skb_put(skb, KT_TAG);
	hdr = skb_push(skb, KT_REC_HDR);
	hdr[0] = KT_APPDATA;
	hdr[1] = 3;
	hdr[2] = 3;
	put_unaligned_be16(len + 1 + KT_TAG, hdr + 3);
	err = kt_seal(s, seq, skb, KT_REC_HDR);
	if (err) {
		/* TCP cannot skip a record number. */
		kt_session_dead(s, -err);
		kfree_skb(skb);
		return err;
	}
	__skb_queue_tail(&s->tx_queue, skb);
	s->tx_seal_at = jiffies;
	return 0;
}

static int kt_tcp_seal_tail(struct kt_session *s)
{
	struct sk_buff *skb = s->tx_tail;

	s->tx_tail = NULL;
	return skb ? kt_tcp_seal(s, skb) : 0;
}

/* Select the return path even on a download with no inner uplink. TCP
 * ordering makes a second empty authenticated record a rollback. */
int kt_tcp_activate(struct kt_session *s)
{
	struct sock *sk = s->sock->sk;
	struct sk_buff *skb = alloc_skb(KT_REC_HDR + KT_TAILROOM, GFP_KERNEL);

	if (!skb)
		return -ENOMEM;
	skb_reserve(skb, KT_REC_HDR);
	spin_lock_bh(&sk->sk_lock.slock);
	kt_tcp_seal_tail(s);
	kt_tcp_seal(s, skb);
	if (!sock_owned_by_user(sk))
		kt_tcp_flush(s);
	spin_unlock_bh(&sk->sk_lock.slock);
	return kt_exhausted(s) ? -ENOTCONN : 0;
}

/* Seals the coalescing buffer after KT_COALESCE so bursts do not linger. */
static void kt_tcp_timeout(struct timer_list *t)
{
	struct kt_session *s = timer_container_of(s, t, tx_timer);
	struct sock *sk = s->sock->sk;

	spin_lock_nested(&sk->sk_lock.slock, KT_SLOCK_NESTING);
	kt_tcp_seal_tail(s);
	if (!sock_owned_by_user(sk))
		kt_tcp_flush(s);
	spin_unlock(&sk->sk_lock.slock);
}

/* Consumes skb under the socket lock. An open tail always has room for one MTU. */
static int kt_tcp_queue(struct kt_session *s, struct sk_buff *skb)
{
	struct sk_buff *tail = s->tx_tail;
	int err;

	/* An earlier segment of the same GSO packet may have used the last record. */
	if (unlikely(kt_exhausted(s))) {
		err = -ENOTCONN;
		goto drop;
	}
	if (!tail && time_before(jiffies, s->tx_seal_at + KT_COALESCE)) {
		tail = alloc_skb(KT_REC_HDR + KT_COALESCE_MAX + KT_TAILROOM, GFP_ATOMIC);
		if (tail)
			skb_reserve(tail, KT_REC_HDR);
	}
	if (!tail) {
		/* Sparse traffic, or no memory for a tail: send immediately. */
		err = kt_writable(skb);
		if (err)
			goto drop;
		return kt_tcp_seal(s, skb);
	}

	err = skb_copy_bits(skb, 0, skb_tail_pointer(tail), skb->len);
	if (err) {
		if (!s->tx_tail)
			kfree_skb(tail);
		goto drop;
	}
	skb_put(tail, skb->len);
	consume_skb(skb);
	if (!s->tx_tail) {
		s->tx_tail = tail;
		mod_timer(&s->tx_timer, jiffies + KT_COALESCE);
	}
	if (tail->len + KT_MTU > KT_COALESCE_MAX)
		return kt_tcp_seal_tail(s);
	return 0;
drop:
	kfree_skb(skb);
	return err;
}

int kt_tcp_xmit(struct kt_session *s, struct sk_buff *skb)
{
	struct sock *sk = s->sock->sk;
	unsigned int len = skb->len;
	int err;

	spin_lock_nested(&sk->sk_lock.slock, KT_SLOCK_NESTING);
	err = kt_tcp_queue(s, skb);
	if (!sock_owned_by_user(sk))
		kt_tcp_flush(s);
	if (!err)
		err = -READ_ONCE(s->error);
	spin_unlock(&sk->sk_lock.slock);
	if (!err)
		dev_dstats_tx_add(s->kt->dev, len);
	return err;
}

static int kt_tcp_parse(struct strparser *strp, struct sk_buff *skb)
{
	struct strp_msg *rxm = strp_msg(skb);
	u8 buf[KT_REC_HDR];
	const u8 *hdr;
	unsigned int len;

	if (skb->len < rxm->offset + KT_REC_HDR)
		return 0;
	hdr = skb_header_pointer(skb, rxm->offset, KT_REC_HDR, buf);
	if (hdr && hdr[0] == KT_APPDATA && hdr[1] == 3 && hdr[2] == 3) {
		len = get_unaligned_be16(hdr + 3);
		if (len > KT_TAG && len <= KT_REC_MAX)
			return KT_REC_HDR + len;
	}
	kt_tcp_fail(container_of(strp, struct kt_session, strp));
	return -EBADMSG;
}

static struct sk_buff *kt_tcp_open(struct kt_session *s, struct sk_buff *skb)
{
	struct strp_msg *rxm = strp_msg(skb);
	unsigned int len = rxm->full_len - KT_REC_HDR;
	struct sk_buff *in;

	if (s->rx_next >= KT_TCP_LIMIT)
		return NULL;
	in = netdev_alloc_skb_ip_align(s->kt->dev, len);
	if (!in)
		return NULL;
	skb_put(in, len);
	skb_push(in, KT_REC_HDR);
	if (skb_copy_bits(skb, rxm->offset, in->data, in->len) ||
	    kt_open(s, s->rx_next, in, KT_REC_HDR))
		goto fail;

	/* inner plaintext: concatenated IPv4 packets | 0x17 | zero padding */
	__skb_pull(in, KT_REC_HDR);
	len -= KT_TAG;
	while (len && !in->data[len - 1])
		len--;
	if (!len || in->data[len - 1] != KT_APPDATA)
		goto fail;
	skb_trim(in, len - 1);
	WRITE_ONCE(s->rx_next, s->rx_next + 1);
	return in;
fail:
	kfree_skb(in);
	return NULL;
}

static void kt_tcp_rcv(struct strparser *strp, struct sk_buff *skb)
{
	struct kt_session *s = container_of(strp, struct kt_session, strp);
	struct sk_buff *in = kt_tcp_open(s, skb);
	unsigned int offset = 0;

	consume_skb(skb);
	if (!in)
		goto fail;
	if (!in->len) {
		if (!s->kt->death_event)
			goto fail;
		kt_select(s, s->rx_next > 1);
		consume_skb(in);
		return;
	}
	/* Deliver a single packet in place. In a batch, retaining the record
	 * for the last packet charges its entire allocation to the receive queue.
	 */
	while (offset < in->len) {
		const u8 *data = in->data + offset;
		unsigned int remaining = in->len - offset;
		struct sk_buff *pkt;
		unsigned int plen;

		if (remaining < sizeof(struct iphdr))
			goto fail;
		plen = get_unaligned_be16(data + 2);
		if (plen < sizeof(struct iphdr) || plen > remaining)
			goto fail;
		if (plen == in->len) {
			kt_recv(s, in);
			return;
		}
		pkt = netdev_alloc_skb_ip_align(s->kt->dev, plen);
		if (!pkt)
			goto fail;
		skb_put_data(pkt, data, plen);
		offset += plen;
		kt_recv(s, pkt);
	}
	consume_skb(in);
	return;
fail:
	kfree_skb(in);
	kt_tcp_fail(s);
}

static void kt_tcp_data_ready(struct sock *sk)
{
	guard(rcu)();
	struct kt_session *s = rcu_dereference_sk_user_data(sk);

	if (s)
		strp_data_ready(&s->strp);
}

static void kt_tcp_write_space(struct sock *sk)
{
	guard(rcu)();
	struct kt_session *s = rcu_dereference_sk_user_data(sk);

	if (s) {
		s->write_space(sk);
		/* the original clears SOCK_NOSPACE once enough has been sent */
		if (!skb_queue_empty_lockless(&s->tx_queue) &&
		    !test_bit(SOCK_NOSPACE, &sk->sk_socket->flags))
			schedule_work(&s->tx_work);
	}
}

static void kt_tcp_state_change(struct sock *sk)
{
	guard(rcu)();
	struct kt_session *s = rcu_dereference_sk_user_data(sk);

	if (s && sk->sk_state != TCP_ESTABLISHED)
		kt_session_dead(s, sk->sk_err ?: ECONNRESET);
}

/* release_sock() runs this with sk_lock.slock held, which is what kt_tcp_flush needs */
static void kt_tcp_release(struct sock *sk)
{
	scoped_guard(rcu) {
		struct kt_session *s = rcu_dereference_sk_user_data(sk);

		if (s)
			kt_tcp_flush(s);
	}
	tcp_prot.release_cb(sk);
}

static void kt_tcp_tx_work(struct work_struct *work)
{
	struct kt_session *s = container_of(work, struct kt_session, tx_work);

	lock_sock(s->sock->sk);
	release_sock(s->sock->sk);
}

int kt_tcp_attach(struct kt_session *s)
{
	struct sock *sk = s->sock->sk;
	struct strp_callbacks cb = {
		.parse_msg = kt_tcp_parse,
		.rcv_msg = kt_tcp_rcv,
	};
	int err = 0;

	skb_queue_head_init(&s->tx_queue);
	INIT_WORK(&s->tx_work, kt_tcp_tx_work);
	timer_setup(&s->tx_timer, kt_tcp_timeout, 0);
	s->tx_seal_at = jiffies - KT_COALESCE;

	lock_sock(sk);
	if (sk->sk_prot != &tcp_prot)
		err = -EPROTOTYPE;
	else if (sk->sk_user_data)
		err = -EBUSY;
	else if (sk->sk_state != TCP_ESTABLISHED)
		err = -ENOTCONN;
	else
		err = strp_init(&s->strp, sk, &cb);
	if (!err) {
		s->data_ready = sk->sk_data_ready;
		s->write_space = sk->sk_write_space;
		s->state_change = sk->sk_state_change;
		/* tx runs in softirq: no task_frag, no sleeping allocations */
		sk->sk_allocation = GFP_ATOMIC;
		sk->sk_use_task_frag = false;
		rcu_assign_sk_user_data(sk, s);
		sk->sk_data_ready = kt_tcp_data_ready;
		sk->sk_write_space = kt_tcp_write_space;
		sk->sk_state_change = kt_tcp_state_change;
		sk->sk_prot = &kt_tcp_prot;
		/* the socket may already hold data */
		strp_check_rcv(&s->strp);
	}
	release_sock(sk);
	return err;
}

void kt_tcp_detach(struct kt_session *s)
{
	struct sock *sk = s->sock->sk;

	lock_sock(sk);
	strp_stop(&s->strp);
	sk->sk_data_ready = s->data_ready;
	sk->sk_write_space = s->write_space;
	sk->sk_state_change = s->state_change;
	sk->sk_prot = &tcp_prot;
	rcu_assign_sk_user_data(sk, NULL);
	release_sock(sk);

	synchronize_rcu();
	strp_done(&s->strp);
	timer_shutdown_sync(&s->tx_timer);
	cancel_work_sync(&s->tx_work);
	kfree_skb(s->tx_tail);
	__skb_queue_purge(&s->tx_queue);
}

void __init kt_tcp_init(void)
{
	kt_tcp_prot = tcp_prot;
	kt_tcp_prot.release_cb = kt_tcp_release;
}
