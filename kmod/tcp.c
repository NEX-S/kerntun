// SPDX-License-Identifier: GPL-2.0
#include <linux/unaligned.h>
#include <net/tcp.h>

#include "kerntun.h"

#define KT_REC_HDR	5
#define KT_REC_MAX	((1 << 14) + 256)
#define KT_APPDATA	0x17	/* TLS content type application_data, also the inner content type */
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
	struct net_device *dev = s->kt->dev;
	struct sk_buff *skb;
	int n;

	if (READ_ONCE(s->state) == KT_DEAD) {
		__skb_queue_purge(&s->tx_queue);
		return;
	}
	while ((skb = skb_peek(&s->tx_queue))) {
		n = skb_send_sock_locked(sk, skb, s->tx_head_off, skb->len - s->tx_head_off);
		if (n < 0 && n != -EAGAIN) {
			kt_session_dead(s, -n);
			__skb_queue_purge(&s->tx_queue);
			return;
		}
		s->tx_head_off += max(n, 0);
		if (s->tx_head_off < skb->len) {
			/* the kernel has set SOCK_NOSPACE, sk_write_space will come */
			netif_stop_queue(dev);
			return;
		}
		__skb_unlink(skb, &s->tx_queue);
		kfree_skb(skb);
		s->tx_head_off = 0;
	}
	if (netif_queue_stopped(dev))
		netif_wake_queue(dev);
}

int kt_tcp_xmit(struct kt_session *s, struct sk_buff *skb)
{
	struct sock *sk = s->sock->sk;
	unsigned int len = skb->len;
	u8 *hdr;
	u64 seq;

	spin_lock_nested(&sk->sk_lock.slock, KT_SLOCK_NESTING);
	/* the record number and the queue position must agree */
	if (!kt_tx_seq(s, &seq)) {
		spin_unlock(&sk->sk_lock.slock);
		kfree_skb(skb);
		return -ENOSPC;
	}
	*(u8 *)skb_put(skb, 1) = KT_APPDATA;
	skb_put(skb, KT_TAG);
	hdr = skb_push(skb, KT_REC_HDR);
	hdr[0] = KT_APPDATA;
	hdr[1] = 3;
	hdr[2] = 3;
	put_unaligned_be16(len + 1 + KT_TAG, hdr + 3);
	kt_seal(&s->tx, seq, hdr + KT_REC_HDR, len + 1, hdr, KT_REC_HDR);

	__skb_queue_tail(&s->tx_queue, skb);
	/* an owner's release_sock() runs kt_tcp_release() */
	if (!sock_owned_by_user(sk))
		kt_tcp_flush(s);
	spin_unlock(&sk->sk_lock.slock);
	dev_dstats_tx_add(s->kt->dev, len);
	return 0;
}

static int kt_tcp_parse(struct strparser *strp, struct sk_buff *skb)
{
	struct strp_msg *rxm = strp_msg(skb);
	u8 hdr[KT_REC_HDR];
	unsigned int len;

	if (skb->len < rxm->offset + KT_REC_HDR)
		return 0;
	skb_copy_bits(skb, rxm->offset, hdr, KT_REC_HDR);
	len = get_unaligned_be16(hdr + 3);
	if (hdr[0] != KT_APPDATA || hdr[1] != 3 || hdr[2] != 3 || len <= KT_TAG || len > KT_REC_MAX) {
		kt_tcp_fail(container_of(strp, struct kt_session, strp));
		return -EBADMSG;
	}
	return KT_REC_HDR + len;
}

static void kt_tcp_rcv(struct strparser *strp, struct sk_buff *skb)
{
	struct kt_session *s = container_of(strp, struct kt_session, strp);
	struct strp_msg *rxm = strp_msg(skb);
	unsigned int len = rxm->full_len - KT_REC_HDR;
	struct sk_buff *in;
	u8 hdr[KT_REC_HDR];

	in = netdev_alloc_skb_ip_align(s->kt->dev, len);
	if (in) {
		skb_copy_bits(skb, rxm->offset, hdr, KT_REC_HDR);
		skb_copy_bits(skb, rxm->offset + KT_REC_HDR, skb_put(in, len), len);
	}
	consume_skb(skb);
	if (!in || kt_open(&s->rx, s->rx_next++, in->data, len - KT_TAG, hdr, KT_REC_HDR))
		goto fail;

	/* inner plaintext: IP packet | 0x17 | zero padding */
	skb_trim(in, len - KT_TAG);
	while (in->len && !in->data[in->len - 1])
		skb_trim(in, in->len - 1);
	if (!in->len || in->data[in->len - 1] != KT_APPDATA)
		goto fail;
	skb_trim(in, in->len - 1);

	atomic64_inc(&s->rx_packets);
	kt_recv(s, in);
	return;
fail:
	kfree_skb(in);
	kt_tcp_fail(s);
}

static void kt_tcp_data_ready(struct sock *sk)
{
	struct kt_session *s;

	rcu_read_lock();
	s = rcu_dereference_sk_user_data(sk);
	if (s)
		strp_data_ready(&s->strp);
	rcu_read_unlock();
}

static void kt_tcp_write_space(struct sock *sk)
{
	struct kt_session *s;

	rcu_read_lock();
	s = rcu_dereference_sk_user_data(sk);
	if (s) {
		s->write_space(sk);
		/* the original clears SOCK_NOSPACE once enough has been sent */
		if (!test_bit(SOCK_NOSPACE, &sk->sk_socket->flags))
			schedule_work(&s->tx_work);
	}
	rcu_read_unlock();
}

static void kt_tcp_state_change(struct sock *sk)
{
	struct kt_session *s;

	rcu_read_lock();
	s = rcu_dereference_sk_user_data(sk);
	if (s && sk->sk_state != TCP_ESTABLISHED)
		kt_session_dead(s, sk->sk_err ?: ECONNRESET);
	rcu_read_unlock();
}

/* release_sock() runs this with sk_lock.slock held, which is what kt_tcp_flush needs */
static void kt_tcp_release(struct sock *sk)
{
	struct kt_session *s;

	rcu_read_lock();
	s = rcu_dereference_sk_user_data(sk);
	if (s)
		kt_tcp_flush(s);
	rcu_read_unlock();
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
}

void kt_tcp_free(struct kt_session *s)
{
	strp_done(&s->strp);
	cancel_work_sync(&s->tx_work);
	__skb_queue_purge(&s->tx_queue);
}

void __init kt_tcp_init(void)
{
	kt_tcp_prot = tcp_prot;
	kt_tcp_prot.release_cb = kt_tcp_release;
}
