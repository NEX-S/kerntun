/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _KERNTUN_H
#define _KERNTUN_H

#include <crypto/aead.h>
#include <crypto/aes.h>
#include <linux/eventfd.h>
#include <linux/netdevice.h>
#include <net/dst_cache.h>
#include <net/gro_cells.h>
#include <net/strparser.h>

#include "uapi.h"

#define KT_MTU		1280
#define KT_TAG		16
#define KT_UDP_LIMIT	(1U << 27)	/* <= 2 KiB: RFC 9001 B.1 */
#define KT_TCP_LIMIT	(1U << 24)	/* coalesced records: RFC 8446 5.5 */
#define KT_WINDOW	2048

/* outer IPv4 + UDP + [0x43 cid4 pn4 0x30] */
#define KT_HEADROOM	(20 + 8 + 10)
/* inner packet type byte (TCP) + tag */
#define KT_TAILROOM	(1 + KT_TAG)

struct kt_key {
	struct crypto_sync_aead *aead;
	struct aes_enckey hp;
	u8 iv[12];
	u32 cid;
};

struct kt_session {
	u32 id;
	struct kt_dev *kt;
	struct list_head node;		/* kt->sessions */
	bool udp;
	int error;			/* first terminal error, zero while alive */
	struct socket *sock;		/* file reference held until the session is freed */
	struct kt_key tx, rx;
	atomic64_t tx_seq;
	u32 rx_next;			/* UDP: highest accepted number + 1; TCP: next record */

	union {
		struct {
			struct hlist_node sock_node;
			atomic64_t remote;		/* kt_remote(), follows the source of authenticated packets */
			struct dst_cache dst_cache;
			spinlock_t rx_lock;		/* replay window and receiver reports */
			u32 rx_packets, peer_rx, peer_next, missed;
			unsigned long rx_window[BITS_TO_LONGS(KT_WINDOW)];
			struct timer_list ka_timer;
			unsigned long last_rx;
			u32 probe_tx;
		};
		/* TCP: the socket lock protects the send queue and tail. */
		struct {
			struct strparser strp;
			struct sk_buff_head tx_queue;	/* sealed records, in record-number order */
			struct sk_buff *tx_tail;	/* unsealed record being coalesced */
			struct timer_list tx_timer;	/* seals tx_tail after KT_COALESCE */
			unsigned long tx_seal_at;	/* jiffies of the last sealed record */
			struct work_struct tx_work;
			void (*data_ready)(struct sock *sk);
			void (*write_space)(struct sock *sk);
			void (*state_change)(struct sock *sk);
		};
	};
};

struct kt_dev {
	struct net_device *dev;
	struct gro_cells gro_cells;
	struct list_head sessions;	/* protected by rtnl */
	spinlock_t tx_lock;		/* serialize session switches and TCP backpressure */
	struct kt_session __rcu *tx;
	struct eventfd_ctx *death_event;	/* server only */
	u32 last_id, selected;		/* selected is a high-water mark, even after rollback */
};

/* The peer's address and port in one word, so that a roaming peer is switched atomically. */
static inline u64 kt_remote(__be32 addr, __be16 port)
{
	return (u64)ntohl(addr) << 16 | ntohs(port);
}

static inline u32 kt_limit(const struct kt_session *s)
{
	return s->udp ? KT_UDP_LIMIT : KT_TCP_LIMIT;
}

static inline bool kt_exhausted(const struct kt_session *s)
{
	return READ_ONCE(s->error) || atomic64_read(&s->tx_seq) >= kt_limit(s);
}

/* Only packets sealed in place need a private linear buffer. */
static inline int kt_writable(struct sk_buff *skb)
{
	return skb_linearize(skb) ?: skb_ensure_writable_head_tail(skb, skb->dev);
}

/* main.c */
bool kt_dev_is_kt(const struct net_device *dev);
void kt_session_free(struct kt_session *s);
void kt_session_del(struct kt_session *s);
int kt_select(struct kt_session *s, bool rollback);
void kt_session_dead(struct kt_session *s, int err);
void kt_recv(struct kt_session *s, struct sk_buff *skb);

/* crypto.c */
int kt_key_init(struct kt_key *k, const struct kt_dir_keys *d);
int kt_seal(const struct kt_session *s, u64 seq, struct sk_buff *skb, unsigned int hdr_len);
int kt_open(const struct kt_session *s, u64 seq, struct sk_buff *skb, unsigned int hdr_len);

/* udp.c */
int kt_udp_attach(struct kt_session *s);
void kt_udp_detach(struct kt_session *s);
int kt_udp_xmit(struct kt_session *s, struct sk_buff *skb);

/* tcp.c */
int kt_tcp_attach(struct kt_session *s);
int kt_tcp_activate(struct kt_session *s);
void kt_tcp_detach(struct kt_session *s);
int kt_tcp_xmit(struct kt_session *s, struct sk_buff *skb);
void kt_tcp_init(void);

/* netlink.c */
extern struct genl_family kt_genl_family;

#endif
