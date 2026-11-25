/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _KERNTUN_H
#define _KERNTUN_H

#include <crypto/aes-gcm.h>
#include <linux/netdevice.h>
#include <net/dst_cache.h>
#include <net/gro_cells.h>
#include <net/strparser.h>

#include "uapi.h"

#define KT_MTU		1280
#define KT_TAG		16
#define KT_ROTATE_SEQ	(1ULL << 26)
#define KT_LIMIT_SEQ	(1ULL << 27)
#define KT_WINDOW	2048

/* outer IPv4 + UDP + [0x43 cid4 pn4 0x30] */
#define KT_HEADROOM	(20 + 8 + 10)
/* inner packet type byte (TCP) + tag */
#define KT_TAILROOM	(1 + KT_TAG)

struct kt_key {
	struct aes_gcm_key aead;
	struct aes_enckey hp;
	u8 iv[12];
	u8 cid[4];
};

struct kt_session {
	u32 id;
	struct kt_dev *kt;
	struct list_head node;		/* kt->sessions */
	bool udp;
	u8 state;			/* KT_ALIVE..KT_DEAD, only ever increases */
	int error;			/* errno, valid when KT_DEAD */
	struct socket *sock;		/* file reference held until the session is freed */
	struct kt_key tx, rx;
	atomic64_t tx_seq;
	atomic64_t rx_packets, rx_lost;

	/* UDP */
	struct list_head *socks;	/* the sessions sharing sock, RCU; looked up by rx.cid */
	struct list_head sock_node;
	atomic64_t remote;		/* kt_remote(), follows the source of authenticated packets */
	struct dst_cache dst_cache;
	spinlock_t rx_lock;		/* rx_next, rx_window */
	u64 rx_next;			/* UDP: largest packet number seen + 1; TCP: next record number */
	unsigned long rx_window[BITS_TO_LONGS(KT_WINDOW)];
	struct timer_list ack_timer;
	u64 ack_mark;			/* tx_seq when the last authenticated packet arrived */
	struct timer_list ka_timer;	/* liveness check and the client's idle heartbeat */
	unsigned long ka_after;		/* heartbeat once tx has been idle this long */
	unsigned long last_rx, last_tx;	/* jiffies: last authenticated rx, last tx */

	/* TCP; tx_queue, tx_tail and tx_head_off are protected by sk->sk_lock.slock */
	struct strparser strp;
	struct sk_buff_head tx_queue;	/* sealed records, in record-number order */
	struct sk_buff *tx_tail;	/* unsealed record being coalesced */
	struct timer_list tx_timer;	/* seals tx_tail after KT_COALESCE */
	unsigned long tx_seal_at;	/* jiffies of the last sealed record */
	unsigned int tx_head_off;	/* bytes of the first record already written */
	struct work_struct tx_work;
	void (*data_ready)(struct sock *sk);
	void (*write_space)(struct sock *sk);
	void (*state_change)(struct sock *sk);
};

struct kt_dev {
	struct net_device *dev;
	struct gro_cells gro_cells;
	struct list_head sessions;	/* RCU; changed under rtnl */
	struct kt_session __rcu *tx;
	bool follow;			/* tx follows the session that last received data, until DEV_SET picks one */
	u32 last_id;
};

/* The peer's address and port in one word, so that a roaming peer is switched atomically. */
static inline u64 kt_remote(__be32 addr, __be16 port)
{
	return (u64)ntohl(addr) << 16 | ntohs(port);
}

/* main.c */
bool kt_dev_is_kt(const struct net_device *dev);
int kt_session_add(struct kt_dev *kt, struct kt_session *s);
void kt_session_del(struct kt_session *s);
void kt_session_dead(struct kt_session *s, int err);
bool kt_tx_seq(struct kt_session *s, u64 *seq);
void kt_recv(struct kt_session *s, struct sk_buff *skb);

/* crypto.c */
int kt_key_init(struct kt_key *k, const struct kt_dir_keys *d);
void kt_seal(const struct kt_key *k, u64 seq, u8 *data, size_t len, const u8 *aad, size_t aad_len);
int kt_open(const struct kt_key *k, u64 seq, u8 *data, size_t len, const u8 *aad, size_t aad_len);

/* udp.c */
int kt_udp_attach(struct kt_session *s);
void kt_udp_detach(struct kt_session *s);
void kt_udp_free(struct kt_session *s);
int kt_udp_xmit(struct kt_session *s, struct sk_buff *skb);

/* tcp.c */
int kt_tcp_attach(struct kt_session *s);
void kt_tcp_detach(struct kt_session *s);
void kt_tcp_free(struct kt_session *s);
int kt_tcp_xmit(struct kt_session *s, struct sk_buff *skb);
void kt_tcp_init(void);

/* cc.c, netlink.c */
extern struct tcp_congestion_ops kt_cc_ops;
extern struct genl_family kt_genl_family;

#endif
