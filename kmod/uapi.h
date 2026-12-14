/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _KERNTUN_UAPI_H
#define _KERNTUN_UAPI_H

#include <linux/types.h>

#define KT_GENL_NAME	"kerntun"
#define KT_GENL_VERSION	4

enum {
	KT_CMD_UNSPEC,
	KT_CMD_SESSION_NEW,
	KT_CMD_SESSION_DEL,
	KT_CMD_SESSION_SELECT,	/* client: SESSION_ID to transmit on */
	KT_CMD_DEV_GET,
};

struct kt_stats {
	__u32 id;
	__u32 tx;
	__u32 rx;
	__u32 rx_next;	/* UDP high-water mark; TCP: same as rx */
	__u32 error;	/* errno, zero while alive */
	__u32 limit;	/* exclusive per-direction sequence limit */
	__u32 peer_rx, peer_next, missed;	/* UDP receiver report and outstanding probes */
};

/* One direction of a session; the hp key and cid are used by UDP only. */
struct kt_dir_keys {
	__u8 key[32];
	__u8 hp[32];
	__u8 iv[12];
	__u8 cid[4];	/* TX: the peer's connection ID, RX: ours */
};

enum {
	KT_A_UNSPEC,
	KT_A_IFNAME,		/* NUL-terminated device name */
	KT_A_FD,		/* u32: AF_INET socket for SESSION_NEW */
	KT_A_TX,		/* struct kt_dir_keys */
	KT_A_RX,		/* struct kt_dir_keys */
	KT_A_REMOTE,		/* u64: IPv4 << 16 | port, host order, UDP only */
	KT_A_SESSION_ID,	/* u32 */
	KT_A_SESSION,		/* struct kt_stats, one per session in DEV_GET */
	KT_A_SERVER,		/* flag: select on receive and reap on failure */
	__KT_A_MAX,
};
#define KT_A_MAX (__KT_A_MAX - 1)

#endif
