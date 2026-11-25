/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _KERNTUN_UAPI_H
#define _KERNTUN_UAPI_H

#include <linux/types.h>

#define KT_GENL_NAME	"kerntun"
#define KT_GENL_VERSION	1

enum {
	KT_CMD_UNSPEC,
	KT_CMD_SESSION_NEW,
	KT_CMD_SESSION_DEL,
	KT_CMD_DEV_SET,
	KT_CMD_DEV_GET,
};

enum {
	KT_ALIVE,
	KT_ROTATE,	/* tx_seq reached 2^26: userspace should replace the connection */
	KT_LIMIT,	/* tx_seq reached 2^27: nothing more is sent */
	KT_DEAD,	/* ERROR says why */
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
	KT_A_PAD,
	KT_A_IFINDEX,		/* u32 */
	KT_A_FD,		/* u32: a connected TCP or a bound UDP socket, both AF_INET */
	KT_A_TX,		/* struct kt_dir_keys */
	KT_A_RX,		/* struct kt_dir_keys */
	KT_A_REMOTE,		/* struct sockaddr_in: the UDP peer; zero for TCP */
	KT_A_SESSION_ID,	/* u32 */
	KT_A_TX_SESSION,	/* u32: from now on the device sends on this session */
	KT_A_SESSION,		/* nested, one per session in DEV_GET */
	KT_A_TX_PACKETS,	/* u64 */
	KT_A_RX_PACKETS,
	KT_A_RX_LOST,
	KT_A_STATE,		/* u8 */
	KT_A_ERROR,		/* u32, errno */
	__KT_A_MAX,
};
#define KT_A_MAX (__KT_A_MAX - 1)

#endif
