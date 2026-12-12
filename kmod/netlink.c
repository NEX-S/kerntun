// SPDX-License-Identifier: GPL-2.0
#include <net/genetlink.h>

#include "kerntun.h"

static const struct nla_policy kt_policy[KT_A_MAX + 1] = {
	[KT_A_IFNAME] = { .type = NLA_NUL_STRING, .len = IFNAMSIZ - 1 },
	[KT_A_FD] = { .type = NLA_U32 },
	[KT_A_TX] = NLA_POLICY_EXACT_LEN(sizeof(struct kt_dir_keys)),
	[KT_A_RX] = NLA_POLICY_EXACT_LEN(sizeof(struct kt_dir_keys)),
	[KT_A_REMOTE] = { .type = NLA_U64 },
	[KT_A_SESSION_ID] = { .type = NLA_U32 },
};

/* RTNL serializes everything that changes sessions. */
static int kt_pre_doit(const struct genl_split_ops *ops, struct sk_buff *skb, struct genl_info *info)
{
	struct net_device *dev;

	if (GENL_REQ_ATTR_CHECK(info, KT_A_IFNAME))
		return -EINVAL;
	rtnl_lock();
	dev = __dev_get_by_name(genl_info_net(info), nla_data(info->attrs[KT_A_IFNAME]));
	if (!dev || !kt_dev_is_kt(dev)) {
		rtnl_unlock();
		return -ENODEV;
	}
	info->user_ptr[0] = netdev_priv(dev);
	return 0;
}

static void kt_post_doit(const struct genl_split_ops *ops, struct sk_buff *skb, struct genl_info *info)
{
	rtnl_unlock();
}

static struct kt_session *kt_session_find(struct kt_dev *kt, u32 id)
{
	struct kt_session *s;

	list_for_each_entry(s, &kt->sessions, node)
		if (s->id == id)
			return s;
	return NULL;
}

static int kt_nl_session_new(struct sk_buff *skb, struct genl_info *info)
{
	struct kt_dev *kt = info->user_ptr[0];
	struct nlattr **a = info->attrs;
	struct kt_session *s;
	struct sk_buff *reply;
	void *hdr;
	int err;

	if (GENL_REQ_ATTR_CHECK(info, KT_A_FD) || GENL_REQ_ATTR_CHECK(info, KT_A_TX) ||
	    GENL_REQ_ATTR_CHECK(info, KT_A_RX))
		return -EINVAL;

	/* nothing may fail once the session is added, so the reply is allocated first */
	reply = genlmsg_new(nla_total_size(sizeof(u32)), GFP_KERNEL);
	s = kzalloc_obj(*s, GFP_KERNEL);
	if (!reply || !s) {
		err = -ENOMEM;
		goto fail;
	}
	err = kt_key_init(&s->tx, nla_data(a[KT_A_TX])) ?: kt_key_init(&s->rx, nla_data(a[KT_A_RX]));
	if (err)
		goto fail;
	s->sock = sockfd_lookup(nla_get_u32(a[KT_A_FD]), &err);
	if (!s->sock)
		goto fail;
	if (s->sock->sk->sk_family != AF_INET) {
		err = -EAFNOSUPPORT;
		goto put;
	}
	s->kt = kt;
	s->id = kt->last_id + 1;
	s->udp = sk_is_udp(s->sock->sk);
	if (s->udp) {
		if (GENL_REQ_ATTR_CHECK(info, KT_A_REMOTE)) {
			err = -EINVAL;
			goto put;
		}
		atomic64_set(&s->remote, nla_get_u64(a[KT_A_REMOTE]));
		err = kt_udp_attach(s);
	} else {
		err = kt_tcp_attach(s);
	}
	if (err)
		goto put;

	WRITE_ONCE(kt->last_id, s->id);
	list_add_tail(&s->node, &kt->sessions);
	hdr = genlmsg_put_reply(reply, info, &kt_genl_family, 0, KT_CMD_SESSION_NEW);
	nla_put_u32(reply, KT_A_SESSION_ID, s->id);
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
put:
	sockfd_put(s->sock);
fail:
	kfree_skb(reply);
	kfree_sensitive(s);
	return err;
}

static int kt_nl_session_del(struct sk_buff *skb, struct genl_info *info)
{
	struct kt_session *s = kt_session_find(info->user_ptr[0],
					       nla_get_u32_default(info->attrs[KT_A_SESSION_ID], 0));

	if (!s)
		return -ENOENT;
	kt_session_del(s);
	return 0;
}

static int kt_nl_dev_set(struct sk_buff *skb, struct genl_info *info)
{
	struct kt_dev *kt = info->user_ptr[0];
	struct nlattr *fd = info->attrs[KT_A_FD];
	struct kt_session *s;
	int err;

	if (kt->death_event)
		return -EBUSY;
	if (fd) {
		struct eventfd_ctx *ctx;

		/* Set once before attach; data paths can use it without a lock. */
		if (!list_empty(&kt->sessions))
			return -EBUSY;
		ctx = eventfd_ctx_fdget(nla_get_u32(fd));
		if (IS_ERR(ctx))
			return PTR_ERR(ctx);
		kt->death_event = ctx;
		return 0;
	}
	s = kt_session_find(kt, nla_get_u32_default(info->attrs[KT_A_SESSION_ID], 0));
	if (!s)
		return -ENOENT;
	if (!s->udp) {
		err = kt_tcp_activate(s);
		if (err)
			return err;
	}
	err = kt_select(s, false);
	if (!err && s->udp)
		mod_timer(&s->ka_timer, jiffies + 1);
	return err;
}

static int kt_nl_dev_get(struct sk_buff *skb, struct genl_info *info)
{
	struct kt_dev *kt = info->user_ptr[0];
	size_t len = list_count_nodes(&kt->sessions) * nla_total_size(sizeof(struct kt_stats));
	struct sk_buff *reply = genlmsg_new(len, GFP_KERNEL);
	struct kt_session *s;
	void *hdr;

	if (!reply)
		return -ENOMEM;
	hdr = genlmsg_put_reply(reply, info, &kt_genl_family, 0, KT_CMD_DEV_GET);
	list_for_each_entry(s, &kt->sessions, node) {
		struct kt_stats stats = {
			.id = s->id,
			.tx = min_t(u64, atomic64_read(&s->tx_seq), kt_limit(s)),
			.error = READ_ONCE(s->error),
			.limit = kt_limit(s),
		};

		if (s->udp) {
			spin_lock_bh(&s->rx_lock);
			stats.rx = s->rx_packets;
			stats.rx_next = s->rx_next;
			stats.peer_rx = s->peer_rx;
			stats.peer_next = s->peer_next;
			stats.missed = s->missed;
			spin_unlock_bh(&s->rx_lock);
		} else {
			stats.rx = stats.rx_next = READ_ONCE(s->rx_next);
		}
		if (nla_put(reply, KT_A_SESSION, sizeof(stats), &stats)) {
			nlmsg_free(reply);
			return -EMSGSIZE;
		}
	}
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

static const struct genl_ops kt_ops[] = {
	{ .cmd = KT_CMD_SESSION_NEW, .flags = GENL_ADMIN_PERM, .doit = kt_nl_session_new },
	{ .cmd = KT_CMD_SESSION_DEL, .flags = GENL_ADMIN_PERM, .doit = kt_nl_session_del },
	{ .cmd = KT_CMD_DEV_SET, .flags = GENL_ADMIN_PERM, .doit = kt_nl_dev_set },
	{ .cmd = KT_CMD_DEV_GET, .flags = GENL_ADMIN_PERM, .doit = kt_nl_dev_get },
};

struct genl_family kt_genl_family = {
	.name = KT_GENL_NAME,
	.version = KT_GENL_VERSION,
	.maxattr = KT_A_MAX,
	.policy = kt_policy,
	.netnsok = true,
	.module = THIS_MODULE,
	.pre_doit = kt_pre_doit,
	.post_doit = kt_post_doit,
	.ops = kt_ops,
	.n_ops = ARRAY_SIZE(kt_ops),
};
