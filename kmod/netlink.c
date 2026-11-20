// SPDX-License-Identifier: GPL-2.0
#include <net/genetlink.h>

#include "kerntun.h"

static const struct nla_policy kt_policy[KT_A_MAX + 1] = {
	[KT_A_IFINDEX] = { .type = NLA_U32 },
	[KT_A_FD] = { .type = NLA_U32 },
	[KT_A_TX] = NLA_POLICY_EXACT_LEN(sizeof(struct kt_dir_keys)),
	[KT_A_RX] = NLA_POLICY_EXACT_LEN(sizeof(struct kt_dir_keys)),
	[KT_A_REMOTE] = NLA_POLICY_EXACT_LEN(sizeof(struct sockaddr_in)),
	[KT_A_SESSION_ID] = { .type = NLA_U32 },
	[KT_A_TX_SESSION] = { .type = NLA_U32 },
};

/* The ifindex is resolved in the caller's netns. rtnl serializes everything that changes sessions. */
static int kt_pre_doit(const struct genl_split_ops *ops, struct sk_buff *skb, struct genl_info *info)
{
	struct net_device *dev;

	rtnl_lock();
	dev = __dev_get_by_index(genl_info_net(info), nla_get_u32_default(info->attrs[KT_A_IFINDEX], 0));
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
	const struct sockaddr_in *remote;
	struct kt_session *s;
	struct sk_buff *reply;
	void *hdr;
	int err;

	if (GENL_REQ_ATTR_CHECK(info, KT_A_FD) || GENL_REQ_ATTR_CHECK(info, KT_A_TX) ||
	    GENL_REQ_ATTR_CHECK(info, KT_A_RX) || GENL_REQ_ATTR_CHECK(info, KT_A_REMOTE))
		return -EINVAL;

	/* nothing may fail once the session is added, so the reply is allocated first */
	reply = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!reply || !s) {
		err = -ENOMEM;
		goto fail;
	}
	err = kt_key_init(&s->tx, nla_data(a[KT_A_TX])) ?: kt_key_init(&s->rx, nla_data(a[KT_A_RX]));
	if (err)
		goto fail;
	remote = nla_data(a[KT_A_REMOTE]);
	atomic64_set(&s->remote, kt_remote(remote->sin_addr.s_addr, remote->sin_port));

	s->sock = sockfd_lookup(nla_get_u32(a[KT_A_FD]), &err);
	if (!s->sock)
		goto fail;
	err = kt_session_add(kt, s);
	if (err) {
		sockfd_put(s->sock);
		goto fail;
	}

	hdr = genlmsg_put_reply(reply, info, &kt_genl_family, 0, KT_CMD_SESSION_NEW);
	nla_put_u32(reply, KT_A_SESSION_ID, s->id);
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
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
	u32 id = nla_get_u32_default(info->attrs[KT_A_TX_SESSION], 0);
	struct kt_session *s = kt_session_find(kt, id);

	if (id && !s)
		return -ENOENT;
	WRITE_ONCE(kt->follow, !id);
	if (s)
		rcu_assign_pointer(kt->tx, s);
	netif_wake_queue(kt->dev);
	return 0;
}

static int kt_nl_dev_get(struct sk_buff *skb, struct genl_info *info)
{
	struct kt_dev *kt = info->user_ptr[0];
	struct sk_buff *reply = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	struct kt_session *s;
	void *hdr;

	if (!reply)
		return -ENOMEM;
	hdr = genlmsg_put_reply(reply, info, &kt_genl_family, 0, KT_CMD_DEV_GET);
	list_for_each_entry(s, &kt->sessions, node) {
		struct nlattr *nest = nla_nest_start(reply, KT_A_SESSION);
		u8 state = READ_ONCE(s->state);

		if (!nest ||
		    nla_put_u32(reply, KT_A_SESSION_ID, s->id) ||
		    nla_put_u64_64bit(reply, KT_A_TX_PACKETS, min_t(u64, atomic64_read(&s->tx_seq), KT_LIMIT_SEQ),
				      KT_A_PAD) ||
		    nla_put_u64_64bit(reply, KT_A_RX_PACKETS, atomic64_read(&s->rx_packets), KT_A_PAD) ||
		    nla_put_u64_64bit(reply, KT_A_RX_LOST, atomic64_read(&s->rx_lost), KT_A_PAD) ||
		    nla_put_u8(reply, KT_A_STATE, state) ||
		    (state == KT_DEAD && nla_put_u32(reply, KT_A_ERROR, READ_ONCE(s->error)))) {
			nlmsg_free(reply);
			return -EMSGSIZE;
		}
		nla_nest_end(reply, nest);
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
