// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <net/gso.h>
#include <net/icmp.h>
#include <net/genetlink.h>
#include <net/rtnetlink.h>
#include <net/tcp.h>
#include <uapi/linux/if_arp.h>

#include "kerntun.h"

static void kt_set_state(struct kt_session *s, u8 state)
{
	u8 old = READ_ONCE(s->state);

	while (old < state && !try_cmpxchg(&s->state, &old, state))
		;
}

/* Takes the next packet or record number. False once the session is used up. */
bool kt_tx_seq(struct kt_session *s, u64 *seq)
{
	*seq = atomic64_fetch_inc(&s->tx_seq);
	if (*seq >= KT_LIMIT_SEQ) {
		kt_set_state(s, KT_LIMIT);
		return false;
	}
	if (*seq >= KT_ROTATE_SEQ)
		kt_set_state(s, KT_ROTATE);
	return true;
}

void kt_session_dead(struct kt_session *s, int err)
{
	if (READ_ONCE(s->state) != KT_DEAD) {
		WRITE_ONCE(s->error, err);
		kt_set_state(s, KT_DEAD);
	}
	netif_wake_queue(s->kt->dev);
}

int kt_session_add(struct kt_dev *kt, struct kt_session *s)
{
	struct sock *sk = s->sock->sk;
	int err;

	if (sk->sk_family != AF_INET)
		return -EAFNOSUPPORT;
	s->kt = kt;
	s->udp = sk_is_udp(sk);
	err = s->udp ? kt_udp_attach(s) : kt_tcp_attach(s);
	if (err)
		return err;
	s->id = ++kt->last_id;
	list_add_tail_rcu(&s->node, &kt->sessions);
	return 0;
}

void kt_session_del(struct kt_session *s)
{
	struct kt_dev *kt = s->kt;

	list_del_rcu(&s->node);
	if (rcu_access_pointer(kt->tx) == s)
		RCU_INIT_POINTER(kt->tx, NULL);
	netif_wake_queue(kt->dev);

	if (s->udp)
		kt_udp_detach(s);
	else
		kt_tcp_detach(s);
	synchronize_rcu();
	/* a packet received during the detach may have made it tx again */
	if (rcu_access_pointer(kt->tx) == s) {
		RCU_INIT_POINTER(kt->tx, NULL);
		synchronize_rcu();
	}
	if (s->udp)
		kt_udp_free(s);
	else
		kt_tcp_free(s);

	sockfd_put(s->sock);
	kfree_sensitive(s);
}

/* Linear, private, with room for the transport's header and tag. */
static int kt_skb_prep(struct sk_buff *skb)
{
	if (skb_linearize(skb))
		return -ENOMEM;
	if (skb_cloned(skb) || skb_headroom(skb) < KT_HEADROOM || skb_tailroom(skb) < KT_TAILROOM)
		return pskb_expand_head(skb, KT_HEADROOM, KT_TAILROOM, GFP_ATOMIC);
	return 0;
}

/* Hands a decrypted inner packet to the device. Consumes skb. */
void kt_recv(struct kt_session *s, struct sk_buff *skb)
{
	struct kt_dev *kt = s->kt;
	struct net_device *dev = kt->dev;
	unsigned int len = skb->len;

	/* process context for TCP */
	local_bh_disable();
	if (READ_ONCE(kt->follow) && rcu_access_pointer(kt->tx) != s) {
		rcu_assign_pointer(kt->tx, s);
		netif_wake_queue(dev);
	}
	skb_scrub_packet(skb, true);
	skb_clear_hash(skb);
	skb->dev = dev;
	skb->protocol = htons(ETH_P_IP);
	skb->ip_summed = CHECKSUM_UNNECESSARY;
	skb->csum_level = ~0;
	skb_reset_mac_header(skb);
	skb_reset_network_header(skb);
	if (gro_cells_receive(&kt->gro_cells, skb) == NET_RX_SUCCESS)
		dev_dstats_rx_add(dev, len);
	local_bh_enable();
}

static netdev_tx_t kt_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct kt_dev *kt = netdev_priv(dev);
	struct kt_session *s;
	struct sk_buff *next;

	rcu_read_lock();
	s = rcu_dereference(kt->tx);
	if (skb->protocol != htons(ETH_P_IP))
		goto drop;
	if (!s || READ_ONCE(s->state) >= KT_LIMIT) {
		icmp_ndo_send(skb, ICMP_DEST_UNREACH, ICMP_HOST_UNREACH, 0);
		goto drop;
	}

	if (skb_is_gso(skb)) {
		struct sk_buff *segs = skb_gso_segment(skb, 0);

		if (IS_ERR(segs))
			goto drop;
		consume_skb(skb);
		skb = segs;
	}

	skb_list_walk_safe(skb, skb, next) {
		int err;

		skb_mark_not_on_list(skb);
		err = kt_skb_prep(skb);
		if (!err && skb->ip_summed == CHECKSUM_PARTIAL)
			err = skb_checksum_help(skb);
		if (err)
			kfree_skb(skb);
		else
			err = s->udp ? kt_udp_xmit(s, skb) : kt_tcp_xmit(s, skb);
		if (err)
			dev_dstats_tx_dropped(dev);
	}
	rcu_read_unlock();
	return NETDEV_TX_OK;
drop:
	dev_dstats_tx_dropped(dev);
	kfree_skb(skb);
	rcu_read_unlock();
	return NETDEV_TX_OK;
}

static int kt_dev_init(struct net_device *dev)
{
	struct kt_dev *kt = netdev_priv(dev);

	kt->dev = dev;
	kt->follow = true;
	INIT_LIST_HEAD(&kt->sessions);
	return gro_cells_init(&kt->gro_cells, dev);
}

static void kt_dev_uninit(struct net_device *dev)
{
	struct kt_dev *kt = netdev_priv(dev);
	struct kt_session *s, *tmp;

	list_for_each_entry_safe(s, tmp, &kt->sessions, node)
		kt_session_del(s);
	gro_cells_destroy(&kt->gro_cells);
}

static const struct net_device_ops kt_netdev_ops = {
	.ndo_init = kt_dev_init,
	.ndo_uninit = kt_dev_uninit,
	.ndo_start_xmit = kt_xmit,
};

bool kt_dev_is_kt(const struct net_device *dev)
{
	return dev->netdev_ops == &kt_netdev_ops;
}

static void kt_setup(struct net_device *dev)
{
	dev->netdev_ops = &kt_netdev_ops;
	dev->needs_free_netdev = true;
	dev->pcpu_stat_type = NETDEV_PCPU_STAT_DSTATS;
	dev->type = ARPHRD_NONE;
	/* no IFF_MULTICAST: keeps mDNS and LLMNR out of the tunnel */
	dev->flags = IFF_POINTOPOINT | IFF_NOARP;
	dev->mtu = KT_MTU;
	dev->needed_headroom = KT_HEADROOM;
	dev->needed_tailroom = KT_TAILROOM;
	dev->lltx = true;
	dev->features = NETIF_F_HW_CSUM | NETIF_F_SG | NETIF_F_GSO_SOFTWARE;
	/* the dst is needed for the ICMP unreachable */
	netif_keep_dst(dev);
}

static struct rtnl_link_ops kt_link_ops = {
	.kind = "kerntun",
	.priv_size = sizeof(struct kt_dev),
	.setup = kt_setup,
};

static int __init kt_module_init(void)
{
	int err;

	kt_tcp_init();
	err = tcp_register_congestion_control(&kt_cc_ops);
	if (err)
		return err;
	err = rtnl_link_register(&kt_link_ops);
	if (err)
		goto cc;
	err = genl_register_family(&kt_genl_family);
	if (err)
		goto link;
	return 0;
link:
	rtnl_link_unregister(&kt_link_ops);
cc:
	tcp_unregister_congestion_control(&kt_cc_ops);
	return err;
}

static void __exit kt_module_exit(void)
{
	genl_unregister_family(&kt_genl_family);
	rtnl_link_unregister(&kt_link_ops);
	tcp_unregister_congestion_control(&kt_cc_ops);
}

module_init(kt_module_init);
module_exit(kt_module_exit);
MODULE_DESCRIPTION("kerntun: kernel data plane for the kerntun VPN");
MODULE_LICENSE("GPL");
MODULE_ALIAS_RTNL_LINK("kerntun");
