// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <net/gso.h>
#include <net/icmp.h>
#include <net/genetlink.h>
#include <net/rtnetlink.h>
#include <uapi/linux/if_arp.h>

#include "kerntun.h"

int kt_select(struct kt_session *s, bool rollback)
{
	struct kt_dev *kt = s->kt;

	guard(spinlock_bh)(&kt->tx_lock);
	if (kt_exhausted(s))
		return -ENOTCONN;
	if (s->server) {
		/* A TCP rollback retires even a trial whose first UDP report is late. */
		if (!rollback && s->id <= kt->selected)
			return 0;
		WRITE_ONCE(kt->selected, rollback ? READ_ONCE(kt->last_id) : s->id);
	}
	rcu_assign_pointer(kt->tx, s);
	netif_wake_queue(kt->dev);
	return 0;
}

/* An in-flight receive must not reselect a dead or detached session. */
static bool kt_stop(struct kt_session *s, int err)
{
	struct kt_dev *kt = s->kt;

	guard(spinlock_bh)(&kt->tx_lock);
	if (s->error)
		return false;
	WRITE_ONCE(s->error, err);
	if (rcu_access_pointer(kt->tx) == s) {
		RCU_INIT_POINTER(kt->tx, NULL);
		netif_wake_queue(kt->dev);
	}
	return true;
}

void kt_session_dead(struct kt_session *s, int err)
{
	if (kt_stop(s, err) && s->server)
		netdev_work_sched(s->kt->dev, BIT(0));
}

void kt_session_free(struct kt_session *s)
{
	if (s->sock)
		sockfd_put(s->sock);
	crypto_free_sync_aead(s->tx.aead);
	crypto_free_sync_aead(s->rx.aead);
	kfree_sensitive(s);
}

void kt_session_del(struct kt_session *s)
{
	list_del(&s->node);
	kt_stop(s, ECANCELED);
	if (s->udp)
		kt_udp_detach(s);
	else
		kt_tcp_detach(s);
	kt_session_free(s);
}

/* Hands a decrypted inner packet to the device. Consumes skb. */
void kt_recv(struct kt_session *s, struct sk_buff *skb)
{
	struct kt_dev *kt = s->kt;
	struct net_device *dev = kt->dev;
	unsigned int len = skb->len;

	/* process context for TCP */
	local_bh_disable();
	if (s->server && s->id > READ_ONCE(kt->selected))
		kt_select(s, false);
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

	guard(rcu)();
	s = rcu_dereference(kt->tx);
	if (skb->protocol != htons(ETH_P_IP))
		goto drop;
	if (!s || kt_exhausted(s)) {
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
		skb_mark_not_on_list(skb);
		if (skb->len > KT_MTU ||
		    (skb->ip_summed == CHECKSUM_PARTIAL && skb_checksum_help(skb))) {
			kfree_skb(skb);
			dev_dstats_tx_dropped(dev);
			continue;
		}
		if (s->udp ? kt_udp_xmit(s, skb) : kt_tcp_xmit(s, skb))
			dev_dstats_tx_dropped(dev);
	}
	return NETDEV_TX_OK;
drop:
	dev_dstats_tx_dropped(dev);
	kfree_skb(skb);
	return NETDEV_TX_OK;
}

static int kt_dev_init(struct net_device *dev)
{
	struct kt_dev *kt = netdev_priv(dev);

	kt->dev = dev;
	spin_lock_init(&kt->tx_lock);
	INIT_LIST_HEAD(&kt->sessions);
	return gro_cells_init(&kt->gro_cells, dev);
}

/* ndo_work holds RTNL, just like netlink and device teardown. */
static void kt_reap(struct net_device *dev, unsigned long events)
{
	struct kt_dev *kt = netdev_priv(dev);
	struct kt_session *s, *tmp;

	list_for_each_entry_safe(s, tmp, &kt->sessions, node) {
		int err = READ_ONCE(s->error);

		if (s->server && err) {
			u32 id = s->id;

			kt_session_del(s);
			netdev_info(dev, "session %u dead: %pe\n", id, ERR_PTR(-err));
		}
	}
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
	.ndo_work = kt_reap,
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
	dev->priv_flags |= IFF_NO_ADDRCONF;
	dev->mtu = dev->max_mtu = KT_MTU;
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

	err = rtnl_link_register(&kt_link_ops);
	if (err)
		return err;
	err = genl_register_family(&kt_genl_family);
	if (err)
		rtnl_link_unregister(&kt_link_ops);
	return err;
}

static void __exit kt_module_exit(void)
{
	genl_unregister_family(&kt_genl_family);
	rtnl_link_unregister(&kt_link_ops);
}

module_init(kt_module_init);
module_exit(kt_module_exit);
MODULE_DESCRIPTION("kerntun: kernel data plane for the kerntun VPN");
MODULE_LICENSE("GPL");
MODULE_ALIAS_RTNL_LINK("kerntun");
