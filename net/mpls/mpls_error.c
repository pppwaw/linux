// SPDX-License-Identifier: GPL-2.0-only
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/inetdevice.h>
#include <net/addrconf.h>
#include <net/gso.h>
#include <net/icmp.h>
#include <net/ip.h>
#include <net/ip6_checksum.h>
#include <net/ip6_route.h>
#include <net/l3mdev.h>
#include <net/ndisc.h>

#include "internal.h"

static int mpls_pull_stack(struct sk_buff *skb, struct mpls_shim_hdr *stack)
{
	bool entropy = false;
	int i;

	for (i = 0; i < MAX_NEW_LABELS; i++) {
		struct mpls_entry_decoded dec;

		if (!pskb_may_pull(skb, MPLS_HLEN))
			return 0;
		memcpy(&stack[i], skb->data, MPLS_HLEN);
		dec = mpls_entry_decode(&stack[i]);
		if (dec.label < MPLS_LABEL_FIRST_UNRESERVED &&
		    (entropy || (dec.label != MPLS_LABEL_IPV4NULL &&
				 dec.label != MPLS_LABEL_IPV6NULL &&
				 dec.label != MPLS_LABEL_ENTROPY)))
			return 0;
		entropy = dec.label == MPLS_LABEL_ENTROPY;
		skb_pull(skb, MPLS_HLEN);
		if (dec.bos) {
			skb_reset_network_header(skb);
			if (entropy || !pskb_may_pull(skb, 1))
				return 0;
			if ((dec.label == MPLS_LABEL_IPV4NULL && ip_hdr(skb)->version != 4) ||
			    (dec.label == MPLS_LABEL_IPV6NULL && ip_hdr(skb)->version != 6))
				return 0;
			return (i + 1) * MPLS_HLEN;
		}
	}
	return 0;
}

static bool mpls_ipv4_valid(struct sk_buff *skb)
{
	unsigned int hlen, len;
	const struct iphdr *ip;

	if (!pskb_may_pull(skb, sizeof(*ip)))
		return false;
	hlen = ip_hdr(skb)->ihl * 4;
	len = ntohs(ip_hdr(skb)->tot_len);
	if (hlen < sizeof(*ip) || len < hlen || len > skb->len ||
	    !pskb_may_pull(skb, hlen) || pskb_trim(skb, len))
		return false;
	ip = ip_hdr(skb);
	if (ip_fast_csum(ip, ip->ihl) || (ip->frag_off & htons(IP_CE)) ||
	    ((ip->frag_off & htons(IP_DF)) && ip_is_fragment(ip)) ||
	    ((ip->frag_off & htons(IP_MF)) && ((len - hlen) & 7)) ||
	    (ntohs(ip->frag_off) & IP_OFFSET) * 8 + len > IP_MAX_MTU)
		return false;
	skb->protocol = htons(ETH_P_IP);
	skb_set_transport_header(skb, hlen);
	return true;
}

static bool mpls_icmp4_allowed(struct sk_buff *skb)
{
	struct net_device *dev = skb->dev;
	struct net *net = dev_net_rcu(dev);
	const struct iphdr *ip = ip_hdr(skb);
	u8 type;

	if (ipv4_is_zeronet(ip->saddr) || ipv4_is_loopback(ip->saddr) ||
	    inet_addr_type_dev_table(net, dev, ip->saddr) != RTN_UNICAST ||
	    inet_addr_type_dev_table(net, dev, ip->daddr) == RTN_BROADCAST ||
	    ipv4_is_multicast(ip->daddr) || ipv4_is_zeronet(ip->daddr) ||
	    ipv4_is_loopback(ip->daddr) || (ip->frag_off & htons(IP_OFFSET)))
		return false;
	if (ip->protocol != IPPROTO_ICMP)
		return true;
	return skb->len >= ip->ihl * 4 + sizeof(struct icmphdr) &&
	       !skb_copy_bits(skb, ip->ihl * 4, &type, 1) &&
	       type <= NR_ICMP_TYPES && !icmp_is_err(type);
}

static bool mpls_icmp6_allowed(struct sk_buff *skb)
{
	const struct ipv6hdr *ip;
	unsigned int len;
	__be16 frag_off;
	u8 next, type;
	int offset;

	if (!ipv6_mod_enabled() || !pskb_may_pull(skb, sizeof(*ip)))
		return false;
	len = sizeof(*ip) + ntohs(ipv6_hdr(skb)->payload_len);
	if (len > skb->len || pskb_trim(skb, len))
		return false;
	ip = ipv6_hdr(skb);
	if (ipv6_addr_any(&ip->saddr) || ipv6_addr_loopback(&ip->saddr) ||
	    ipv6_addr_is_multicast(&ip->saddr) || ipv6_addr_v4mapped(&ip->saddr) ||
	    ipv6_addr_any(&ip->daddr) || ipv6_addr_loopback(&ip->daddr) ||
	    ipv6_addr_is_multicast(&ip->daddr))
		return false;
	skb->protocol = htons(ETH_P_IPV6);
	next = ip->nexthdr;
	offset = ipv6_skip_exthdr(skb, sizeof(*ip), &next, &frag_off);
	if (offset < 0 || offset > len || (frag_off & htons(IP6_OFFSET)))
		return false;
	if (next != IPPROTO_ICMPV6)
		return true;
	return len >= offset + sizeof(struct icmp6hdr) &&
	       !skb_copy_bits(skb, offset, &type, 1) &&
	       (type & ICMPV6_INFOMSG_MASK) && type != NDISC_REDIRECT;
}

#define MPLS_ICMP_TTL 64

static bool mpls_reply4(struct sk_buff *reply, struct sk_buff *skb,
			bool via_lsp)
{
	struct net_device *dev = skb->dev;
	struct net *net = dev_net_rcu(dev);
	struct iphdr *ip = skb_put_zero(reply, sizeof(*ip));

	ip->version = 4;
	ip->ihl = 5;
	ip->ttl = MPLS_ICMP_TTL;
	ip->protocol = IPPROTO_ICMP;
	ip->daddr = ip_hdr(skb)->saddr;
	ip->frag_off = htons(IP_DF);
	if (via_lsp) {
		ip->saddr = inet_select_addr(dev, ip->daddr, RT_SCOPE_LINK);
	} else {
		struct flowi4 fl = {
			.flowi4_oif = l3mdev_master_ifindex_rcu(dev),
			.flowi4_proto = IPPROTO_ICMP,
			.flowi4_mark = IP4_REPLY_MARK(net, skb->mark),
			.fl4_icmp_type = ICMP_TIME_EXCEEDED,
			.fl4_icmp_code = ICMP_EXC_TTL,
			.daddr = ip->daddr,
		};
		struct rtable *rt = ip_route_output_key(net, &fl);

		if (IS_ERR(rt))
			return false;
		skb_dst_set(reply, &rt->dst);
		if (rt->rt_type != RTN_UNICAST)
			return false;
		reply->mark = fl.flowi4_mark;
		ip->saddr = fl.saddr;
	}
	reply->protocol = htons(ETH_P_IP);
	return ip->saddr && !ipv4_is_loopback(ip->saddr);
}

#if IS_ENABLED(CONFIG_IPV6)
static bool mpls_reply6(struct sk_buff *reply, struct sk_buff *skb,
			bool via_lsp)
{
	struct net_device *dev = skb->dev;
	struct net *net = dev_net_rcu(dev);
	struct ipv6hdr *ip = skb_put_zero(reply, sizeof(*ip));
	bool scoped;

	ip->version = 6;
	ip->hop_limit = MPLS_ICMP_TTL;
	ip->nexthdr = IPPROTO_ICMPV6;
	ip->daddr = ipv6_hdr(skb)->saddr;
	scoped = ipv6_addr_type(&ip->daddr) & IPV6_ADDR_LINKLOCAL;
	if (via_lsp) {
		if (scoped || ipv6_dev_get_saddr(net, dev, &ip->daddr, 0, &ip->saddr))
			return false;
	} else {
		struct flowi6 fl = {
			.flowi6_oif = scoped ? dev->ifindex : l3mdev_master_ifindex_rcu(dev),
			.flowi6_proto = IPPROTO_ICMPV6,
			.flowi6_mark = IP6_REPLY_MARK(net, skb->mark),
			.fl6_icmp_type = ICMPV6_TIME_EXCEED,
			.daddr = ip->daddr,
		};
		struct dst_entry *dst = ip6_dst_lookup_flow(net, NULL, &fl, NULL);

		if (IS_ERR(dst))
			return false;
		skb_dst_set(reply, dst);
		if (dst->error || dst_dev_rcu(dst) == net->loopback_dev)
			return false;
		reply->mark = fl.flowi6_mark;
		ip->saddr = fl.saddr;
	}
	reply->protocol = htons(ETH_P_IPV6);
	return !ipv6_addr_any(&ip->saddr) && !ipv6_addr_loopback(&ip->saddr) &&
	       (scoped || !(ipv6_addr_type(&ip->saddr) & IPV6_ADDR_LINKLOCAL));
}
#endif

static bool mpls_quote(struct sk_buff *reply, struct sk_buff *skb, bool v6,
		       unsigned int limit)
{
	unsigned int len;
	struct icmphdr *icmp;
	void *data;

	if (limit < reply->len + sizeof(*icmp))
		return false;
	len = min(skb->len, limit - reply->len - (unsigned int)sizeof(*icmp));
	if (len < min_t(unsigned int, skb->len, v6 ? 48 : ip_hdrlen(skb) + 8))
		return false;

	skb_reset_transport_header(reply);
	icmp = skb_put_zero(reply, sizeof(*icmp));
	data = skb_put(reply, len);
	if (skb_copy_bits(skb, 0, data, len))
		return false;

	len += sizeof(*icmp);
	if (v6) {
		struct ipv6hdr *ip = ipv6_hdr(reply);

		icmp->type = ICMPV6_TIME_EXCEED;
		ip->payload_len = htons(len);
		icmp->checksum = csum_ipv6_magic(&ip->saddr, &ip->daddr, len,
						 IPPROTO_ICMPV6, csum_partial(icmp, len, 0));
	} else {
		struct iphdr *ip = ip_hdr(reply);

		icmp->type = ICMP_TIME_EXCEEDED;
		icmp->checksum = ip_compute_csum(icmp, len);
		ip->tot_len = htons(reply->len);
		ip_send_check(ip);
	}
	return true;
}

static void mpls_send_error(struct sk_buff *skb, struct mpls_path *path,
			    bool via_lsp,
			    struct mpls_shim_hdr *stack, int bytes)
{
	bool v6 = IS_ENABLED(CONFIG_IPV6) && skb->protocol == htons(ETH_P_IPV6);
	int inner = bytes - path->pop_bytes;
	unsigned int limit = v6 ? IPV6_MIN_MTU : 576;
	unsigned int headroom = MAX_HEADER;
	struct net *net = path->net;
	struct net_device *out;
	struct sk_buff *reply;

	if (via_lsp) {
		unsigned int labels = inner + path->nh->nh_labels * MPLS_HLEN;

		if (!mpls_output_possible(path->nh->nh_dev))
			return;
		if (path->mtu <= labels)
			return;
		limit = min(limit, path->mtu - labels);
		headroom += labels;
	}
	if (!icmp_ratelimit_skb(skb))
		return;
	reply = alloc_skb(headroom + limit, GFP_ATOMIC);
	if (!reply)
		return;
	skb_reserve(reply, headroom);
	skb_reset_network_header(reply);
	if (v6) {
#if IS_ENABLED(CONFIG_IPV6)
		if (!mpls_reply6(reply, skb, via_lsp))
			goto drop;
#endif
	} else {
		if (!mpls_reply4(reply, skb, via_lsp))
			goto drop;
	}
	out = via_lsp ? path->nh->nh_dev : skb_dst_dev_rcu(reply);
	if (!via_lsp) {
		if (!out ||
		    l3mdev_master_ifindex_rcu(out) != l3mdev_master_ifindex_rcu(skb->dev))
			goto drop;
		limit = min(limit, dst_mtu(skb_dst(reply)));
	}
	if (!mpls_quote(reply, skb, v6, limit))
		goto drop;
	if (v6) {
#if IS_ENABLED(CONFIG_IPV6)
		struct inet6_dev *idev = in6_dev_rcu(out);

		ICMP6MSGOUT_INC_STATS(net, idev, icmp6_hdr(reply)->icmp6_type);
		ICMP6_INC_STATS(net, idev, ICMP6_MIB_OUTMSGS);
#endif
	} else {
		ICMPMSGOUT_INC_STATS(net, icmp_hdr(reply)->type);
		ICMP_INC_STATS(net, ICMP_MIB_OUTMSGS);
	}
	if (via_lsp) {
		int start = path->pop_bytes / MPLS_HLEN;
		int i;

		/* Refresh transport TTLs but leave entropy labels alone. */
		for (i = start; i < bytes / MPLS_HLEN; i++) {
			struct mpls_entry_decoded dec = mpls_entry_decode(stack + i);

			if (path->ecn)
				dec.tc &= ~1;
			stack[i] = mpls_entry_encode(dec.label, MPLS_ICMP_TTL, dec.tc, dec.bos);
			if (dec.label == MPLS_LABEL_ENTROPY)
				i++;
		}
		memcpy(skb_push(reply, inner), stack + start, inner);
		skb_reset_network_header(reply);
		path->dec.ttl = MPLS_ICMP_TTL;
		/* A new ICMP packet has not experienced the original congestion. */
		if (path->ecn)
			path->dec.tc &= ~1;
		if (mpls_forward_xmit(reply, path))
			goto drop;
	} else if (v6) {
		ip6_local_out(net, NULL, reply);
	} else {
		ip_local_out(net, NULL, reply);
	}
	return;
drop:
	kfree_skb(reply);
}

static void mpls_time_exceeded_one(struct sk_buff *skb, struct mpls_path *path,
				   int mode)
{
	struct mpls_shim_hdr stack[MAX_NEW_LABELS];
	int bytes;

	bytes = mpls_pull_stack(skb, stack);
	if (!bytes || bytes < path->pop_bytes)
		return;
	switch (ip_hdr(skb)->version) {
	case 4:
		if (!mpls_ipv4_valid(skb) || !mpls_icmp4_allowed(skb))
			return;
		break;
	case 6:
		if (!mpls_icmp6_allowed(skb))
			return;
		break;
	default:
		return;
	}
	mpls_send_error(skb, path, mode == 2, stack, bytes);
}

void mpls_time_exceeded(struct sk_buff *skb, struct mpls_path *path, int mode)
{
	struct sk_buff *segs;

	if (!mode)
		return;
	/* Restore the received stack before segmenting. Quote one wire packet. */
	skb_push(skb, path->pop_bytes);
	if (!skb_is_gso(skb)) {
		mpls_time_exceeded_one(skb, path, mode);
		return;
	}

	skb_reset_network_header(skb);
	segs = __skb_gso_segment(skb, NETIF_F_SG, false, 0);
	if (IS_ERR_OR_NULL(segs))
		return;
	mpls_time_exceeded_one(segs, path, mode);
	kfree_skb_list(segs);
}
