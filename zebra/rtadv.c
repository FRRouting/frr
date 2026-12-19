// SPDX-License-Identifier: GPL-2.0-or-later
/* Router advertisement
 * Copyright (C) 2016 Cumulus Networks
 * Copyright (C) 2005 6WIND <jean-mickael.guerin@6wind.com>
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#include <zebra.h>
#include <netinet/icmp6.h>

#include "memory.h"
#include "sockopt.h"
#include "frrevent.h"
#include "if.h"
#include "stream.h"
#include "log.h"
#include "prefix.h"
#include "linklist.h"
#include "command.h"
#include "privs.h"
#include "vrf.h"
#include "ns.h"
#include "lib_errors.h"
#include "wheel.h"
#include "network.h"

#include "zebra/interface.h"
#include "zebra/rtadv.h"
#include "zebra/debug.h"
#include "zebra/rib.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_router.h"
#include "zebra/zserv.h"

/*
 * NDP option wire structs, only used to build RAs here.  rtadv.h includes
 * <netinet/icmp6.h>, which already defines struct nd_opt_adv_interval on glibc.
 */
#ifndef HAVE_STRUCT_ND_OPT_ADV_INTERVAL
struct nd_opt_adv_interval { /* Advertisement interval option */
	uint8_t nd_opt_ai_type;
	uint8_t nd_opt_ai_len;
	uint16_t nd_opt_ai_reserved;
	uint32_t nd_opt_ai_interval;
} __attribute__((__packed__));
#else
#ifndef HAVE_STRUCT_ND_OPT_ADV_INTERVAL_ND_OPT_AI_TYPE
/* fields may have to be renamed */
#define nd_opt_ai_type		nd_opt_adv_interval_type
#define nd_opt_ai_len		nd_opt_adv_interval_len
#define nd_opt_ai_reserved	nd_opt_adv_interval_reserved
#define nd_opt_ai_interval	nd_opt_adv_interval_ival
#endif
#endif

#ifndef HAVE_STRUCT_ND_OPT_HOMEAGENT_INFO
struct nd_opt_homeagent_info { /* Home Agent info */
	uint8_t nd_opt_hai_type;
	uint8_t nd_opt_hai_len;
	uint16_t nd_opt_hai_reserved;
	uint16_t nd_opt_hai_preference;
	uint16_t nd_opt_hai_lifetime;
} __attribute__((__packed__));
#endif

#ifndef HAVE_STRUCT_ND_OPT_RDNSS
struct nd_opt_rdnss { /* Recursive DNS server option [RFC8106 5.1] */
	uint8_t nd_opt_rdnss_type;
	uint8_t nd_opt_rdnss_len;
	uint16_t nd_opt_rdnss_reserved;
	uint32_t nd_opt_rdnss_lifetime;
	/* Followed by one or more IPv6 addresses */
} __attribute__((__packed__));
#endif

#ifndef HAVE_STRUCT_ND_OPT_DNSSL
struct nd_opt_dnssl { /* DNS search list option [RFC8106 5.2] */
	uint8_t nd_opt_dnssl_type;
	uint8_t nd_opt_dnssl_len;
	uint16_t nd_opt_dnssl_reserved;
	uint32_t nd_opt_dnssl_lifetime;
	/*
	 * Followed by one or more domain names encoded as in [RFC1035 3.1].
	 * Multiple domain names are concatenated after encoding. In any case,
	 * the result is zero-padded to a multiple of 8 octets.
	 */
} __attribute__((__packed__));
#endif

extern struct zebra_privs_t zserv_privs;

static uint32_t interfaces_configured_for_ra_from_bgp;
#define RTADV_ADATA_SIZE 1024

#define PROC_IGMP6 "/proc/net/igmp6"

/* 32 hex chars 
 * say for 2001:db8:85a3::8a2e:370:7334
 * hex string is 20010db885a3000000008a2e03707334, 
 * which is 32 chars long
*/
#define MAX_V6ADDR_LEN 32

#define MAX_INTERFACE_NAME_LEN 25

#define MAX_CHARS_PER_LINE 1024

#include "zebra/rtadv_clippy.c"

DEFINE_MTYPE_STATIC(ZEBRA, RTADV_PREFIX, "Router Advertisement Prefix");
DEFINE_MTYPE_STATIC(ZEBRA, ADV_IF, "Advertised Interface");

#ifdef OPEN_BSD
#include <netinet/icmp6.h>
#endif

#define ALLNODE   "ff02::1"
#define ALLROUTER "ff02::2"

static bool is_interface_in_group(const char *ifname_in, const char *mcast_addr_in);

#ifdef __linux__
static bool v6_addr_hex_str_to_in6_addr(const char *hex_str, struct in6_addr *addr);
#endif

/* adv list node */
struct adv_if {
	char name[IFNAMSIZ];
	struct adv_if_list_item list_item;
};

static int adv_if_cmp(const struct adv_if *a, const struct adv_if *b)
{
	return if_cmp_name_func(a->name, b->name);
}

DECLARE_SORTLIST_UNIQ(adv_if_list, struct adv_if, list_item, adv_if_cmp);

static int rtadv_prefix_cmp(const struct rtadv_prefix *a,
			    const struct rtadv_prefix *b)
{
	return prefix_cmp(&a->prefix, &b->prefix);
}

DECLARE_RBTREE_UNIQ(rtadv_prefixes, struct rtadv_prefix, item,
		    rtadv_prefix_cmp);

DEFINE_MTYPE_STATIC(ZEBRA, RTADV_RDNSS, "Router Advertisement RDNSS");
DEFINE_MTYPE_STATIC(ZEBRA, RTADV_DNSSL, "Router Advertisement DNSSL");
DEFINE_MTYPE_STATIC(ZEBRA, RTADV_PREF64, "Router Advertisement NAT64 Prefix");

static int pref64_cmp(const struct pref64_adv *a, const struct pref64_adv *b)
{
	return prefix_cmp(&a->p, &b->p);
}

DECLARE_SORTLIST_UNIQ(pref64_advs, struct pref64_adv, itm, pref64_cmp);

/* Order is intentional.  Matches RFC4191.  This array is also used for
   command matching, so only modify with care. */
static const char *const rtadv_pref_strs[] = {
	"medium", "high", "INVALID", "low", 0
};

enum rtadv_event {
	RTADV_START,
	RTADV_STOP,
	RTADV_TIMER,
	RTADV_TIMER_MSEC,
	RTADV_READ
};

#define PREF64_INVALID_PREFIXLEN 0xff

/* RFC8781 NAT64 prefix can encode /96, /64, /56, /48, /40 and /32 only. */
static uint8_t pref64_get_plc(const struct prefix_ipv6 *p)
{
	switch (p->prefixlen) {
	case 96:
		return 0;
	case 64:
		return 1;
	case 56:
		return 2;
	case 48:
		return 3;
	case 40:
		return 4;
	case 32:
		return 5;
	default:
		return PREF64_INVALID_PREFIXLEN;
	}
}

static void rtadv_event(struct zebra_vrf *, enum rtadv_event, int);

static int if_join_all_router(int, struct interface *);
static int if_leave_all_router(int, struct interface *);

static struct zebra_vrf *rtadv_interface_get_zvrf(const struct interface *ifp)
{
	/* We use the default vrf for rtadv handling except in netns */
	if (!vrf_is_backend_netns())
		return vrf_info_lookup(VRF_DEFAULT);

	assert(ifp->vrf->info);
	return ifp->vrf->info;
}

static int rtadv_increment_received(struct zebra_vrf *zvrf, ifindex_t *ifindex)
{
	int ret = -1;
	struct interface *iface;
	struct zebra_if *zif;

	iface = if_lookup_by_index(*ifindex, zvrf->vrf->vrf_id);
	if (iface && iface->info) {
		zif = iface->info;
		zif->ra_rcvd++;
		ret = 0;
	}
	return ret;
}

static int rtadv_recv_packet(struct zebra_vrf *zvrf, int sock, uint8_t *buf,
			     int buflen, struct sockaddr_in6 *from,
			     ifindex_t *ifindex, int *hoplimit)
{
	int ret;
	struct msghdr msg;
	struct iovec iov;
	struct cmsghdr *cmsgptr;
	struct in6_addr dst;

	char adata[1024];

	/* Fill in message and iovec. */
	memset(&msg, 0, sizeof(msg));
	msg.msg_name = (void *)from;
	msg.msg_namelen = sizeof(struct sockaddr_in6);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = (void *)adata;
	msg.msg_controllen = sizeof(adata);
	iov.iov_base = buf;
	iov.iov_len = buflen;

	/* If recvmsg fail return minus value. */
	ret = recvmsg(sock, &msg, 0);
	if (ret < 0)
		return ret;

	for (cmsgptr = CMSG_FIRSTHDR(&msg); cmsgptr != NULL;
	     cmsgptr = CMSG_NXTHDR(&msg, cmsgptr)) {
		/* I want interface index which this packet comes from. */
		if (cmsgptr->cmsg_level == IPPROTO_IPV6
		    && cmsgptr->cmsg_type == IPV6_PKTINFO) {
			struct in6_pktinfo *ptr;

			ptr = (struct in6_pktinfo *)CMSG_DATA(cmsgptr);
			*ifindex = ptr->ipi6_ifindex;
			memcpy(&dst, &ptr->ipi6_addr, sizeof(ptr->ipi6_addr));
		}

		/* Incoming packet's hop limit. */
		if (cmsgptr->cmsg_level == IPPROTO_IPV6
		    && cmsgptr->cmsg_type == IPV6_HOPLIMIT) {
			int *hoptr = (int *)CMSG_DATA(cmsgptr);
			*hoplimit = *hoptr;
		}
	}

	rtadv_increment_received(zvrf, ifindex);
	return ret;
}

#define RTADV_MSG_SIZE 4096

/*
 * Find the flush entry for a prefix, or NULL.  prefix_cmp() masks both sides,
 * so a caller need not pre-mask the lookup key.
 */
static struct rtadv_flush *rtadv_flush_find(struct zebra_if *zif, const struct prefix_ipv6 *p)
{
	uint8_t i;

	for (i = 0; i < zif->rtadv.flush_count; i++)
		if (prefix_cmp(&zif->rtadv.flush[i].prefix, p) == 0)
			return &zif->rtadv.flush[i];

	return NULL;
}

/*
 * One bit per flush slot, so the cap cannot grow past the width of the
 * bitmask without the extra entries being silently dropped from it.
 */
_Static_assert(RTADV_MAX_FLUSH_PREFIXES <= 16,
	       "flush bitmask is uint16_t; widen it before raising the cap");

/*
 * Charge one of a burst's RAs against the flush entries whose option it
 * carried, then drop the ones that are finished.  A failed send reports none,
 * so a transient sendmsg() failure cannot burn a prefix's remaining RAs.
 */
static void rtadv_flush_consume(struct zebra_if *zif, uint16_t sent)
{
	uint8_t i, keep = 0;

	for (i = 0; i < zif->rtadv.flush_count; i++)
		if ((sent & (1U << i)) && zif->rtadv.flush[i].remaining)
			zif->rtadv.flush[i].remaining--;

	/* Compact in a second pass: indices in @sent must stay valid above. */
	for (i = 0; i < zif->rtadv.flush_count; i++) {
		if (!zif->rtadv.flush[i].remaining)
			continue;
		if (keep != i)
			zif->rtadv.flush[keep] = zif->rtadv.flush[i];
		keep++;
	}

	zif->rtadv.flush_count = keep;
}

/*
 * Bring what is left of each burst whose option an RA carried down to @max.
 * No entry is retired.
 */
static void rtadv_flush_limit(struct zebra_if *zif, uint16_t sent, uint8_t max)
{
	uint8_t i;

	for (i = 0; i < zif->rtadv.flush_count; i++)
		if ((sent & (1U << i)) && zif->rtadv.flush[i].remaining > max)
			zif->rtadv.flush[i].remaining = max;
}

/* The L, A and R bits of a prefix's information option. */
static uint8_t rtadv_prefix_flags(const struct rtadv_prefix *rprefix)
{
	uint8_t flags = 0;

	if (rprefix->AdvOnLinkFlag)
		flags |= ND_OPT_PI_FLAG_ONLINK;
	if (rprefix->AdvAutonomousFlag)
		flags |= ND_OPT_PI_FLAG_AUTO;
	if (rprefix->AdvRouterAddressFlag)
		flags |= ND_OPT_PI_FLAG_RADDR;

	return flags;
}

/*
 * Send router advertisement packet.  Returns the flush entries whose option
 * went out in it, none if the send failed.
 */
static uint16_t rtadv_send_packet(int sock, struct interface *ifp,
				  enum ipv6_nd_suppress_ra_status stop)
{
	struct msghdr msg = { 0 };
	struct iovec iov = { 0 };
	struct cmsghdr *cmsgptr;
	struct in6_pktinfo *pkt;
	struct sockaddr_in6 addr = { 0 };
	unsigned char buf[RTADV_MSG_SIZE] = { 0 };
	char adata[RTADV_ADATA_SIZE] = { 0 };

	struct nd_router_advert *rtadv;
	int ret;
	int len = 0;
	struct zebra_if *zif;
	struct rtadv_prefix *rprefix;
	uint8_t all_nodes_addr[] = {0xff, 0x02, 0, 0, 0, 0, 0, 0,
				    0,    0,    0, 0, 0, 0, 0, 1};
	struct listnode *node;
	uint16_t pkt_RouterLifetime;
	/* Which flush entries got a prefix option into this packet. */
	uint16_t flush_done = 0;
	uint8_t fidx;
	bool flush_only;

	/* Logging of packet. */
	if (IS_ZEBRA_DEBUG_PACKET)
		zlog_debug("%s(%s:%u): Tx RA, socket %u", ifp->name,
			   ifp->vrf->name, ifp->ifindex, sock);

	/* Fill in sockaddr_in6. */
	memset(&addr, 0, sizeof(struct sockaddr_in6));
	addr.sin6_family = AF_INET6;
#ifdef SIN6_LEN
	addr.sin6_len = sizeof(struct sockaddr_in6);
#endif /* SIN6_LEN */
	addr.sin6_port = htons(IPPROTO_ICMPV6);
	IPV6_ADDR_COPY(&addr.sin6_addr, all_nodes_addr);

	/* Fetch interface information. */
	zif = ifp->info;

	/*
	 * RAs are off on the interface and the flush queue still owes this RA.
	 * It repeats the header of the suppress RA and carries the prefix
	 * options of the queue alone, with the flags they had in that RA.  No
	 * RA follows that would take a setting back, so it has no option that
	 * the configuration supplies.  Its link-layer address option is the
	 * one of the interface as it is now.  The suppress RA itself is made
	 * while AdvSendAdvertisements is still set, with every option.
	 */
	flush_only = (stop == RA_SUPPRESS && !zif->rtadv.AdvSendAdvertisements);

	/*
	 * Flush a deferred LL retraction (link is up now).  It sends nothing
	 * while RAs are off, so the address waits for them to come back on.
	 */
	if (zif->rtadv.AdvSendAdvertisements && !IN6_IS_ADDR_UNSPECIFIED(&zif->rtadv.retract_ll)) {
		struct in6_addr ll = zif->rtadv.retract_ll;

		memset(&zif->rtadv.retract_ll, 0, sizeof(ll));
		rtadv_retract_router(zif, &ll);
	}

	/* Make router advertisement message. */
	rtadv = (struct nd_router_advert *)buf;

	rtadv->nd_ra_type = ND_ROUTER_ADVERT;
	rtadv->nd_ra_code = 0;
	rtadv->nd_ra_cksum = 0;

	rtadv->nd_ra_curhoplimit = zif->rtadv.AdvCurHopLimit;

	/* RFC4191: Default Router Preference is 0 if Router Lifetime is 0. */
	rtadv->nd_ra_flags_reserved = zif->rtadv.AdvDefaultLifetime == 0
					      ? 0
					      : zif->rtadv.DefaultPreference;
	rtadv->nd_ra_flags_reserved <<= 3;

	if (zif->rtadv.AdvManagedFlag)
		rtadv->nd_ra_flags_reserved |= ND_RA_FLAG_MANAGED;
	if (zif->rtadv.AdvOtherConfigFlag)
		rtadv->nd_ra_flags_reserved |= ND_RA_FLAG_OTHER;
	if (zif->rtadv.AdvHomeAgentFlag)
		rtadv->nd_ra_flags_reserved |= ND_RA_FLAG_HOME_AGENT;
	/* Note that according to Neighbor Discovery (RFC 4861 [18]),
	 * AdvDefaultLifetime is by default based on the value of
	 * MaxRtrAdvInterval.  AdvDefaultLifetime is used in the Router Lifetime
	 * field of Router Advertisements.  Given that this field is expressed
	 * in seconds, a small MaxRtrAdvInterval value can result in a zero
	 * value for this field.  To prevent this, routers SHOULD keep
	 * AdvDefaultLifetime in at least one second, even if the use of
	 * MaxRtrAdvInterval would result in a smaller value. -- RFC6275, 7.5 */
	pkt_RouterLifetime =
		zif->rtadv.AdvDefaultLifetime != -1
			? zif->rtadv.AdvDefaultLifetime
			: MAX(1, 0.003 * zif->rtadv.MaxRtrAdvInterval);

	/* send RA lifetime of 0 before stopping. rfc4861/6.2.5 */
	rtadv->nd_ra_router_lifetime =
		(stop == RA_SUPPRESS) ? htons(0) : htons(pkt_RouterLifetime);
	rtadv->nd_ra_reachable = htonl(zif->rtadv.AdvReachableTime);
	rtadv->nd_ra_retransmit = htonl(zif->rtadv.AdvRetransTimer);

	if (flush_only)
		*rtadv = zif->rtadv.suppress_hdr;
	else if (stop == RA_SUPPRESS)
		zif->rtadv.suppress_hdr = *rtadv;

	len = sizeof(struct nd_router_advert);

	/* If both the Home Agent Preference and Home Agent Lifetime are set to
	 * their default values specified above, this option SHOULD NOT be
	 * included in the Router Advertisement messages sent by this home
	 * agent. -- RFC6275, 7.4 */
	if (!flush_only && zif->rtadv.AdvHomeAgentFlag &&
	    (zif->rtadv.HomeAgentPreference || zif->rtadv.HomeAgentLifetime != -1)) {
		struct nd_opt_homeagent_info *ndopt_hai =
			(struct nd_opt_homeagent_info *)(buf + len);
		ndopt_hai->nd_opt_hai_type = ND_OPT_HA_INFORMATION;
		ndopt_hai->nd_opt_hai_len = 1;
		ndopt_hai->nd_opt_hai_reserved = 0;
		ndopt_hai->nd_opt_hai_preference =
			htons(zif->rtadv.HomeAgentPreference);
		/* 16-bit unsigned integer.  The lifetime associated with the
		 * home
		 * agent in units of seconds.  The default value is the same as
		 * the
		 * Router Lifetime, as specified in the main body of the Router
		 * Advertisement.  The maximum value corresponds to 18.2 hours.
		 * A
		 * value of 0 MUST NOT be used. -- RFC6275, 7.5 */
		ndopt_hai->nd_opt_hai_lifetime =
			htons(zif->rtadv.HomeAgentLifetime != -1
				      ? zif->rtadv.HomeAgentLifetime
				      : MAX(1, pkt_RouterLifetime) /* 0 is OK
								      for RL,
								      but not
								      for HAL*/
			      );
		len += sizeof(struct nd_opt_homeagent_info);
	}

	if (!flush_only && zif->rtadv.AdvIntervalOption) {
		struct nd_opt_adv_interval *ndopt_adv =
			(struct nd_opt_adv_interval *)(buf + len);
		ndopt_adv->nd_opt_ai_type = ND_OPT_ADV_INTERVAL;
		ndopt_adv->nd_opt_ai_len = 1;
		ndopt_adv->nd_opt_ai_reserved = 0;
		ndopt_adv->nd_opt_ai_interval =
			htonl(zif->rtadv.MaxRtrAdvInterval);
		len += sizeof(struct nd_opt_adv_interval);
	}

	/*
	 * There is no limit on the number of configurable recursive DNS
	 * servers or search list entries, and flushed prefixes add options of
	 * their own. We don't want the RA message to exceed the link's MTU
	 * (risking fragmentation) or even blow the stack buffer allocated for
	 * it.
	 */
	size_t max_len = MIN(ifp->mtu6 - 40, sizeof(buf));

	/*
	 * Every pending flush goes in ahead of the advertised prefixes.  Behind
	 * them, an interface carrying enough prefixes to fill the packet would
	 * leave no room under max_len for some of the flush options, which is
	 * exactly the case the flush exists to handle.  The prefix loop below
	 * skips the ones that went in here.
	 *
	 * A flushed prefix this interface advertises keeps its own flags.  One
	 * it does not advertise is the mis-cabling case: a host moved to a new
	 * port still holds the old port's prefix, so the RA that retires it has
	 * to go out here, on the link the host is actually attached to.  That
	 * option needs the Autonomous flag or hosts ignore it for address
	 * autoconfiguration and the deprecation accomplishes nothing.
	 *
	 * The flush lifetimes go on the wire without touching the configured
	 * values, so the config stays authoritative and there is nothing to
	 * restore afterwards.
	 */
	for (fidx = 0; fidx < zif->rtadv.flush_count; fidx++) {
		struct rtadv_flush *flush = &zif->rtadv.flush[fidx];
		struct rtadv_prefix ref = {};
		struct nd_opt_prefix_info *pinfo;

		if (len + sizeof(struct nd_opt_prefix_info) > max_len) {
			zlog_err("%s(%s:%u): Tx RA: no room for flush of %pFX, prefix not retired",
				 ifp->name, ifp->vrf->name, ifp->ifindex,
				 (const struct prefix *)&flush->prefix);
			goto no_more_opts;
		}

		ref.prefix = flush->prefix;
		rprefix = rtadv_prefixes_find(zif->rtadv.prefixes, &ref);

		pinfo = (struct nd_opt_prefix_info *)(buf + len);

		pinfo->nd_opt_pi_type = ND_OPT_PREFIX_INFORMATION;
		pinfo->nd_opt_pi_len = 4;
		pinfo->nd_opt_pi_prefix_len = flush->prefix.prefixlen;
		if (!flush_only) {
			flush->flags = ND_OPT_PI_FLAG_ONLINK | ND_OPT_PI_FLAG_AUTO;
			if (rprefix)
				flush->flags = rtadv_prefix_flags(rprefix);
		}
		pinfo->nd_opt_pi_flags_reserved = flush->flags;
		pinfo->nd_opt_pi_valid_time = htonl(flush->AdvValidLifetime);
		pinfo->nd_opt_pi_preferred_time = htonl(flush->AdvPreferredLifetime);
		pinfo->nd_opt_pi_reserved2 = 0;

		IPV6_ADDR_COPY(&pinfo->nd_opt_pi_prefix, &flush->prefix.prefix);

		len += sizeof(struct nd_opt_prefix_info);
		flush_done |= 1U << fidx;

		if (IS_ZEBRA_DEBUG_SEND)
			zlog_debug("%s(%s:%u): Tx RA: flushing %s %pFX, valid %u preferred %u",
				   ifp->name, ifp->vrf->name, ifp->ifindex,
				   rprefix ? "advertised" : "unadvertised",
				   (const struct prefix *)&flush->prefix, flush->AdvValidLifetime,
				   flush->AdvPreferredLifetime);
	}

	/* Fill in prefix. */
	frr_each (rtadv_prefixes, zif->rtadv.prefixes, rprefix) {
		struct nd_opt_prefix_info *pinfo;

		/*
		 * A flush RA on an interface with RAs suppressed renews no
		 * prefix.  "clear ipv6 nd prefix" leaves its prefix
		 * configured, so once that burst is done a later RA of the
		 * queue would announce the prefix with its configured
		 * lifetimes again, and no RA follows to take that back.
		 */
		if (flush_only)
			break;

		/* Already went in above, with the flush lifetimes. */
		if (rtadv_flush_find(zif, &rprefix->prefix))
			continue;

		/* Flush options go in first, so the prefixes can run out of room too. */
		if (len + sizeof(struct nd_opt_prefix_info) > max_len) {
			zlog_warn("%s(%s:%u): Tx RA: prefix %pFX would exceed MTU, omitting it and the rest",
				  ifp->name, ifp->vrf->name, ifp->ifindex,
				  (const struct prefix *)&rprefix->prefix);
			goto no_more_opts;
		}

		pinfo = (struct nd_opt_prefix_info *)(buf + len);

		pinfo->nd_opt_pi_type = ND_OPT_PREFIX_INFORMATION;
		pinfo->nd_opt_pi_len = 4;
		pinfo->nd_opt_pi_prefix_len = rprefix->prefix.prefixlen;

		pinfo->nd_opt_pi_flags_reserved = rtadv_prefix_flags(rprefix);

		pinfo->nd_opt_pi_valid_time = htonl(rprefix->AdvValidLifetime);
		pinfo->nd_opt_pi_preferred_time =
			htonl(rprefix->AdvPreferredLifetime);
		pinfo->nd_opt_pi_reserved2 = 0;

		IPV6_ADDR_COPY(&pinfo->nd_opt_pi_prefix,
			       &rprefix->prefix.prefix);

		len += sizeof(struct nd_opt_prefix_info);
	}

	/* Hardware address. */
	if (ifp->hw_addr_len != 0) {
		size_t opt_len = ((ifp->hw_addr_len + 9) >> 3) << 3;

		if (len + opt_len > max_len) {
			zlog_warn("%s(%s:%u): Tx RA: link-layer address option would exceed MTU, omitting it",
				  ifp->name, ifp->vrf->name, ifp->ifindex);
			goto no_more_opts;
		}

		buf[len++] = ND_OPT_SOURCE_LINKADDR;

		/* Option length should be rounded up to next octet if
		   the link address does not end on an octet boundary. */
		buf[len++] = (ifp->hw_addr_len + 9) >> 3;

		memcpy(buf + len, ifp->hw_addr, ifp->hw_addr_len);
		len += ifp->hw_addr_len;

		/* Pad option to end on an octet boundary. */
		memset(buf + len, 0, -(ifp->hw_addr_len + 2) & 0x7);
		len += -(ifp->hw_addr_len + 2) & 0x7;
	}

	/*
	 * The MTU, DNS and NAT64 options can be new since RAs were suppressed,
	 * and an RA of the flush queue would be the first to announce them.
	 */
	if (flush_only)
		goto no_more_opts;

	/* MTU */
	if (zif->rtadv.AdvLinkMTU) {
		struct nd_opt_mtu *opt = (struct nd_opt_mtu *)(buf + len);

		if (len + sizeof(*opt) > max_len) {
			zlog_warn("%s(%s:%u): Tx RA: MTU option would exceed MTU, omitting it",
				  ifp->name, ifp->vrf->name, ifp->ifindex);
			goto no_more_opts;
		}

		opt->nd_opt_mtu_type = ND_OPT_MTU;
		opt->nd_opt_mtu_len = 1;
		opt->nd_opt_mtu_reserved = 0;
		opt->nd_opt_mtu_mtu = htonl(zif->rtadv.AdvLinkMTU);
		len += sizeof(struct nd_opt_mtu);
	}

	/* Recursive DNS servers */
	struct rtadv_rdnss *rdnss;

	for (ALL_LIST_ELEMENTS_RO(zif->rtadv.AdvRDNSSList, node, rdnss)) {
		size_t opt_len =
			sizeof(struct nd_opt_rdnss) + sizeof(struct in6_addr);

		if (len + opt_len > max_len) {
			zlog_warn(
				"%s(%s:%u): Tx RA: RDNSS option would exceed MTU, omitting it",
				ifp->name, ifp->vrf->name, ifp->ifindex);
			goto no_more_opts;
		}
		struct nd_opt_rdnss *opt = (struct nd_opt_rdnss *)(buf + len);

		opt->nd_opt_rdnss_type = ND_OPT_RDNSS;
		opt->nd_opt_rdnss_len = opt_len / 8;
		opt->nd_opt_rdnss_reserved = 0;
		opt->nd_opt_rdnss_lifetime = htonl(
			rdnss->lifetime_set
				? rdnss->lifetime
				: MAX(1, 0.003 * zif->rtadv.MaxRtrAdvInterval));

		len += sizeof(struct nd_opt_rdnss);

		IPV6_ADDR_COPY(buf + len, &rdnss->addr);
		len += sizeof(struct in6_addr);
	}

	/* DNS search list */
	struct rtadv_dnssl *dnssl;

	for (ALL_LIST_ELEMENTS_RO(zif->rtadv.AdvDNSSLList, node, dnssl)) {
		size_t opt_len = sizeof(struct nd_opt_dnssl)
				 + ((dnssl->encoded_len + 7) & ~7);

		if (len + opt_len > max_len) {
			zlog_warn(
				"%s(%u): Tx RA: DNSSL option would exceed MTU, omitting it",
				ifp->name, ifp->ifindex);
			goto no_more_opts;
		}
		struct nd_opt_dnssl *opt = (struct nd_opt_dnssl *)(buf + len);

		opt->nd_opt_dnssl_type = ND_OPT_DNSSL;
		opt->nd_opt_dnssl_len = opt_len / 8;
		opt->nd_opt_dnssl_reserved = 0;
		opt->nd_opt_dnssl_lifetime = htonl(
			dnssl->lifetime_set
				? dnssl->lifetime
				: MAX(1, 0.003 * zif->rtadv.MaxRtrAdvInterval));

		len += sizeof(struct nd_opt_dnssl);

		memcpy(buf + len, dnssl->encoded_name, dnssl->encoded_len);
		len += dnssl->encoded_len;

		/* Zero-pad to 8-octet boundary */
		while (len % 8)
			buf[len++] = '\0';
	}

	struct pref64_adv *pref64_adv;

	frr_each (pref64_advs, zif->rtadv.pref64_advs, pref64_adv) {
		struct nd_opt_pref64__frr *opt;
		size_t opt_len = sizeof(*opt);
		uint16_t lifetime_plc;

		if (len + opt_len > max_len) {
			zlog_warn("%s(%u): Tx RA: NAT64 option would exceed MTU, omitting it",
				  ifp->name, ifp->ifindex);
			goto no_more_opts;
		}

		if (pref64_adv->lifetime == PREF64_LIFETIME_AUTO) {
			/* starting in msec, so won't fit in 16bit */
			unsigned lifetime;

			lifetime = zif->rtadv.MaxRtrAdvInterval * 3;
			lifetime += 999;
			lifetime /= 1000;

			if (lifetime > 65535)
				lifetime = 65535;

			lifetime_plc = lifetime;
		} else
			lifetime_plc = pref64_adv->lifetime;

		/* rounding up to 8 sec, cap at 16 bits, and clear PLC */
		lifetime_plc = MIN(lifetime_plc + 0x7, 0xffffU) & ~0x7U;
		lifetime_plc |= pref64_get_plc(&pref64_adv->p);

		opt = (struct nd_opt_pref64__frr *)(buf + len);
		memset(opt, 0, opt_len);

		opt->nd_opt_pref64_type = ND_OPT_PREF64;
		opt->nd_opt_pref64_len = opt_len / 8;
		opt->nd_opt_pref64_lifetime_plc = htons(lifetime_plc);
		memcpy(opt->nd_opt_pref64_prefix, &pref64_adv->p.prefix,
		       sizeof(opt->nd_opt_pref64_prefix));

		len += opt_len;
	}

no_more_opts:

	msg.msg_name = (void *)&addr;
	msg.msg_namelen = sizeof(struct sockaddr_in6);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = (void *)adata;
	msg.msg_controllen = CMSG_SPACE(sizeof(struct in6_pktinfo));
	msg.msg_flags = 0;
	iov.iov_base = buf;
	iov.iov_len = len;

	cmsgptr = CMSG_FIRSTHDR(&msg);
	cmsgptr->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
	cmsgptr->cmsg_level = IPPROTO_IPV6;
	cmsgptr->cmsg_type = IPV6_PKTINFO;

	pkt = (struct in6_pktinfo *)CMSG_DATA(cmsgptr);
	memset(&pkt->ipi6_addr, 0, sizeof(struct in6_addr));
	pkt->ipi6_ifindex = ifp->ifindex;

	ret = sendmsg(sock, &msg, 0);
	if (ret < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "%s(%u): Tx RA failed, socket %u error %d (%s)",
			     ifp->name, ifp->ifindex, sock, errno,
			     safe_strerror(errno));
	} else
		zif->ra_sent++;

	return ret < 0 ? 0 : flush_done;
}

static void rtadv_flush_timer(struct event *event);

/*
 * Schedule the next RA of a flush burst.  event_add_timer_msec() no-ops when
 * the timer is already pending, so a burst that is running simply picks up any
 * newly queued prefix on its next tick.
 */
static void rtadv_flush_arm(struct zebra_if *zif)
{
	event_add_timer_msec(zrouter.master, rtadv_flush_timer, zif->ifp, RTADV_FLUSH_PERIOD_MS,
			     &zif->rtadv.flush_timer);
}

/* Emit one RA now, if the interface is in a state to carry it. */
static void rtadv_flush_send_now(struct zebra_if *zif)
{
	struct zebra_vrf *zvrf;
	uint16_t sent;

	if (!if_is_operative(zif->ifp))
		return;

	zvrf = rtadv_interface_get_zvrf(zif->ifp);
	if (!zvrf || zvrf->rtadv.sock < 0)
		return;

	/*
	 * Never put a live Router Lifetime on a link whose RAs the operator
	 * has turned off.  RA_SUPPRESS still carries the prefix options that
	 * do the deprecating, with Router Lifetime 0.
	 */
	sent = rtadv_send_packet(zvrf->rtadv.sock, zif->ifp,
				 zif->rtadv.AdvSendAdvertisements ? RA_ENABLE : RA_SUPPRESS);

	/*
	 * Only the burst's own RAs count against it.  Periodic, fast-retransmit
	 * and solicited RAs carry the flush options as well, but charging them
	 * would let them use the burst up well inside the pacing.
	 */
	rtadv_flush_consume(zif, sent);
}

static void rtadv_flush_timer(struct event *event)
{
	struct interface *ifp = EVENT_ARG(event);
	struct zebra_if *zif = ifp->info;
	time_t now = monotime(NULL);
	uint8_t i, keep = 0;

	if (!zif)
		return;

	/*
	 * Drop entries past their backstop.  An entry is only charged once its
	 * prefix option reaches the wire, so one that never fits -- the RA is
	 * already at the MTU/buffer limit -- or whose sends keep failing would
	 * hold its slot indefinitely and emit stale zero-lifetime RAs if the
	 * prefix were later re-added.  Interface down clears the queue
	 * outright, so it does not rely on this.
	 */
	for (i = 0; i < zif->rtadv.flush_count; i++) {
		struct rtadv_flush *flush = &zif->rtadv.flush[i];

		if (flush->deadline <= now) {
			zlog_warn("%s(%s:%u): flush of %pFX expired with %u RA(s) unsent",
				  ifp->name, ifp->vrf->name, ifp->ifindex,
				  (const struct prefix *)&flush->prefix, flush->remaining);
			continue;
		}

		if (keep != i)
			zif->rtadv.flush[keep] = *flush;
		keep++;
	}
	zif->rtadv.flush_count = keep;

	if (!zif->rtadv.flush_count)
		return;

	rtadv_flush_send_now(zif);

	/* The send above may have retired the last entry. */
	if (zif->rtadv.flush_count)
		rtadv_flush_arm(zif);
}

/*
 * Queue a prefix to be flushed and start the burst.  Re-queueing a prefix that
 * is already in flight refreshes it instead of adding a duplicate, so repeated
 * invocations are idempotent.
 *
 * Returns false when this interface already has RTADV_MAX_FLUSH_PREFIXES in
 * flight.
 */
static bool rtadv_flush_enqueue(struct zebra_if *zif, const struct prefix_ipv6 *p, uint32_t valid,
				uint32_t preferred, uint8_t count, bool on_delete)
{
	struct rtadv_flush *flush;

	flush = rtadv_flush_find(zif, p);
	if (!flush) {
		if (zif->rtadv.flush_count >= RTADV_MAX_FLUSH_PREFIXES)
			return false;

		flush = &zif->rtadv.flush[zif->rtadv.flush_count++];
		flush->prefix = *p;
		/*
		 * str2prefix_ipv6() does not mask host bits and the option is
		 * copied verbatim onto the wire, so mask here.
		 */
		apply_mask_ipv6(&flush->prefix);
		flush->on_delete = true;
		flush->flags = ND_OPT_PI_FLAG_ONLINK | ND_OPT_PI_FLAG_AUTO;
	}

	/* Once the operator has cleared it, keep going even if the prefix comes back. */
	if (!on_delete)
		flush->on_delete = false;

	flush->AdvValidLifetime = valid;
	flush->AdvPreferredLifetime = preferred;
	flush->remaining = count;
	flush->deadline = monotime(NULL) + RTADV_FLUSH_DEADLINE_SECS;

	/* Send the first RA now, unless a running burst will pick this one up. */
	if (!event_is_scheduled(zif->rtadv.flush_timer))
		rtadv_flush_send_now(zif);

	if (zif->rtadv.flush_count)
		rtadv_flush_arm(zif);

	return true;
}

/* Abandon any in-flight flush on this interface. */
static void rtadv_flush_clear(struct zebra_if *zif)
{
	event_cancel(&zif->rtadv.flush_timer);
	zif->rtadv.flush_count = 0;
}

/* Stop deprecating a removed prefix that has been added back. */
static void rtadv_flush_cancel(struct zebra_if *zif, const struct prefix_ipv6 *p)
{
	struct rtadv_flush *flush = rtadv_flush_find(zif, p);
	uint8_t i;

	if (!flush || !flush->on_delete)
		return;

	i = flush - zif->rtadv.flush;
	zif->rtadv.flush_count--;
	memmove(flush, flush + 1, (zif->rtadv.flush_count - i) * sizeof(*flush));
	if (!zif->rtadv.flush_count)
		event_cancel(&zif->rtadv.flush_timer);

	/* Hosts may already have seen zero lifetimes for it, so resend the real ones. */
	if (zif->rtadv.AdvSendAdvertisements && zif->rtadv.MaxRtrAdvInterval >= 1000 &&
	    zif->rtadv.UseFastRexmit) {
		zif->rtadv.inFastRexmit = 1;
		zif->rtadv.NumFastReXmitsRemain = RTADV_NUM_FAST_REXMITS;
	}
}

/* RFC 4861 6.2.5: send up to MAX_FINAL_RTR_ADVERTISEMENTS (3) final RAs. */
#define RTADV_MAX_FINAL_RTR_ADVERTS 3

/*
 * Withdraw the default router we advertised from a just-removed link-local
 * (e.g. MAC changed to the anycast gateway): send final Router-Lifetime-0 RAs
 * sourced from the old LL (RFC 4861 6.2.5). The LL is already gone, so the send
 * needs FREEBIND + a bind to the egress interface, done on a throwaway socket
 * so it cannot disturb the shared RA socket / normal RAs on other ports.
 */
void rtadv_retract_router(struct zebra_if *zif, const struct in6_addr *lladdr)
{
	struct interface *ifp = zif->ifp;
	struct nd_router_advert ra = {};
	struct sockaddr_in6 addr = {};
	struct in6_pktinfo *pkt;
	struct msghdr msg = {};
	struct cmsghdr *cmsgptr;
	struct iovec iov;
	char adata[RTADV_ADATA_SIZE] = { 0 };
	uint8_t all_nodes_addr[] = { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
	struct zebra_vrf *zvrf;
	int sock = -1;
	int err = 0;
	int txerr = 0;
	int sent = 0;
	int i;

	/* Only interfaces advertising a router send RAs (RFC 4861 6). */
	if (!zif->rtadv.AdvSendAdvertisements)
		return;

	/* Link down (mid MAC-flip): defer to the next RA once it is up. */
	if (!if_is_operative(ifp)) {
		zif->rtadv.retract_ll = *lladdr;
		return;
	}

	zvrf = rtadv_interface_get_zvrf(ifp);
	if (!zvrf)
		return;

	/* Throwaway socket: keep FREEBIND + bind off the shared RA socket. */
	frr_with_privs (&zserv_privs) {
		sock = ns_socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6, zvrf->zns->ns_id);
		err = errno;
		if (sock >= 0) {
			setsockopt_ipv6_multicast_hops(sock, 255);
			setsockopt_ipv6_multicast_loop(sock, 0);
			setsockopt_ipv6_freebind(sock, 1);
			setsockopt_so_bindtodevice(sock, ifp->name);
		}
	}
	if (sock < 0) {
		flog_err_sys(EC_LIB_SOCKET, "%s(%u): retract RA socket: %s", ifp->name,
			     ifp->ifindex, safe_strerror(err));
		return;
	}

	ra.nd_ra_type = ND_ROUTER_ADVERT;
	ra.nd_ra_curhoplimit = zif->rtadv.AdvCurHopLimit;
	ra.nd_ra_router_lifetime = htons(0);

	addr.sin6_family = AF_INET6;
	addr.sin6_port = htons(IPPROTO_ICMPV6);
	IPV6_ADDR_COPY(&addr.sin6_addr, all_nodes_addr);

	iov.iov_base = &ra;
	iov.iov_len = sizeof(ra);
	msg.msg_name = &addr;
	msg.msg_namelen = sizeof(addr);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = adata;
	msg.msg_controllen = CMSG_SPACE(sizeof(struct in6_pktinfo));

	cmsgptr = CMSG_FIRSTHDR(&msg);
	cmsgptr->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
	cmsgptr->cmsg_level = IPPROTO_IPV6;
	cmsgptr->cmsg_type = IPV6_PKTINFO;
	pkt = (struct in6_pktinfo *)CMSG_DATA(cmsgptr);
	IPV6_ADDR_COPY(&pkt->ipi6_addr, lladdr); /* source = the removed LL */
	pkt->ipi6_ifindex = ifp->ifindex;

	/*
	 * The three finals are independent (RFC 4861 6.2.5), so a failed send
	 * is no reason to skip the ones after it.
	 */
	for (i = 0; i < RTADV_MAX_FINAL_RTR_ADVERTS; i++) {
		if (sendmsg(sock, &msg, 0) < 0)
			txerr = errno;
		else
			sent++;
	}
	if (sent == 0) {
		/*
		 * Retry anything transient. Abandoning a retraction is only
		 * right for a programming error, and that set is closed.
		 */
		if (txerr != EINVAL && txerr != EBADF && txerr != EAFNOSUPPORT) {
			zif->rtadv.retract_ll = *lladdr;
			if (IS_ZEBRA_DEBUG_PACKET)
				zlog_debug("%s(%u): retract RA deferred (%s), will retry",
					   ifp->name, ifp->ifindex, safe_strerror(txerr));
		} else
			flog_err_sys(EC_LIB_SOCKET,
				     "%s(%u): Tx retract RA (lifetime 0) src %pI6 failed: %s",
				     ifp->name, ifp->ifindex, lladdr, safe_strerror(txerr));
	} else if (IS_ZEBRA_DEBUG_PACKET)
		zlog_debug("%s(%u): Tx %d retract RA (lifetime 0) src %pI6", ifp->name,
			   ifp->ifindex, sent, lladdr);

	close(sock);
}

static void start_icmpv6_join_timer(struct event *event)
{
	struct interface *ifp = EVENT_ARG(event);
	struct zebra_if *zif = ifp->info;
	struct zebra_vrf *zvrf = rtadv_interface_get_zvrf(ifp);

	if (if_join_all_router(zvrf->rtadv.sock, ifp)) {
		/*Wait random amount of time between 1 ms to ICMPV6_JOIN_TIMER_EXP_MS ms*/
		int random_ms = (frr_weak_random() % ICMPV6_JOIN_TIMER_EXP_MS) + 1;
		event_add_timer_msec(zrouter.master, start_icmpv6_join_timer, ifp, random_ms,
				     &zif->icmpv6_join_timer);
	}

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("Processing ICMPv6 join on interface %s(%s:%u)", ifp->name,
			   ifp->vrf->name, ifp->ifindex);
}

void process_rtadv(void *arg)
{
	struct interface *ifp = arg;
	struct zebra_if *zif = ifp->info;
	struct zebra_vrf *zvrf = rtadv_interface_get_zvrf(ifp);

	if (zif->rtadv.inFastRexmit && zif->rtadv.UseFastRexmit) {
		if (--zif->rtadv.NumFastReXmitsRemain <= 0)
			zif->rtadv.inFastRexmit = 0;

		if (IS_ZEBRA_DEBUG_SEND)
			zlog_debug("Doing fast RA Rexmit on interface %s(%s:%u)", ifp->name,
				   ifp->vrf->name, ifp->ifindex);

		rtadv_send_packet(zvrf->rtadv.sock, ifp, RA_ENABLE);
	} else {
		zif->rtadv.AdvIntervalTimer -= RTADV_TIMER_WHEEL_PERIOD_MS;
		/* Wait at least AdvIntervalTimer time before sending next RA
		 * AdvIntervalTimer can go negative, when ra_wheel timer expiry
		 * interval is not a multiple of AdvIntervalTimer. Say ra_wheel
		 * expiry time is 10 ms and, AdvIntervalTimer == 1005 ms. Allowing 
		 * AdvIntervalTimer to go negative and checking, guarantees that
		 * we have waited Wait at least AdvIntervalTimer, so RA can be
		 * sent now.
		*/
		if (zif->rtadv.AdvIntervalTimer <= 0) {
			zif->rtadv.AdvIntervalTimer = zif->rtadv.MaxRtrAdvInterval;
			if (IS_ZEBRA_DEBUG_SEND)
				zlog_debug("Doing regular RA Rexmit on interface %s(%s:%u)",
					   ifp->name, ifp->vrf->name, ifp->ifindex);

			rtadv_send_packet(zvrf->rtadv.sock, ifp, RA_ENABLE);
		}
	}
}

static void rtadv_timer(struct event *event)
{
	struct zebra_vrf *zvrf = EVENT_ARG(event);
	struct vrf *vrf;
	struct interface *ifp;
	struct zebra_if *zif;
	int period;

	zvrf->rtadv.ra_timer = NULL;
	if (adv_if_list_count(&zvrf->rtadv.adv_msec_if) == 0) {
		period = 1000; /* 1 s */
		rtadv_event(zvrf, RTADV_TIMER, 1 /* 1 s */);
	} else {
		period = 10; /* 10 ms */
		rtadv_event(zvrf, RTADV_TIMER_MSEC, 10 /* 10 ms */);
	}

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id)
		FOR_ALL_INTERFACES (vrf, ifp) {
			if (if_is_loopback(ifp) || !if_is_operative(ifp) ||
			    IS_ZEBRA_IF_BRIDGE_SLAVE(ifp) ||
			    !connected_get_linklocal(ifp) ||
			    (vrf_is_backend_netns() &&
			     ifp->vrf->vrf_id != zvrf->vrf->vrf_id))
				continue;

			zif = ifp->info;

			if (zif->rtadv.AdvSendAdvertisements) {
				if (zif->rtadv.inFastRexmit
				    && zif->rtadv.UseFastRexmit) {
					/* We assume we fast rexmit every sec so
					 * no
					 * additional vars */
					if (--zif->rtadv.NumFastReXmitsRemain
					    <= 0)
						zif->rtadv.inFastRexmit = 0;

					if (IS_ZEBRA_DEBUG_SEND)
						zlog_debug(
							"Fast RA Rexmit on interface %s(%s:%u)",
							ifp->name,
							ifp->vrf->name,
							ifp->ifindex);

					rtadv_send_packet(zvrf->rtadv.sock, ifp,
							  RA_ENABLE);
				} else {
					zif->rtadv.AdvIntervalTimer -= period;
					if (zif->rtadv.AdvIntervalTimer <= 0) {
						/* FIXME: using
						   MaxRtrAdvInterval each
						   time isn't what section
						   6.2.4 of RFC4861 tells to do.
						   */
						zif->rtadv.AdvIntervalTimer =
							zif->rtadv
								.MaxRtrAdvInterval;
						rtadv_send_packet(
							zvrf->rtadv.sock, ifp,
							RA_ENABLE);
					}
				}
			}
		}
}

static void rtsolicit_increment_received(struct zebra_if *zif)
{
	if (zif)
		zif->rs_rcvd++;
}

static void rtadv_process_solicit(struct interface *ifp)
{
	struct zebra_vrf *zvrf;
	struct zebra_if *zif;

	zvrf = rtadv_interface_get_zvrf(ifp);
	assert(zvrf);
	zif = ifp->info;

	rtsolicit_increment_received(zif);
	/*
	 * If FastRetransmit is enabled, send the RA immediately.
	 * If not enabled but it has been more than MIN_DELAY_BETWEEN_RAS
	 * (3 seconds) since the last RA was sent, send it now and reset
	 * the timer to start at the max (configured) again.
	 * If not enabled and it is less than 3 seconds since the last
	 * RA packet was sent, set the timer for 3 seconds so the next
	 * one will be sent with a minimum of 3 seconds between RAs.
	 * RFC4861 sec 6.2.6
	 */
	if ((zif->rtadv.UseFastRexmit)
	    || (zif->rtadv.AdvIntervalTimer <=
		(zif->rtadv.MaxRtrAdvInterval - MIN_DELAY_BETWEEN_RAS))) {
		rtadv_send_packet(zvrf->rtadv.sock, ifp, RA_ENABLE);
		zif->rtadv.AdvIntervalTimer = zif->rtadv.MaxRtrAdvInterval;
	} else
		zif->rtadv.AdvIntervalTimer = MIN_DELAY_BETWEEN_RAS;
}

static const char *rtadv_optionalhdr2str(uint8_t opt_type)
{
	switch (opt_type) {
	case ND_OPT_SOURCE_LINKADDR:
		return "Optional Source Link Address";
	case ND_OPT_TARGET_LINKADDR:
		return "Optional Target Link Address";
	case ND_OPT_PREFIX_INFORMATION:
		return "Optional Prefix Information";
	case ND_OPT_REDIRECTED_HEADER:
		return "Optional Redirected Header";
	case ND_OPT_MTU:
		return "Optional MTU";
	case ND_OPT_RTR_ADV_INTERVAL:
		return "Optional Advertisement Interval";
	case ND_OPT_HOME_AGENT_INFO:
		return "Optional Home Agent Information";
	}

	return "Unknown Optional Type";
}

/*
 * This function processes optional attributes off of
 * end of a RA packet received.  At this point in
 * time we only care about this in one situation
 * which is when a interface does not have a LL
 * v6 address.  We still need to be able to install
 * the mac address for v4 to v6 resolution
 *
 * Returns false when an option is malformed, in which case RFC 4861 4.6
 * says the whole message is invalid and the caller should drop it.
 */
static bool rtadv_process_optional(uint8_t *optional, unsigned int len,
				   struct interface *ifp,
				   struct sockaddr_in6 *addr)
{
	char *mac;

	while (len >= sizeof(struct nd_opt_hdr)) {
		struct nd_opt_hdr *opt_hdr = (struct nd_opt_hdr *)optional;
		unsigned int opt_len = 8 * opt_hdr->nd_opt_len;

		/*
		 * RFC 4861 4.6 options are a multiple of 8 octets and never
		 * zero. A zero length would spin here forever, and a length
		 * past the bytes we received would wrap the unsigned counter
		 * below and keep reading off the end of the packet buffer.
		 * Either way the option framing is broken, so report the
		 * message as invalid.
		 */
		if (opt_len == 0 || opt_len > len)
			return false;

		switch(opt_hdr->nd_opt_type) {
		case ND_OPT_SOURCE_LINKADDR:
			mac = (char *)(optional+2);
			if_nbr_mac_to_ipv4ll_neigh_update(ifp, mac,
							  &addr->sin6_addr, 1);
			break;
		default:
			if (IS_ZEBRA_DEBUG_PACKET)
				zlog_debug(
					"%s:Received Packet with optional Header type %s(%u) that is being ignored",
					__func__,
					rtadv_optionalhdr2str(
						opt_hdr->nd_opt_type),
					opt_hdr->nd_opt_type);
			break;
		}

		len -= opt_len;
		optional += opt_len;
	}

	return true;
}

static void rtadv_process_advert(uint8_t *msg, unsigned int len,
				 struct interface *ifp,
				 struct sockaddr_in6 *addr)
{
	struct nd_router_advert *radvert;
	char addr_str[INET6_ADDRSTRLEN];
	struct zebra_if *zif;
	struct prefix p;

	zif = ifp->info;

	inet_ntop(AF_INET6, &addr->sin6_addr, addr_str, INET6_ADDRSTRLEN);

	if (len < sizeof(struct nd_router_advert)) {
		if (IS_ZEBRA_DEBUG_PACKET)
			zlog_debug(
				"%s(%s:%u): Rx RA with invalid length %d from %s",
				ifp->name, ifp->vrf->name, ifp->ifindex, len,
				addr_str);
		return;
	}

	if (!IN6_IS_ADDR_LINKLOCAL(&addr->sin6_addr)) {
		if (!rtadv_process_optional(msg + sizeof(struct nd_router_advert),
					    len - sizeof(struct nd_router_advert),
					    ifp, addr)) {
			if (IS_ZEBRA_DEBUG_PACKET)
				zlog_debug(
					"%s(%s:%u): Rx RA with invalid option, dropping message from %s",
					ifp->name, ifp->vrf->name, ifp->ifindex,
					addr_str);
			return;
		}
		if (IS_ZEBRA_DEBUG_PACKET)
			zlog_debug(
				"%s(%s:%u): Rx RA with non-linklocal source address from %s",
				ifp->name, ifp->vrf->name, ifp->ifindex,
				addr_str);
		return;
	}

	radvert = (struct nd_router_advert *)msg;

#define SIXHOUR2USEC (int64_t)6 * 60 * 60 * 1000000

	if ((radvert->nd_ra_curhoplimit && zif->rtadv.AdvCurHopLimit) &&
	    (radvert->nd_ra_curhoplimit != zif->rtadv.AdvCurHopLimit) &&
	    (monotime_since(&zif->rtadv.lastadvcurhoplimit, NULL) >
		     SIXHOUR2USEC ||
	     zif->rtadv.lastadvcurhoplimit.tv_sec == 0)) {
		flog_warn(
			EC_ZEBRA_RA_PARAM_MISMATCH,
			"%s(%u): Rx RA - our AdvCurHopLimit (%u) doesn't agree with %s (%u)",
			ifp->name, ifp->ifindex, zif->rtadv.AdvCurHopLimit,
			addr_str, radvert->nd_ra_curhoplimit);
		monotime(&zif->rtadv.lastadvcurhoplimit);
	}

	if ((radvert->nd_ra_flags_reserved & ND_RA_FLAG_MANAGED) &&
	    !zif->rtadv.AdvManagedFlag &&
	    (monotime_since(&zif->rtadv.lastadvmanagedflag, NULL) >
		     SIXHOUR2USEC ||
	     zif->rtadv.lastadvmanagedflag.tv_sec == 0)) {
		flog_warn(
			EC_ZEBRA_RA_PARAM_MISMATCH,
			"%s(%u): Rx RA - our AdvManagedFlag (%u) doesn't agree with %s (%u)",
			ifp->name, ifp->ifindex, zif->rtadv.AdvManagedFlag,
			addr_str,
			!!CHECK_FLAG(radvert->nd_ra_flags_reserved,
				     ND_RA_FLAG_MANAGED));
		monotime(&zif->rtadv.lastadvmanagedflag);
	}

	if ((radvert->nd_ra_flags_reserved & ND_RA_FLAG_OTHER) &&
	    !zif->rtadv.AdvOtherConfigFlag &&
	    (monotime_since(&zif->rtadv.lastadvotherconfigflag, NULL) >
		     SIXHOUR2USEC ||
	     zif->rtadv.lastadvotherconfigflag.tv_sec == 0)) {
		flog_warn(
			EC_ZEBRA_RA_PARAM_MISMATCH,
			"%s(%u): Rx RA - our AdvOtherConfigFlag (%u) doesn't agree with %s (%u)",
			ifp->name, ifp->ifindex, zif->rtadv.AdvOtherConfigFlag,
			addr_str,
			!!CHECK_FLAG(radvert->nd_ra_flags_reserved,
				     ND_RA_FLAG_OTHER));
		monotime(&zif->rtadv.lastadvotherconfigflag);
	}

	if ((radvert->nd_ra_reachable && zif->rtadv.AdvReachableTime) &&
	    (ntohl(radvert->nd_ra_reachable) != zif->rtadv.AdvReachableTime) &&
	    (monotime_since(&zif->rtadv.lastadvreachabletime, NULL) >
		     SIXHOUR2USEC ||
	     zif->rtadv.lastadvreachabletime.tv_sec == 0)) {
		flog_warn(
			EC_ZEBRA_RA_PARAM_MISMATCH,
			"%s(%u): Rx RA - our AdvReachableTime (%u) doesn't agree with %s (%u)",
			ifp->name, ifp->ifindex, zif->rtadv.AdvReachableTime,
			addr_str, ntohl(radvert->nd_ra_reachable));
		monotime(&zif->rtadv.lastadvreachabletime);
	}

	if ((radvert->nd_ra_retransmit && zif->rtadv.AdvRetransTimer) &&
	    (ntohl(radvert->nd_ra_retransmit) !=
	     (unsigned int)zif->rtadv.AdvRetransTimer) &&
	    (monotime_since(&zif->rtadv.lastadvretranstimer, NULL) >
		     SIXHOUR2USEC ||
	     zif->rtadv.lastadvretranstimer.tv_sec == 0)) {
		flog_warn(
			EC_ZEBRA_RA_PARAM_MISMATCH,
			"%s(%u): Rx RA - our AdvRetransTimer (%u) doesn't agree with %s (%u)",
			ifp->name, ifp->ifindex, zif->rtadv.AdvRetransTimer,
			addr_str, ntohl(radvert->nd_ra_retransmit));
		monotime(&zif->rtadv.lastadvretranstimer);
	}

	/* Create entry for neighbor if not known. */
	p.family = AF_INET6;
	IPV6_ADDR_COPY(&p.u.prefix6, &addr->sin6_addr);
	p.prefixlen = IPV6_MAX_BITLEN;

	if (!nbr_connected_check(ifp, &p))
		nbr_connected_add_ipv6(ifp, &addr->sin6_addr);
}

void zebra_send_peer_ll_confirmation(struct zserv *client, struct interface *ifp)
{
	struct stream *s;

	if (!client || !ifp)
		return;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	zclient_create_header(s, ZEBRA_PEER_LL_CONFIRMATION, ifp->vrf->vrf_id);
	stream_putl(s, ifp->ifindex);
	stream_putw_at(s, 0, stream_get_endp(s));
	zserv_send_message(client, s);
}

void zebra_send_peer_ll_confirmation_on_peer_ra(struct interface *ifp)
{
	struct zserv *client;
	struct zebra_if *zif;

	if (!ifp || !ifp->info)
		return;

	zif = ifp->info;
	if (!CHECK_FLAG(zif->flags, ZIF_FLAG_STATIC_PEER_LL_WAITING))
		return;

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		if (client->synchronous)
			continue;
		if (client->proto != ZEBRA_ROUTE_STATIC)
			continue;
		zebra_send_peer_ll_confirmation(client, ifp);
	}

	SET_FLAG(zif->flags, ZIF_FLAG_STATIC_PEER_LL_CONFIRMED);
	UNSET_FLAG(zif->flags, ZIF_FLAG_STATIC_PEER_LL_WAITING);
}


static void rtadv_process_packet(uint8_t *buf, unsigned int len,
				 ifindex_t ifindex, int hoplimit,
				 struct sockaddr_in6 *from,
				 struct zebra_vrf *zvrf)
{
	struct icmp6_hdr *icmph;
	struct interface *ifp;
	struct zebra_if *zif;
	char addr_str[INET6_ADDRSTRLEN];

	inet_ntop(AF_INET6, &from->sin6_addr, addr_str, INET6_ADDRSTRLEN);

	/* Interface search. */
	ifp = if_lookup_by_index(ifindex, zvrf->vrf->vrf_id);
	if (ifp == NULL) {
		flog_warn(EC_ZEBRA_UNKNOWN_INTERFACE,
			  "RA/RS received on unknown IF %u from %s", ifindex,
			  addr_str);
		return;
	}

	if (IS_ZEBRA_DEBUG_PACKET)
		zlog_debug("%s(%s:%u): Rx RA/RS len %d from %s", ifp->name,
			   ifp->vrf->name, ifp->ifindex, len, addr_str);

	if (if_is_loopback(ifp))
		return;

	/* Check interface configuration. */
	zif = ifp->info;
	if (!zif->rtadv.AdvSendAdvertisements)
		return;

	/* ICMP message length check. */
	if (len < sizeof(struct icmp6_hdr)) {
		zlog_debug(
			"%s(%s:%u): Rx RA with Invalid ICMPV6 packet length %d",
			ifp->name, ifp->vrf->name, ifp->ifindex, len);
		return;
	}

	icmph = (struct icmp6_hdr *)buf;

	/* ICMP message type check. */
	if (icmph->icmp6_type != ND_ROUTER_SOLICIT
	    && icmph->icmp6_type != ND_ROUTER_ADVERT) {
		zlog_debug("%s(%s:%u): Rx RA - Unwanted ICMPV6 message type %d",
			   ifp->name, ifp->vrf->name, ifp->ifindex,
			   icmph->icmp6_type);
		return;
	}

	/* Hoplimit check. */
	if (hoplimit >= 0 && hoplimit != 255) {
		zlog_debug("%s(%s:%u): Rx RA - Invalid hoplimit %d", ifp->name,
			   ifp->vrf->name, ifp->ifindex, hoplimit);
		return;
	}

	/* Check ICMP message type. */
	if (icmph->icmp6_type == ND_ROUTER_SOLICIT)
		rtadv_process_solicit(ifp);
	else if (icmph->icmp6_type == ND_ROUTER_ADVERT) {
		rtadv_process_advert(buf, len, ifp, from);
		zebra_send_peer_ll_confirmation_on_peer_ra(ifp);
	}

	return;
}

static void rtadv_read(struct event *event)
{
	int sock;
	int len;
	uint8_t buf[RTADV_MSG_SIZE];
	struct sockaddr_in6 from;
	ifindex_t ifindex = 0;
	int hoplimit = -1;
	struct zebra_vrf *zvrf = EVENT_ARG(event);

	sock = EVENT_FD(event);
	zvrf->rtadv.ra_read = NULL;

	/* Register myself. */
	rtadv_event(zvrf, RTADV_READ, 0);

	len = rtadv_recv_packet(zvrf, sock, buf, sizeof(buf), &from, &ifindex,
				&hoplimit);

	if (len < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "RA/RS recv failed, socket %u error %s", sock,
			     safe_strerror(errno));
		return;
	}

	rtadv_process_packet(buf, (unsigned)len, ifindex, hoplimit, &from, zvrf);
}

static int rtadv_make_socket(ns_id_t ns_id)
{
	int sock = -1;
	int ret = 0;
	struct icmp6_filter filter;
	int error;

/* Limit receive buffer size to avoid unbounded growth under abnormal load */
/* 20MB provides enough headroom for RS/RA bursts while capping memory usage */
#define RTADV_RCVBUF_SIZE (20 * 1024 * 1024)

	frr_with_privs(&zserv_privs) {

		sock = ns_socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6, ns_id);
		/*
		 * with privs might set errno too if it fails save
		 * to the side
		 */
		error = errno;
	}

	if (sock < 0) {
		zlog_warn("RTADV socket for ns: %u failure to create: %s(%u)",
			  ns_id, safe_strerror(error), error);
		return -1;
	}

	/* Limit RTADV socket receive buffer */
	setsockopt_so_recvbuf(sock, RTADV_RCVBUF_SIZE);

	ret = setsockopt_ipv6_pktinfo(sock, 1);
	if (ret < 0) {
		zlog_warn("RTADV failure to set Packet Information");
		close(sock);
		return ret;
	}
	ret = setsockopt_ipv6_multicast_loop(sock, 0);
	if (ret < 0) {
		zlog_warn("RTADV failure to set multicast Loop detection");
		close(sock);
		return ret;
	}
	ret = setsockopt_ipv6_unicast_hops(sock, 255);
	if (ret < 0) {
		zlog_warn("RTADV failure to set maximum unicast hops");
		close(sock);
		return ret;
	}
	ret = setsockopt_ipv6_multicast_hops(sock, 255);
	if (ret < 0) {
		zlog_warn("RTADV failure to set maximum multicast hops");
		close(sock);
		return ret;
	}
	ret = setsockopt_ipv6_hoplimit(sock, 1);
	if (ret < 0) {
		zlog_warn("RTADV failure to set maximum incoming hop limit");
		close(sock);
		return ret;
	}

	ICMP6_FILTER_SETBLOCKALL(&filter);
	ICMP6_FILTER_SETPASS(ND_ROUTER_SOLICIT, &filter);
	ICMP6_FILTER_SETPASS(ND_ROUTER_ADVERT, &filter);

	ret = setsockopt(sock, IPPROTO_ICMPV6, ICMP6_FILTER, &filter,
			 sizeof(struct icmp6_filter));
	if (ret < 0) {
		zlog_info("ICMP6_FILTER set fail: %s", safe_strerror(errno));
		close(sock);
		return ret;
	}

	return sock;
}

static struct adv_if *adv_if_new(const char *name)
{
	struct adv_if *new;

	new = XCALLOC(MTYPE_ADV_IF, sizeof(struct adv_if));

	strlcpy(new->name, name, sizeof(new->name));

	return new;
}

static void adv_if_free(struct adv_if *adv_if)
{
	XFREE(MTYPE_ADV_IF, adv_if);
}

static bool adv_if_is_empty_internal(const struct adv_if_list_head *adv_if_head)
{
	return adv_if_list_count(adv_if_head) ? false : true;
}

static struct adv_if *adv_if_add_internal(struct adv_if_list_head *adv_if_head,
					  const char *name)
{
	struct adv_if adv_if_lookup = {};
	struct adv_if *adv_if = NULL;

	strlcpy(adv_if_lookup.name, name, sizeof(adv_if_lookup.name));
	adv_if = adv_if_list_find(adv_if_head, &adv_if_lookup);

	if (adv_if != NULL)
		return adv_if;

	adv_if = adv_if_new(adv_if_lookup.name);
	adv_if_list_add(adv_if_head, adv_if);

	return NULL;
}

static struct adv_if *adv_if_del_internal(struct adv_if_list_head *adv_if_head,
					  const char *name)
{
	struct adv_if adv_if_lookup = {};
	struct adv_if *adv_if = NULL;

	strlcpy(adv_if_lookup.name, name, sizeof(adv_if_lookup.name));
	adv_if = adv_if_list_find(adv_if_head, &adv_if_lookup);

	if (adv_if == NULL)
		return NULL;

	adv_if_list_del(adv_if_head, adv_if);

	return adv_if;
}

static void adv_if_clean_internal(struct adv_if_list_head *adv_if_head)
{
	struct adv_if *node = NULL;

	if (!adv_if_is_empty_internal(adv_if_head)) {
		frr_each_safe (adv_if_list, adv_if_head, node) {
			adv_if_list_del(adv_if_head, node);
			adv_if_free(node);
		}
	}

	adv_if_list_fini(adv_if_head);
}


/*
 * Add to list. On Success, return NULL, otherwise return already existing
 * adv_if.
 */
static struct adv_if *adv_if_add(struct zebra_vrf *zvrf, const char *name)
{
	struct adv_if *adv_if = NULL;

	adv_if = adv_if_add_internal(&zvrf->rtadv.adv_if, name);

	if (adv_if != NULL)
		return adv_if;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s: %s:%u IF %s count: %zu", __func__,
			   VRF_LOGNAME(vrf), zvrf_id(zvrf), name,
			   adv_if_list_count(&zvrf->rtadv.adv_if));
	}

	return NULL;
}

/*
 * Del from list. On Success, return the adv_if, otherwise return NULL. Caller
 * frees.
 */
static struct adv_if *adv_if_del(struct zebra_vrf *zvrf, const char *name)
{
	struct adv_if *adv_if = NULL;

	adv_if = adv_if_del_internal(&zvrf->rtadv.adv_if, name);

	if (adv_if == NULL)
		return NULL;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s: %s:%u IF %s count: %zu", __func__,
			   VRF_LOGNAME(vrf), zvrf_id(zvrf), name,
			   adv_if_list_count(&zvrf->rtadv.adv_if));
	}

	return adv_if;
}

static bool rtadv_if_events_active(struct interface *ifp)
{
	struct zebra_vrf *zvrf = rtadv_interface_get_zvrf(ifp);
	struct adv_if lookup = {};

	strlcpy(lookup.name, ifp->name, sizeof(lookup.name));
	return adv_if_list_find(&zvrf->rtadv.adv_if, &lookup) != NULL;
}

/*
 * Add to list. On Success, return NULL, otherwise return already existing
 * adv_if.
 */
static struct adv_if *adv_msec_if_add(struct zebra_vrf *zvrf, const char *name)
{
	struct adv_if *adv_if = NULL;

	adv_if = adv_if_add_internal(&zvrf->rtadv.adv_msec_if, name);

	if (adv_if != NULL)
		return adv_if;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s: %s:%u IF %s count: %zu", __func__,
			   VRF_LOGNAME(vrf), zvrf_id(zvrf), name,
			   adv_if_list_count(&zvrf->rtadv.adv_msec_if));
	}

	return NULL;
}

/*
 * Del from list. On Success, return the adv_if, otherwise return NULL. Caller
 * frees.
 */
static struct adv_if *adv_msec_if_del(struct zebra_vrf *zvrf, const char *name)
{
	struct adv_if *adv_if = NULL;

	adv_if = adv_if_del_internal(&zvrf->rtadv.adv_msec_if, name);

	if (adv_if == NULL)
		return NULL;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s: %s:%u IF %s count: %zu", __func__,
			   VRF_LOGNAME(vrf), zvrf_id(zvrf), name,
			   adv_if_list_count(&zvrf->rtadv.adv_msec_if));
	}

	return adv_if;
}

/* Clean adv_if list, called on vrf terminate */
static void adv_if_clean(struct zebra_vrf *zvrf)
{
	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s: %s:%u count: %zu -> 0", __func__,
			   VRF_LOGNAME(vrf), zvrf_id(zvrf),
			   adv_if_list_count(&zvrf->rtadv.adv_if));
	}

	adv_if_clean_internal(&zvrf->rtadv.adv_if);
}

/* Clean adv_msec_if list, called on vrf terminate */
static void adv_msec_if_clean(struct zebra_vrf *zvrf)
{
	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s: %s:%u count: %zu -> 0", __func__,
			   VRF_LOGNAME(vrf), zvrf_id(zvrf),
			   adv_if_list_count(&zvrf->rtadv.adv_msec_if));
	}

	adv_if_clean_internal(&zvrf->rtadv.adv_msec_if);
}

static struct rtadv_prefix *rtadv_prefix_new(void)
{
	return XCALLOC(MTYPE_RTADV_PREFIX, sizeof(struct rtadv_prefix));
}

static void rtadv_prefix_free(struct rtadv_prefix *rtadv_prefix)
{
	XFREE(MTYPE_RTADV_PREFIX, rtadv_prefix);
}

static struct rtadv_prefix *rtadv_prefix_get(struct rtadv_prefixes_head *list,
					     struct prefix_ipv6 *p)
{
	struct rtadv_prefix *rprefix, ref;

	ref.prefix = *p;

	rprefix = rtadv_prefixes_find(list, &ref);
	if (rprefix)
		return rprefix;

	rprefix = rtadv_prefix_new();
	memcpy(&rprefix->prefix, p, sizeof(struct prefix_ipv6));
	rtadv_prefixes_add(list, rprefix);

	return rprefix;
}

/*
 * Lifetimes for a prefix that named none of its own: "ipv6 nd prefix-lifetime"
 * when the interface has it, otherwise the RFC 4861 defaults.  Every path that
 * leaves a prefix unqualified comes through here, so the precedence rule lives
 * in one place.  An operator can therefore shorten a whole link without naming
 * each prefix, which is the mis-cabling case: the wrong prefix a host picked up
 * ages out on its own once it stops being advertised at that host.
 */
static void rtadv_prefix_inherit_lifetimes(struct zebra_if *zif, struct rtadv_prefix *rp)
{
	if (zif->rtadv.AdvPrefixLifetimeSet) {
		rp->AdvPreferredLifetime = zif->rtadv.AdvPrefixPreferredLifetime;
		rp->AdvValidLifetime = zif->rtadv.AdvPrefixValidLifetime;
	} else {
		rp->AdvPreferredLifetime = RTADV_PREFERRED_LIFETIME;
		rp->AdvValidLifetime = RTADV_VALID_LIFETIME;
	}
}

/*
 * A per-prefix lifetime leaf changed.  When the prefix no longer names its own
 * the interface-wide default has to be put back, otherwise removing an explicit
 * pair would silently leave the RFC values behind until the next re-stamp.
 */
void rtadv_prefix_lifetime_reeval(struct interface *ifp, struct rtadv_prefix *rprefix, bool named)
{
	struct zebra_if *zif = ifp->info;

	rprefix->AdvLifetimeSet = named;

	if (!named)
		rtadv_prefix_inherit_lifetimes(zif, rprefix);
}

/* Reset a prefix to what an address on the interface alone would give it. */
static void rtadv_prefix_set_defaults(struct zebra_if *zif, struct rtadv_prefix *rp)
{
	rp->AdvAutonomousFlag = 1;
	rp->AdvOnLinkFlag = 1;
	rp->AdvRouterAddressFlag = 0;
	rp->AdvLifetimeSet = false;

	rtadv_prefix_inherit_lifetimes(zif, rp);
}

static struct rtadv_prefix *rtadv_prefix_set(struct zebra_if *zif,
					     struct rtadv_prefix *rp)
{
	struct rtadv_prefix *rprefix;

	/* A prefix added back after removal must not keep being deprecated. */
	if (!rtadv_prefixes_find(zif->rtadv.prefixes, rp))
		rtadv_flush_cancel(zif, &rp->prefix);

	rprefix = rtadv_prefix_get(zif->rtadv.prefixes, &rp->prefix);

	/*
	 * Set parameters based on where the prefix is created.
	 * If auto-created based on kernel address addition, set the
	 * default values.  If created from a manual "ipv6 nd prefix"
	 * command, take the parameters from the manual command. Note
	 * that if the manual command exists, the default values will
	 * not overwrite the manual values.
	 */
	if (rp->AdvPrefixCreate == PREFIX_SRC_MANUAL) {
		if (rprefix->AdvPrefixCreate == PREFIX_SRC_AUTO)
			rprefix->AdvPrefixCreate = PREFIX_SRC_BOTH;
		else if (rprefix->AdvPrefixCreate != PREFIX_SRC_BOTH)
			rprefix->AdvPrefixCreate = PREFIX_SRC_MANUAL;

		rprefix->AdvAutonomousFlag = rp->AdvAutonomousFlag;
		rprefix->AdvOnLinkFlag = rp->AdvOnLinkFlag;
		rprefix->AdvRouterAddressFlag = rp->AdvRouterAddressFlag;
		rprefix->AdvLifetimeSet = rp->AdvLifetimeSet;
		if (rp->AdvLifetimeSet) {
			rprefix->AdvPreferredLifetime = rp->AdvPreferredLifetime;
			rprefix->AdvValidLifetime = rp->AdvValidLifetime;
		} else
			rtadv_prefix_inherit_lifetimes(zif, rprefix);
	} else if (rp->AdvPrefixCreate == PREFIX_SRC_AUTO) {
		if (rprefix->AdvPrefixCreate == PREFIX_SRC_MANUAL)
			rprefix->AdvPrefixCreate = PREFIX_SRC_BOTH;
		else if (rprefix->AdvPrefixCreate != PREFIX_SRC_BOTH) {
			rprefix->AdvPrefixCreate = PREFIX_SRC_AUTO;
			rtadv_prefix_set_defaults(zif, rprefix);
		}
	}

	return rprefix;
}

static void rtadv_prefix_reset(struct zebra_if *zif, struct rtadv_prefix *rp,
			       struct rtadv_prefix *rprefix, bool deprecate)
{
	struct rtadv_flush *flush;

	if (!rprefix)
		rprefix = rtadv_prefixes_find(zif->rtadv.prefixes, rp);

	if (rprefix != NULL) {

		/*
		 * When deleting an address from the list, need to take care
		 * it wasn't defined both automatically via kernel
		 * address addition as well as manually by vtysh cli. If both,
		 * we don't actually delete but may change the parameters
		 * back to default if a manually defined entry is deleted.
		 */
		if (rp->AdvPrefixCreate == PREFIX_SRC_MANUAL) {
			if (rprefix->AdvPrefixCreate == PREFIX_SRC_BOTH) {
				rprefix->AdvPrefixCreate = PREFIX_SRC_AUTO;
				rtadv_prefix_set_defaults(zif, rprefix);
				return;
			} else if (rprefix->AdvPrefixCreate == PREFIX_SRC_AUTO)
				return;
		} else if (rp->AdvPrefixCreate == PREFIX_SRC_AUTO) {
			if (rprefix->AdvPrefixCreate == PREFIX_SRC_BOTH) {
				rprefix->AdvPrefixCreate = PREFIX_SRC_MANUAL;
				return;
			} else if (rprefix->AdvPrefixCreate == PREFIX_SRC_MANUAL) {
				/*
				 * The address might not be added, so jump
				 * out here.
				 */
				return;
			}
		}

		/*
		 * Before dropping a SLAAC prefix, tell hosts to stop using it:
		 * re-announce it with zero lifetimes for up to
		 * MAX_FINAL_RTR_ADVERTISEMENTS RAs (RFC 4861 6.2.5).  RA is
		 * unacknowledged multicast, so one packet is not enough -- a
		 * host that misses it keeps the address for the whole
		 * AdvValidLifetime, 30 days by default.
		 *
		 * The flush entry holds the prefix by value, so the burst
		 * carries on via the synthetic prefix-option path once the
		 * entry below has been freed.
		 *
		 * Only on a link that is advertising and operationally up,
		 * since nothing else can carry the burst.  Skipped on global
		 * RA cease (deprecate=false), which already signals
		 * router-lifetime 0 per RFC 4861 6.2.5.
		 */
		if (deprecate && zif->rtadv.AdvSendAdvertisements && if_is_operative(zif->ifp) &&
		    rprefix->AdvAutonomousFlag &&
		    !rtadv_flush_enqueue(zif, &rprefix->prefix, 0, 0, RTADV_MAX_FINAL_RTR_ADVERTS,
					 true))
			zlog_warn("%s(%s:%u): no room to deprecate %pFX before removal",
				  zif->ifp->name, zif->ifp->vrf->name, zif->ifp->ifindex,
				  (const struct prefix *)&rprefix->prefix);

		/*
		 * A flush of this prefix that was pending already may hold
		 * lifetimes above zero from "clear ipv6 nd prefix".  The
		 * interface serves the prefix no longer, so the RAs that flush
		 * still owes withdraw it.  They can leave after RAs are
		 * suppressed.  A global RA cease (deprecate=false) empties
		 * the list of an interface that keeps its addresses, so the
		 * lifetimes stay as they are there.
		 */
		flush = rtadv_flush_find(zif, &rprefix->prefix);
		if (flush && deprecate) {
			flush->AdvValidLifetime = 0;
			flush->AdvPreferredLifetime = 0;
		}

		rtadv_prefixes_del(zif->rtadv.prefixes, rprefix);
		rtadv_prefix_free(rprefix);
	}
}

struct rtadv_prefix *rtadv_add_prefix_manual(struct zebra_if *zif,
					     struct rtadv_prefix *rp)
{
	rp->AdvPrefixCreate = PREFIX_SRC_MANUAL;
	return rtadv_prefix_set(zif, rp);
}

void rtadv_delete_prefix_manual(struct zebra_if *zif,
				struct rtadv_prefix *rprefix)
{
	struct rtadv_prefix rp;

	rp.AdvPrefixCreate = PREFIX_SRC_MANUAL;

	rtadv_prefix_reset(zif, &rp, rprefix, true);
}

/*
 * Apply the interface-wide lifetimes to the prefixes already in the list.
 *
 * PREFIX_SRC_AUTO only.  A PREFIX_SRC_BOTH entry holds the values the operator
 * typed into "ipv6 nd prefix", and those are kept live by the per-leaf
 * northbound callbacks; re-stamping one here would put a lifetime on the wire
 * that running-config does not mention, with nothing able to explain the
 * difference.  An AUTO entry has no configuration to contradict.
 */
static void rtadv_prefix_lifetime_restamp(struct zebra_if *zif)
{
	struct rtadv_prefix *rprefix;

	frr_each (rtadv_prefixes, zif->rtadv.prefixes, rprefix) {
		/*
		 * A prefix that named its own lifetimes keeps them.  Everything
		 * else follows the interface, whether it came from an address
		 * on the link or from an "ipv6 nd prefix" line that left the
		 * lifetimes out: an operator setting an interface-wide default
		 * means it to cover the prefixes they did not qualify, and on a
		 * link where every prefix is configured explicitly the knob
		 * would otherwise reach nothing at all.
		 */
		if (rprefix->AdvLifetimeSet)
			continue;

		rtadv_prefix_inherit_lifetimes(zif, rprefix);
	}

	/*
	 * Nudge the next RA out rather than sending one from here.  frr-reload
	 * replays a value change as a delete followed by an add, so an inline
	 * send would put the RFC defaults on the wire in between the two.  The
	 * existing fast-retransmit counter is wheel-driven and coalesces the
	 * pair.  When fast retransmit is off the change simply appears on the
	 * next periodic RA, which is fine: nothing here is time critical.
	 */
	if (zif->rtadv.AdvSendAdvertisements && zif->rtadv.MaxRtrAdvInterval >= 1000 &&
	    zif->rtadv.UseFastRexmit) {
		zif->rtadv.inFastRexmit = 1;
		zif->rtadv.NumFastReXmitsRemain = RTADV_NUM_FAST_REXMITS;
	}
}

void rtadv_prefix_lifetime_set(struct interface *ifp, uint32_t valid, uint32_t preferred)
{
	struct zebra_if *zif = ifp->info;

	/*
	 * RFC 4861 6.2.1 wants a prefix to outlive a few advertisement
	 * intervals so a host that misses one does not drop the address.  Warn
	 * rather than reject: aggressively short lifetimes are the whole point
	 * of this knob, and 0 is legitimate for retiring a prefix outright.
	 */
	if (valid != 0 && valid < (uint32_t)(3 * (zif->rtadv.MaxRtrAdvInterval / 1000)))
		zlog_warn("%s: valid lifetime %u is under three ra-intervals (%d ms); a host missing two RAs will lose its address",
			  ifp->name, valid, zif->rtadv.MaxRtrAdvInterval);

	/*
	 * RFC 4862 5.5.3 floors the stored valid lifetime at two hours for an
	 * address a host already holds, so a shorter value only takes full
	 * effect for addresses formed after this point.
	 */
	if (valid != 0 && valid < 7200)
		zlog_warn("%s: valid lifetime %u is under two hours; hosts already holding an address will retain it for up to 7200 seconds (RFC 4862 5.5.3)",
			  ifp->name, valid);

	zif->rtadv.AdvPrefixValidLifetime = valid;
	zif->rtadv.AdvPrefixPreferredLifetime = preferred;
	zif->rtadv.AdvPrefixLifetimeSet = true;

	rtadv_prefix_lifetime_restamp(zif);
}

void rtadv_prefix_lifetime_reset(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;

	zif->rtadv.AdvPrefixLifetimeSet = false;
	zif->rtadv.AdvPrefixValidLifetime = RTADV_VALID_LIFETIME;
	zif->rtadv.AdvPrefixPreferredLifetime = RTADV_PREFERRED_LIFETIME;

	rtadv_prefix_lifetime_restamp(zif);
}

/* Add IPv6 prefixes learned from the kernel to the RA prefix list */
void rtadv_add_prefix(struct zebra_if *zif, const struct prefix_ipv6 *p)
{
	struct rtadv_prefix rp;

	rp.prefix = *p;
	apply_mask_ipv6(&rp.prefix);
	rp.AdvPrefixCreate = PREFIX_SRC_AUTO;
	rtadv_prefix_set(zif, &rp);
}

/* Delete IPv6 prefixes removed by the kernel from the RA prefix list */
void rtadv_delete_prefix(struct zebra_if *zif, const struct prefix *p)
{
	struct rtadv_prefix rp;
	struct connected *ifc;

	/*
	 * Another address on the interface may still be in this prefix.  The
	 * link still serves it then, so it stays advertised, and retiring it
	 * would deprecate the addresses hosts formed from it.  The address
	 * being deleted is still on the list at this point.
	 */
	frr_each (if_connected, zif->ifp->connected, ifc) {
		if (CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL) && prefix_cmp(ifc->address, p) == 0 &&
		    !prefix_same(ifc->address, p))
			return;
	}

	rp.prefix = *((struct prefix_ipv6 *)p);
	apply_mask_ipv6(&rp.prefix);
	rp.AdvPrefixCreate = PREFIX_SRC_AUTO;
	rtadv_prefix_reset(zif, &rp, NULL, true);
}

static void rtadv_start_interface_events(struct zebra_vrf *zvrf,
					 struct zebra_if *zif)
{
	struct adv_if *adv_if = NULL;

	if (zif->ifp->ifindex == IFINDEX_INTERNAL) {
		if (IS_ZEBRA_DEBUG_EVENT)
			zlog_debug(
				"%s(%s) has not configured an ifindex yet, delaying until we have one",
				zif->ifp->name, zvrf->vrf->name);
		return;
	}

	adv_if = adv_if_add(zvrf, zif->ifp->name);
	if (adv_if != NULL) {
		rtadv_send_packet(zvrf->rtadv.sock, zif->ifp, RA_ENABLE);
		return; /* Already added */
	}

	if (if_join_all_router(zvrf->rtadv.sock, zif->ifp)) {
		/*Failed to join on 1st attempt, wait random amount of time between 1 ms 
		 to ICMPV6_JOIN_TIMER_EXP_MS ms*/
		int random_ms = (frr_weak_random() % ICMPV6_JOIN_TIMER_EXP_MS) + 1;
		event_add_timer_msec(zrouter.master, start_icmpv6_join_timer, zif->ifp, random_ms,
				     &zif->icmpv6_join_timer);
	}

	if (adv_if_list_count(&zvrf->rtadv.adv_if) == 1)
		rtadv_event(zvrf, RTADV_START, 0);

	rtadv_send_packet(zvrf->rtadv.sock, zif->ifp, RA_ENABLE);
	wheel_add_item(zrouter.ra_wheel, zif->ifp);
}

void ipv6_nd_suppress_ra_set(struct interface *ifp,
			     enum ipv6_nd_suppress_ra_status status)
{
	struct zebra_if *zif;
	struct zebra_vrf *zvrf;
	struct adv_if *adv_if = NULL;
	uint16_t sent;

	zif = ifp->info;

	zvrf = rtadv_interface_get_zvrf(ifp);

	if (status == RA_SUPPRESS) {
		/* RA is currently enabled */
		if (zif->rtadv.AdvSendAdvertisements) {
			/* Try to delete from the ra wheel */
			wheel_remove_item(zrouter.ra_wheel, ifp);
			sent = rtadv_send_packet(zvrf->rtadv.sock, ifp, RA_SUPPRESS);
			/*
			 * A flush in flight carries on.  Clearing the queue
			 * here would lose a deprecation whose RAs have not
			 * reached the link, for the lifetime the hosts learnt.
			 *
			 * The suppress RA and the RAs of the flush timer all
			 * leave with Router Lifetime 0, and RFC 4861 6.2.5
			 * allows MAX_FINAL_RTR_ADVERTISEMENTS of those.  So a
			 * burst whose option went out in the suppress RA keeps
			 * one RA fewer than that at most, and the timer starts
			 * again from this RA: the next one follows a full
			 * flush period behind it (RFC 4861 6.2.6).  A burst
			 * with less left keeps all of it, since the RA the
			 * timer still owes is the one that covers a drop.
			 *
			 * When the send fails nothing is limited and the timer
			 * keeps its schedule, so the retry is not put off.
			 */
			rtadv_flush_limit(zif, sent, RTADV_MAX_FINAL_RTR_ADVERTS - 1);
			if (sent) {
				event_cancel(&zif->rtadv.flush_timer);
				rtadv_flush_arm(zif);
			}
			zif->rtadv.AdvSendAdvertisements = 0;
			zif->rtadv.AdvIntervalTimer = 0;

			adv_if = adv_if_del(zvrf, ifp->name);
			if (adv_if == NULL)
				return; /* Nothing to delete */

			adv_if_free(adv_if);

			if_leave_all_router(zvrf->rtadv.sock, ifp);

			if (adv_if_list_count(&zvrf->rtadv.adv_if) == 0)
				rtadv_event(zvrf, RTADV_STOP, 0);
		}
	} else {
		if (!zif->rtadv.AdvSendAdvertisements) {
			zif->rtadv.AdvSendAdvertisements = 1;
			zif->rtadv.AdvIntervalTimer = 0;
			if ((zif->rtadv.MaxRtrAdvInterval >= 1000)
			    && zif->rtadv.UseFastRexmit) {
				/*
				 * Enable Fast RA only when RA interval is in
				 * secs and Fast RA retransmit is enabled
				 */
				zif->rtadv.inFastRexmit = 1;
				zif->rtadv.NumFastReXmitsRemain =
					RTADV_NUM_FAST_REXMITS;
			}

			rtadv_start_interface_events(zvrf, zif);
		}
	}
}

void ipv6_nd_interval_set(struct interface *ifp, uint32_t interval)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_vrf *zvrf = rtadv_interface_get_zvrf(ifp);
	struct adv_if *adv_if;

	if (zif->rtadv.MaxRtrAdvInterval % 1000) {
		adv_if = adv_msec_if_del(zvrf, ifp->name);
		if (adv_if != NULL)
			adv_if_free(adv_if);
	}

	if (interval % 1000)
		(void)adv_msec_if_add(zvrf, ifp->name);

	zif->rtadv.MaxRtrAdvInterval = interval;
	zif->rtadv.MinRtrAdvInterval = 0.33 * interval;

	if (interval != RTADV_MAX_RTR_ADV_INTERVAL) {
		SET_FLAG(zif->rtadv.ra_configured, VTY_RA_INTERVAL_CONFIGURED);
		zif->rtadv.AdvIntervalTimer = 0;
	} else {
		if (CHECK_FLAG(zif->rtadv.ra_configured, BGP_RA_CONFIGURED))
			zif->rtadv.MaxRtrAdvInterval = 10000;

		UNSET_FLAG(zif->rtadv.ra_configured, VTY_RA_INTERVAL_CONFIGURED);
		zif->rtadv.AdvIntervalTimer = zif->rtadv.MaxRtrAdvInterval;
	}
}

/*
 * Handle client (BGP) message to enable or disable IPv6 RA on an interface.
 * Note that while the client could request RA on an interface on which the
 * operator has not enabled RA, RA won't be disabled upon client request
 * if the operator has explicitly enabled RA. The enable request can also
 * specify a RA interval (in seconds).
 */
static void zebra_interface_radv_set(ZAPI_HANDLER_ARGS, int enable)
{
	struct stream *s;
	ifindex_t ifindex;
	struct interface *ifp;
	struct zebra_if *zif;
	uint32_t ra_interval;

	s = msg;

	/* Get interface index and RA interval. */
	STREAM_GETL(s, ifindex);
	STREAM_GETL(s, ra_interval);

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s:%u: IF %u RA %s from client %s, interval %ums",
			   VRF_LOGNAME(vrf), zvrf_id(zvrf), ifindex,
			   enable ? "enable" : "disable",
			   zebra_route_string(client->proto), ra_interval);
	}

	/* Locate interface and check VRF match. */
	ifp = if_lookup_by_index(ifindex, zvrf->vrf->vrf_id);
	if (!ifp) {
		struct vrf *vrf = zvrf->vrf;

		flog_warn(EC_ZEBRA_UNKNOWN_INTERFACE,
			  "%s:%u: IF %u RA %s client %s - interface unknown",
			  VRF_LOGNAME(vrf), zvrf_id(zvrf), ifindex,
			  enable ? "enable" : "disable",
			  zebra_route_string(client->proto));
		return;
	}
	if (vrf_is_backend_netns() && ifp->vrf->vrf_id != zvrf_id(zvrf)) {
		zlog_debug(
			"%s:%u: IF %u RA %s client %s - VRF mismatch, IF VRF %u",
			ifp->vrf->name, zvrf_id(zvrf), ifindex,
			enable ? "enable" : "disable",
			zebra_route_string(client->proto), ifp->vrf->vrf_id);
		return;
	}

	zif = ifp->info;
	if (enable) {
		if (client->proto == ZEBRA_ROUTE_STATIC) {
			SET_FLAG(zif->flags, ZIF_FLAG_STATIC_PEER_LL_WAITING);
			UNSET_FLAG(zif->flags, ZIF_FLAG_STATIC_PEER_LL_CONFIRMED);
			ipv6_nd_suppress_ra_set(ifp, RA_ENABLE);
			if (ra_interval &&
			    (ra_interval * 1000) < (unsigned int)zif->rtadv.MaxRtrAdvInterval &&
			    !CHECK_FLAG(zif->rtadv.ra_configured, VTY_RA_INTERVAL_CONFIGURED))
				zif->rtadv.MaxRtrAdvInterval = ra_interval * 1000;
			return;
		}

		if (!CHECK_FLAG(zif->rtadv.ra_configured, BGP_RA_CONFIGURED))
			interfaces_configured_for_ra_from_bgp++;

		SET_FLAG(zif->rtadv.ra_configured, BGP_RA_CONFIGURED);
		ipv6_nd_suppress_ra_set(ifp, RA_ENABLE);
		if (ra_interval
		    && (ra_interval * 1000) < (unsigned int) zif->rtadv.MaxRtrAdvInterval
		    && !CHECK_FLAG(zif->rtadv.ra_configured,
				   VTY_RA_INTERVAL_CONFIGURED))
			zif->rtadv.MaxRtrAdvInterval = ra_interval * 1000;
	} else {
		if (client->proto == ZEBRA_ROUTE_STATIC) {
			UNSET_FLAG(zif->flags, ZIF_FLAG_STATIC_PEER_LL_WAITING);
			UNSET_FLAG(zif->flags, ZIF_FLAG_STATIC_PEER_LL_CONFIRMED);
			if (!CHECK_FLAG(zif->rtadv.ra_configured, VTY_RA_CONFIGURED) &&
			    !CHECK_FLAG(zif->rtadv.ra_configured, BGP_RA_CONFIGURED))
				ipv6_nd_suppress_ra_set(ifp, RA_SUPPRESS);
			return;
		}

		if (CHECK_FLAG(zif->rtadv.ra_configured, BGP_RA_CONFIGURED))
			interfaces_configured_for_ra_from_bgp--;

		UNSET_FLAG(zif->rtadv.ra_configured, BGP_RA_CONFIGURED);
		if (!CHECK_FLAG(zif->rtadv.ra_configured,
				VTY_RA_INTERVAL_CONFIGURED))
			zif->rtadv.MaxRtrAdvInterval =
				RTADV_MAX_RTR_ADV_INTERVAL;
		if (!CHECK_FLAG(zif->rtadv.ra_configured, VTY_RA_CONFIGURED))
			ipv6_nd_suppress_ra_set(ifp, RA_SUPPRESS);
	}
stream_failure:
	return;
}

/*
 * send router lifetime value of zero in RAs on this interface since we're
 * ceasing to advertise and want to let our neighbors know.
 * RFC 4861 section 6.2.5
 */
void rtadv_stop_ra(struct interface *ifp, bool if_down_event)
{
	struct zebra_if *zif;
	struct zebra_vrf *zvrf;
	struct adv_if *adv_if = NULL;

	/*Try to delete from ra wheels */
	wheel_remove_item(zrouter.ra_wheel, ifp);

	zif = ifp->info;
	zvrf = rtadv_interface_get_zvrf(ifp);
	adv_if = adv_if_del(zvrf, ifp->name);
	if (adv_if != NULL)
		adv_if_free(adv_if);

	/*Turn off event for ICMPv6 join*/
	event_cancel(&zif->icmpv6_join_timer);

	if (if_down_event) {
		/* No further RA can go out, so abandon any in-flight flush. */
		rtadv_flush_clear(zif);
		/* Nothing to do more, return */
		return;
	}

	if (zif->rtadv.AdvSendAdvertisements)
		rtadv_send_packet(zvrf->rtadv.sock, ifp, RA_SUPPRESS);

	/*
	 * Cleared after the send, not before.  The suppress RA is the last
	 * packet this link will see and it still carries prefix options, so it
	 * is the ideal vehicle for a zero-lifetime one.  Clearing first would
	 * have it re-advertise the configured 30-day lifetime and undo the
	 * flush we just performed.
	 */
	rtadv_flush_clear(zif);
}

/*
 * Remove the old wheel entry before mutating ifindex. Return whether active
 * RA needs its entry restored after the update.
 */
bool rtadv_ifindex_prepare(struct interface *ifp, ifindex_t new_ifindex)
{
	struct zebra_if *zif = ifp->info;
	bool active;

	if (!zif || !zif->rtadv.AdvSendAdvertisements || ifp->ifindex == IFINDEX_INTERNAL ||
	    ifp->ifindex == new_ifindex)
		return false;

	active = rtadv_if_events_active(ifp);
	if (new_ifindex == IFINDEX_INTERNAL && active)
		rtadv_stop_ra(ifp, true);
	else
		wheel_remove_item(zrouter.ra_wheel, ifp);

	return active && new_ifindex != IFINDEX_INTERNAL;
}

void rtadv_ifindex_finish(struct interface *ifp)
{
	wheel_add_item(zrouter.ra_wheel, ifp);
}

/*
 * Send router lifetime value of zero in RAs on all interfaces since we're
 * ceasing to advertise globally and want to let all of our neighbors know
 * RFC 4861 section 6.2.5
 *
 * Delete all ipv6 global prefixes added to the router advertisement prefix
 * lists prior to ceasing.
 */
void rtadv_stop_ra_all(void)
{
	struct vrf *vrf;
	struct interface *ifp;
	struct zebra_if *zif;
	struct rtadv_prefix *rprefix;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name)
		FOR_ALL_INTERFACES (vrf, ifp) {
			zif = ifp->info;

			frr_each_safe (rtadv_prefixes, zif->rtadv.prefixes,
				       rprefix)
				rtadv_prefix_reset(zif, rprefix, rprefix, false);

			rtadv_stop_ra(ifp, false);
		}
}

void zebra_interface_radv_disable(ZAPI_HANDLER_ARGS)
{
	zebra_interface_radv_set(client, hdr, msg, zvrf, 0);
}
void zebra_interface_radv_enable(ZAPI_HANDLER_ARGS)
{
	zebra_interface_radv_set(client, hdr, msg, zvrf, 1);
}

static void show_zvrf_rtadv_adv_if_helper(struct vty *vty,
					  struct adv_if_list_head *adv_if_head)
{
	struct adv_if *node = NULL;

	if (!adv_if_is_empty_internal(adv_if_head)) {
		frr_each (adv_if_list, adv_if_head, node) {
			vty_out(vty, "    %s\n", node->name);
		}
	}

	vty_out(vty, "\n");
}

static void show_zvrf_rtadv_helper(struct vty *vty, struct zebra_vrf *zvrf)
{
	vty_out(vty, "VRF: %s\n", zvrf_name(zvrf));
	vty_out(vty, "  Interfaces:\n");
	show_zvrf_rtadv_adv_if_helper(vty, &zvrf->rtadv.adv_if);

	vty_out(vty, "  Interfaces(msec):\n");
	show_zvrf_rtadv_adv_if_helper(vty, &zvrf->rtadv.adv_msec_if);
}

DEFPY(show_ipv6_nd_ra_if, show_ipv6_nd_ra_if_cmd,
      "show ipv6 nd ra-interfaces [vrf<NAME$vrf_name|all$vrf_all>]",
      SHOW_STR IP6_STR
      "Neighbor discovery\n"
      "Route Advertisement Interfaces\n" VRF_FULL_CMD_HELP_STR)
{
	struct zebra_vrf *zvrf = NULL;

	if (!vrf_is_backend_netns() && (vrf_name || vrf_all)) {
		vty_out(vty,
			"%% VRF subcommand only applicable for netns-based vrfs.\n");
		return CMD_WARNING;
	}

	if (vrf_all) {
		struct vrf *vrf;

		RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
			zvrf = vrf->info;
			if (!zvrf)
				continue;

			show_zvrf_rtadv_helper(vty, zvrf);
		}

		return CMD_SUCCESS;
	}

	if (vrf_name)
		zvrf = zebra_vrf_lookup_by_name(vrf_name);
	else
		zvrf = zebra_vrf_lookup_by_name(VRF_DEFAULT_NAME);

	if (!zvrf) {
		vty_out(vty, "%% VRF '%s' specified does not exist\n",
			vrf_name);
		return CMD_WARNING;
	}

	show_zvrf_rtadv_helper(vty, zvrf);

	return CMD_SUCCESS;
}

static struct rtadv_rdnss *rtadv_rdnss_new(void)
{
	return XCALLOC(MTYPE_RTADV_RDNSS, sizeof(struct rtadv_rdnss));
}

static void rtadv_rdnss_free(struct rtadv_rdnss *rdnss)
{
	XFREE(MTYPE_RTADV_RDNSS, rdnss);
}

struct rtadv_rdnss *rtadv_rdnss_set(struct zebra_if *zif,
				    struct rtadv_rdnss *rdnss)
{
	struct rtadv_rdnss *p;

	p = rtadv_rdnss_new();
	memcpy(p, rdnss, sizeof(struct rtadv_rdnss));
	listnode_add(zif->rtadv.AdvRDNSSList, p);

	return p;
}

void rtadv_rdnss_reset(struct zebra_if *zif, struct rtadv_rdnss *p)
{
	listnode_delete(zif->rtadv.AdvRDNSSList, p);
	rtadv_rdnss_free(p);
}

static struct rtadv_dnssl *rtadv_dnssl_new(void)
{
	return XCALLOC(MTYPE_RTADV_DNSSL, sizeof(struct rtadv_dnssl));
}

static void rtadv_dnssl_free(struct rtadv_dnssl *dnssl)
{
	XFREE(MTYPE_RTADV_DNSSL, dnssl);
}

struct rtadv_dnssl *rtadv_dnssl_set(struct zebra_if *zif,
				    struct rtadv_dnssl *dnssl)
{
	struct rtadv_dnssl *p;

	p = rtadv_dnssl_new();
	memcpy(p, dnssl, sizeof(struct rtadv_dnssl));
	listnode_add(zif->rtadv.AdvDNSSLList, p);

	return p;
}

void rtadv_dnssl_reset(struct zebra_if *zif, struct rtadv_dnssl *p)
{
	listnode_delete(zif->rtadv.AdvDNSSLList, p);
	rtadv_dnssl_free(p);
}

/*
 * Convert dotted domain name (with or without trailing root zone dot) to
 * sequence of length-prefixed labels, as described in [RFC1035 3.1]. Write up
 * to strlen(in) + 2 octets to out.
 *
 * Returns the number of octets written to out or -1 if in does not constitute
 * a valid domain name.
 */
int rtadv_dnssl_encode(uint8_t *out, const char *in)
{
	const char *label_start, *label_end;
	size_t outp;

	outp = 0;
	label_start = in;

	while (*label_start) {
		size_t label_len;

		label_end = strchr(label_start, '.');
		if (label_end == NULL)
			label_end = label_start + strlen(label_start);

		label_len = label_end - label_start;
		if (label_len >= 64)
			return -1; /* labels must be 63 octets or less */

		out[outp++] = (uint8_t)label_len;
		memcpy(out + outp, label_start, label_len);
		outp += label_len;
		label_start += label_len;
		if (*label_start == '.')
			label_start++;
	}

	out[outp++] = '\0';
	return outp;
}

struct pref64_adv *rtadv_pref64_set(struct zebra_if *zif, struct prefix_ipv6 *p, uint32_t lifetime)
{
	struct pref64_adv *item, dummy = {};

	prefix_copy(&dummy.p, p);
	apply_mask_ipv6(&dummy.p);

	item = pref64_advs_find(zif->rtadv.pref64_advs, &dummy);
	if (!item) {
		item = XCALLOC(MTYPE_RTADV_PREF64, sizeof(*item));
		prefix_copy(&item->p, &dummy.p);

		pref64_advs_add(zif->rtadv.pref64_advs, item);
	}

	item->lifetime = lifetime;
	return item;
}

static void rtadv_pref64_free(struct pref64_adv *item)
{
	XFREE(MTYPE_RTADV_PREF64, item);
}

void rtadv_pref64_update(struct zebra_if *zif, struct pref64_adv *item, uint32_t lifetime)
{
	item->lifetime = lifetime;
}

void rtadv_pref64_reset(struct zebra_if *zif, struct pref64_adv *item)
{
	pref64_advs_del(zif->rtadv.pref64_advs, item);
	rtadv_pref64_free(item);
}

/* Dump interface ND information to vty. */
static int nd_dump_vty(struct vty *vty, json_object *json_if, struct interface *ifp)
{
	struct zebra_if *zif;
	struct rtadvconf *rtadv;
	int interval;
	uint8_t fidx;

	zif = (struct zebra_if *)ifp->info;
	rtadv = &zif->rtadv;

	if (!json_if && rtadv->AdvSendAdvertisements) {
		vty_out(vty,
			"  ND advertised reachable time is %d milliseconds\n",
			rtadv->AdvReachableTime);
		vty_out(vty,
			"  ND advertised retransmit interval is %u milliseconds\n",
			rtadv->AdvRetransTimer);
		vty_out(vty, "  ND advertised hop-count limit is %d hops\n",
			rtadv->AdvCurHopLimit);
		vty_out(vty, "  ND router solicit rcvd: %d\n", zif->rs_rcvd);
		vty_out(vty, "  ND router advertisements sent: %d rcvd: %d\n",
			zif->ra_sent, zif->ra_rcvd);
		interval = rtadv->MaxRtrAdvInterval;
		if (interval % 1000)
			vty_out(vty,
				"  ND router advertisements are sent every %d milliseconds\n",
				interval);
		else
			vty_out(vty,
				"  ND router advertisements are sent every %d seconds\n",
				interval / 1000);
		if (!rtadv->UseFastRexmit)
			vty_out(vty,
				"  ND router advertisements do not use fast retransmit\n");

		if (rtadv->AdvDefaultLifetime != -1)
			vty_out(vty,
				"  ND router advertisements live for %d seconds\n",
				rtadv->AdvDefaultLifetime);
		else
			vty_out(vty,
				"  ND router advertisements lifetime tracks ra-interval\n");
		if (rtadv->AdvPrefixLifetimeSet)
			vty_out(vty,
				"  ND derived prefixes advertised with valid %u preferred %u seconds\n",
				rtadv->AdvPrefixValidLifetime, rtadv->AdvPrefixPreferredLifetime);
		vty_out(vty,
			"  ND router advertisement default router preference is %s\n",
			rtadv_pref_strs[rtadv->DefaultPreference]);
		if (rtadv->AdvManagedFlag)
			vty_out(vty,
				"  Hosts use DHCP to obtain routable addresses.\n");
		else
			vty_out(vty,
				"  Hosts use stateless autoconfig for addresses.\n");
		if (rtadv->AdvHomeAgentFlag) {
			vty_out(vty,
				"  ND router advertisements with Home Agent flag bit set.\n");
			if (rtadv->HomeAgentLifetime != -1)
				vty_out(vty,
					"  Home Agent lifetime is %u seconds\n",
					rtadv->HomeAgentLifetime);
			else
				vty_out(vty,
					"  Home Agent lifetime tracks ra-lifetime\n");
			vty_out(vty, "  Home Agent preference is %u\n",
				rtadv->HomeAgentPreference);
		}
		if (rtadv->AdvIntervalOption)
			vty_out(vty,
				"  ND router advertisements with Adv. Interval option.\n");
	}

	/*
	 * Without this, the configured lifetimes shown above would contradict
	 * what is actually on the wire while a flush is in flight.
	 */
	if (!json_if)
		for (fidx = 0; fidx < rtadv->flush_count; fidx++)
			vty_out(vty,
				"  ND flushing %pFX with valid %u preferred %u, %u RA(s) left\n",
				(const struct prefix *)&rtadv->flush[fidx].prefix,
				rtadv->flush[fidx].AdvValidLifetime,
				rtadv->flush[fidx].AdvPreferredLifetime,
				rtadv->flush[fidx].remaining);

	if (json_if && rtadv->AdvSendAdvertisements) {
		json_object_int_add(json_if, "ndAdvertisedReachableTimeMsecs",
				    rtadv->AdvReachableTime);
		json_object_int_add(json_if, "ndAdvertisedRetransmitIntervalMsecs",
				    rtadv->AdvRetransTimer);
		json_object_int_add(json_if, "ndAdvertisedHopCountLimitHops", rtadv->AdvCurHopLimit);
		json_object_int_add(json_if, "ndRouterSolicitsRcvd", zif->rs_rcvd);
		json_object_int_add(json_if, "ndRouterAdvertisementsSent", zif->ra_sent);
		json_object_int_add(json_if, "ndRouterAdvertisementsRcvd", zif->ra_rcvd);

		interval = rtadv->MaxRtrAdvInterval;
		if (interval % 1000)
			json_object_int_add(json_if, "ndRouterAdvertisementsIntervalMsecs",
					    interval);
		else
			json_object_int_add(json_if, "ndRouterAdvertisementsIntervalSecs",
					    interval / 1000);

		json_object_boolean_add(json_if, "ndRouterAdvertisementsDoNotUseFastRetransmit",
					!rtadv->UseFastRexmit);

		if (rtadv->AdvDefaultLifetime != -1)
			json_object_int_add(json_if, "ndRouterAdvertisementsLiveForSecs",
					    rtadv->AdvDefaultLifetime);
		else
			json_object_boolean_add(json_if,
						"ndRouterAdvertisementsLifetimeTracksRaInterval",
						true);

		if (rtadv->AdvPrefixLifetimeSet) {
			json_object_int_add(json_if, "ndDerivedPrefixValidLifetimeSecs",
					    rtadv->AdvPrefixValidLifetime);
			json_object_int_add(json_if, "ndDerivedPrefixPreferredLifetimeSecs",
					    rtadv->AdvPrefixPreferredLifetime);
		}

		json_object_string_add(json_if, "ndRouterAdvertisementDefaultRouterPreference",
				       rtadv_pref_strs[rtadv->DefaultPreference]);

		if (rtadv->AdvManagedFlag)
			json_object_boolean_add(json_if, "hostsUseDhcpToObtainRoutableAddresses",
						true);
		else
			json_object_boolean_add(json_if, "hostsUseStatelessAutoconfigForAddresses",
						true);

		if (rtadv->AdvHomeAgentFlag) {
			json_object_boolean_add(json_if,
						"ndRouterAdvertisementsWithHomeAgentFlagBit", true);
			if (rtadv->HomeAgentLifetime != -1)
				json_object_int_add(json_if, "homeAgentLifetimeSecs",
						    rtadv->HomeAgentLifetime);
			else
				json_object_boolean_add(json_if,
							"homeAgentLifetimeTracksRaLifetime", true);

			json_object_int_add(json_if, "homeAgentPreference",
					    rtadv->HomeAgentLifetime);
		}
		if (rtadv->AdvIntervalOption)
			json_object_boolean_add(json_if,
						"ndRouterAdvertisementsWithAdvIntervalOption", true);
	}

	if (json_if && rtadv->flush_count) {
		json_object *json_flushes;

		json_flushes = json_object_new_array();
		json_object_object_add(json_if, "ndFlush", json_flushes);

		for (fidx = 0; fidx < rtadv->flush_count; fidx++) {
			json_object *json_flush = json_object_new_object();
			char buf[PREFIX_STRLEN];

			prefix2str(&rtadv->flush[fidx].prefix, buf, sizeof(buf));
			json_object_string_add(json_flush, "prefix", buf);
			json_object_int_add(json_flush, "validLifetime",
					    rtadv->flush[fidx].AdvValidLifetime);
			json_object_int_add(json_flush, "preferredLifetime",
					    rtadv->flush[fidx].AdvPreferredLifetime);
			json_object_int_add(json_flush, "raRemaining",
					    rtadv->flush[fidx].remaining);
			json_object_array_add(json_flushes, json_flush);
		}
	}

	return 0;
}

static void rtadv_event(struct zebra_vrf *zvrf, enum rtadv_event event, int val)
{
	struct rtadv *rtadv;

	if (IS_ZEBRA_DEBUG_EVENT) {
		struct vrf *vrf = zvrf->vrf;

		zlog_debug("%s(%s) with event: %d and val: %d", __func__,
			   VRF_LOGNAME(vrf), event, val);
	}

	rtadv = &zvrf->rtadv;

	switch (event) {
	case RTADV_START:
		event_add_read(zrouter.master, rtadv_read, zvrf, rtadv->sock,
			       &rtadv->ra_read);

		break;
	case RTADV_STOP:
		event_cancel(&rtadv->ra_timer);
		event_cancel(&rtadv->ra_read);
		break;
	case RTADV_TIMER:
		event_add_timer(zrouter.master, rtadv_timer, zvrf, val,
				&rtadv->ra_timer);
		break;
	case RTADV_TIMER_MSEC:
		event_add_timer_msec(zrouter.master, rtadv_timer, zvrf, val,
				     &rtadv->ra_timer);
		break;
	case RTADV_READ:
		event_add_read(zrouter.master, rtadv_read, zvrf, rtadv->sock,
			       &rtadv->ra_read);
		break;
	default:
		break;
	}
	return;
}

void rtadv_if_up(struct zebra_if *zif)
{
	struct zebra_vrf *zvrf = rtadv_interface_get_zvrf(zif->ifp);

	/* Enable fast tx of RA if enabled && RA interval is not in msecs */
	if (zif->rtadv.AdvSendAdvertisements &&
	    (zif->rtadv.MaxRtrAdvInterval >= 1000) &&
	    zif->rtadv.UseFastRexmit) {
		zif->rtadv.inFastRexmit = 1;
		zif->rtadv.NumFastReXmitsRemain = RTADV_NUM_FAST_REXMITS;
	}

	/*
	 * startup the state machine, if it hasn't been already
	 * due to a delayed ifindex on startup ordering
	 */
	if (zif->rtadv.AdvSendAdvertisements)
		rtadv_start_interface_events(zvrf, zif);
}

void rtadv_if_init(struct zebra_if *zif)
{
	/* Set default router advertise values. */
	struct rtadvconf *rtadv;

	rtadv = &zif->rtadv;

	rtadv->AdvSendAdvertisements = 0;
	rtadv->MaxRtrAdvInterval = RTADV_MAX_RTR_ADV_INTERVAL;
	rtadv->MinRtrAdvInterval = RTADV_MIN_RTR_ADV_INTERVAL;
	rtadv->AdvIntervalTimer = 0;
	rtadv->AdvManagedFlag = 0;
	rtadv->AdvOtherConfigFlag = 0;
	rtadv->AdvHomeAgentFlag = 0;
	rtadv->AdvLinkMTU = 0;
	rtadv->AdvReachableTime = 0;
	rtadv->AdvRetransTimer = 0;
	rtadv->AdvCurHopLimit = RTADV_DEFAULT_HOPLIMIT;
	memset(&rtadv->lastadvcurhoplimit, 0,
	       sizeof(rtadv->lastadvcurhoplimit));
	memset(&rtadv->lastadvmanagedflag, 0,
	       sizeof(rtadv->lastadvmanagedflag));
	memset(&rtadv->lastadvotherconfigflag, 0,
	       sizeof(rtadv->lastadvotherconfigflag));
	memset(&rtadv->lastadvreachabletime, 0,
	       sizeof(rtadv->lastadvreachabletime));
	memset(&rtadv->lastadvretranstimer, 0,
	       sizeof(rtadv->lastadvretranstimer));
	rtadv->AdvDefaultLifetime = -1; /* derive from MaxRtrAdvInterval */
	rtadv->HomeAgentPreference = 0;
	rtadv->HomeAgentLifetime = -1; /* derive from AdvDefaultLifetime */
	rtadv->AdvIntervalOption = 0;
	rtadv->UseFastRexmit = true;
	rtadv->DefaultPreference = RTADV_PREF_MEDIUM;
	rtadv->AdvPrefixLifetimeSet = false;
	rtadv->AdvPrefixValidLifetime = RTADV_VALID_LIFETIME;
	rtadv->AdvPrefixPreferredLifetime = RTADV_PREFERRED_LIFETIME;

	rtadv_prefixes_init(rtadv->prefixes);

	rtadv->AdvRDNSSList = list_new();
	rtadv->AdvDNSSLList = list_new();
}

void rtadv_if_fini(struct zebra_if *zif)
{
	struct rtadvconf *rtadv;
	struct rtadv_prefix *rp;
	struct pref64_adv *pref64_adv;

	rtadv = &zif->rtadv;

	/*
	 * Must come first: the flush timer holds this interface as its argument
	 * and rtadv_if_fini() runs from the interface-delete hook, just before
	 * the interface is freed.
	 */
	rtadv_flush_clear(zif);

	while ((rp = rtadv_prefixes_pop(rtadv->prefixes)))
		rtadv_prefix_free(rp);

	while ((pref64_adv = pref64_advs_pop(rtadv->pref64_advs)))
		rtadv_pref64_free(pref64_adv);

	list_delete(&rtadv->AdvRDNSSList);
	list_delete(&rtadv->AdvDNSSLList);
}

void rtadv_vrf_init(struct zebra_vrf *zvrf)
{
	if (!vrf_is_backend_netns() && (zvrf_id(zvrf) != VRF_DEFAULT))
		return;

	zvrf->rtadv.sock = rtadv_make_socket(zvrf->zns->ns_id);
}

void rtadv_vrf_terminate(struct zebra_vrf *zvrf)
{
	if (!vrf_is_backend_netns() && (zvrf_id(zvrf) != VRF_DEFAULT))
		return;

	rtadv_event(zvrf, RTADV_STOP, 0);
	if (zvrf->rtadv.sock >= 0) {
		close(zvrf->rtadv.sock);
		zvrf->rtadv.sock = -1;
	}

	adv_if_clean(zvrf);
	adv_msec_if_clean(zvrf);
}

DEFPY(clear_ipv6_nd_prefix, clear_ipv6_nd_prefix_cmd,
      "clear ipv6 nd prefix X:X::X:X/M$prefix interface IFNAME$ifname [vrf NAME$vrf_name] [count (1-3)$count] [valid-lifetime (0-4294967295)$valid_lifetime] [preferred-lifetime (0-4294967295)$preferred_lifetime]",
      CLEAR_STR IP6_STR "Neighbor discovery\n"
			"Prefix advertised to hosts\n"
			"IPv6 prefix to stop hosts using\n"
			"Interface to advertise on\n"
			"Interface name\n" VRF_CMD_HELP_STR "Router Advertisements to send\n"
			"Count, default 2\n"
			"Valid lifetime to advertise\n"
			"Seconds, default 0\n"
			"Preferred lifetime to advertise\n"
			"Seconds, default 0\n")
{
	struct vrf *vrf;
	struct interface *ifp = NULL;
	struct zebra_if *zif;
	struct zebra_vrf *zvrf;
	struct rtadv_prefix ref = {}, *rprefix;
	struct prefix_ipv6 p;
	uint32_t valid = valid_lifetime_str ? (uint32_t)valid_lifetime : 0;
	uint32_t preferred = preferred_lifetime_str ? (uint32_t)preferred_lifetime : 0;
	uint8_t ra_count = count_str ? (uint8_t)count : RTADV_FLUSH_DEFAULT_COUNT;

	if (!vrf_is_backend_netns() && vrf_name) {
		vty_out(vty, "%% VRF subcommand only applicable for netns-based vrfs.\n");
		return CMD_WARNING;
	}

	/*
	 * RFC 4861 4.6.2: hosts discard a prefix option whose preferred
	 * lifetime exceeds its valid lifetime, so this would silently do
	 * nothing.
	 */
	if (preferred > valid) {
		vty_out(vty,
			"%% preferred-lifetime %u exceeds valid-lifetime %u; hosts would ignore the advertisement\n",
			preferred, valid);
		return CMD_WARNING;
	}

	if (vrf_name) {
		vrf = vrf_lookup_by_name(vrf_name);
		if (vrf)
			ifp = if_lookup_by_name(ifname, vrf->vrf_id);
	} else if (vrf_is_backend_netns()) {
		/*
		 * With netns VRFs the same ifname can exist in more than one
		 * namespace, so a scan would pick an arbitrary link.  Match
		 * "show ipv6 nd ra-interfaces" and take the default VRF.
		 */
		ifp = if_lookup_by_name(ifname, VRF_DEFAULT);
	} else {
		/*
		 * vrf-lite keeps every interface in one namespace, so the name
		 * is unambiguous and the scan resolves it wherever it is
		 * enslaved.  The vrf argument is rejected on this backend
		 * above, so this is the only way to reach an interface that is
		 * not in the default VRF.
		 */
		RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
			ifp = if_lookup_by_name(ifname, vrf->vrf_id);
			if (ifp)
				break;
		}
	}

	if (!ifp) {
		vty_out(vty, "%% Interface %s not found\n", ifname);
		return CMD_WARNING;
	}

	zif = ifp->info;
	if (!zif) {
		vty_out(vty, "%% Interface %s is not ready\n", ifp->name);
		return CMD_WARNING;
	}

	/*
	 * Everything below has to hold or the entry would sit in the list
	 * without any RA to carry it out.
	 */
	if (ifp->ifindex == IFINDEX_INTERNAL || !if_is_operative(ifp)) {
		vty_out(vty, "%% Interface %s is not operationally up\n", ifp->name);
		return CMD_WARNING;
	}

	if (!zif->rtadv.AdvSendAdvertisements) {
		vty_out(vty, "%% Router advertisements are not enabled on %s\n", ifp->name);
		return CMD_WARNING;
	}

	/* Validate before rtadv_interface_get_zvrf(), which asserts in netns. */
	zvrf = rtadv_interface_get_zvrf(ifp);
	if (!zvrf || zvrf->rtadv.sock < 0) {
		vty_out(vty, "%% No router advertisement socket for %s\n", ifp->name);
		return CMD_WARNING;
	}

	p = *prefix;
	apply_mask_ipv6(&p);

	ref.prefix = p;
	rprefix = rtadv_prefixes_find(zif->rtadv.prefixes, &ref);
	if (rprefix && !rprefix->AdvAutonomousFlag)
		zlog_warn("%s(%s:%u): %pFX is advertised with autoconfiguration off, so no host address derives from it",
			  ifp->name, ifp->vrf->name, ifp->ifindex, (const struct prefix *)&p);

	/*
	 * A prefix this interface does not advertise goes out as a synthetic
	 * option carrying the Autonomous flag, so a non-zero valid lifetime
	 * would tell hosts to form an address from a prefix this link does not
	 * serve, which is the opposite of retiring one.
	 */
	if (!rprefix && valid != 0) {
		vty_out(vty,
			"%% %s does not advertise %pFX, so only valid-lifetime 0 can retire it\n",
			ifp->name, (const struct prefix *)&p);
		return CMD_WARNING;
	}

	if (!rtadv_flush_enqueue(zif, &p, valid, preferred, ra_count, false)) {
		vty_out(vty, "%% %s is already flushing %d prefixes\n", ifp->name,
			RTADV_MAX_FLUSH_PREFIXES);
		return CMD_WARNING;
	}

	/*
	 * Silent on success, like every other clear command: any output here is
	 * read as an error by callers that wrap this in an API, and "show
	 * interface" already reports the in-flight flush.  The audit trail goes
	 * to the log instead.
	 *
	 * Note for whoever reads that log: the host deprecates the derived
	 * address at once, but RFC 4862 5.5.3(e) floors the valid lifetime it
	 * stores at two hours, so the address stays present-but-deprecated for
	 * that long.
	 */
	zlog_info("%s(%s:%u): flushing %pFX, valid %u preferred %u in %u RA(s)", ifp->name,
		  ifp->vrf->name, ifp->ifindex, (const struct prefix *)&p, valid, preferred,
		  ra_count);

	return CMD_SUCCESS;
}

void rtadv_cmd_init(void)
{
	interfaces_configured_for_ra_from_bgp = 0;

	hook_register(zebra_if_extra_info, nd_dump_vty);

	install_element(VIEW_NODE, &show_ipv6_nd_ra_if_cmd);
	install_element(ENABLE_NODE, &clear_ipv6_nd_prefix_cmd);
}

#ifdef __linux__
static bool v6_addr_hex_str_to_in6_addr(const char *hex_str, struct in6_addr *addr)
{
	size_t str_len = strlen(hex_str);

	if (str_len != MAX_V6ADDR_LEN) {
		flog_err_sys(EC_LIB_SYSTEM_CALL, "Invalid V6 addr hex len %zu", str_len);
		return false;
	}

	for (int i = 0; i < 16; i++) {
		char byte_str[3] = { hex_str[i * 2], hex_str[i * 2 + 1], '\0' };
		addr->s6_addr[i] = (uint8_t)strtol(byte_str, NULL, 16);
	}

	return true;
}
#endif

/* Checks if an interface is part of a multicast group, no null check for input strings */
static bool is_interface_in_group(const char *ifname_in, const char *mcast_addr_in)
{
#ifdef __linux__
	char line[MAX_CHARS_PER_LINE];
	char ifname_found[MAX_INTERFACE_NAME_LEN];
	char mcast_addr_found_hex_str[MAX_V6ADDR_LEN + 5];
	struct in6_addr mcast_addr_in_bin;
	struct in6_addr mcast_addr_found_bin;
	int if_index = -1;
	int ifname_in_len = 0;
	int ifname_found_len = 0;

	FILE *fp = fopen(PROC_IGMP6, "r");

	if (!fp) {
		flog_err_sys(EC_LIB_SYSTEM_CALL, "Failed to open %s", PROC_IGMP6);
		return false;
	}

	/* Convert input IPv6 address to binary */
	if (inet_pton(AF_INET6, mcast_addr_in, &mcast_addr_in_bin) != 1) {
		flog_err_sys(EC_LIB_SYSTEM_CALL, "Invalid IPv6 address format %s", mcast_addr_in);
		fclose(fp);
		return false;
	}

	/* Convert binary to hex format */
	while (fgets(line, sizeof(line), fp)) {
		if (sscanf(line, "%d %s %s", &if_index, ifname_found, mcast_addr_found_hex_str) !=
		    3) {
			flog_err_sys(EC_LIB_SYSTEM_CALL, "sscanf failed to properly scan: %s",
				     line);
			continue;
		}

		ifname_in_len = strlen(ifname_in);
		ifname_found_len = strlen(ifname_found);
		if (ifname_in_len != ifname_found_len)
			continue;

		/* Locate 'x' if "0x" is present or not, if present go past that */
		const char *clean_mcast_addr_hex_str = strchr(mcast_addr_found_hex_str, 'x');
		if (clean_mcast_addr_hex_str) {
			clean_mcast_addr_hex_str++;
		} else {
			clean_mcast_addr_hex_str = mcast_addr_found_hex_str;
		}

		if (!v6_addr_hex_str_to_in6_addr(clean_mcast_addr_hex_str, &mcast_addr_found_bin))
			continue;

		if ((!strncmp(ifname_in, ifname_found, ifname_in_len)) &&
		    (!IPV6_ADDR_CMP(&mcast_addr_in_bin, &mcast_addr_found_bin))) {
			fclose(fp);
			/* Already joined */
			return true;
		}
	}

	fclose(fp);

#endif

	/* Not joined */
	return false;
}

static int if_join_all_router(int sock, struct interface *ifp)
{
	int ret;

	struct ipv6_mreq mreq;

	if (is_interface_in_group(ifp->name, ALLROUTER))
		/* Interface is already part of the group, so return success */
		return 0;

	memset(&mreq, 0, sizeof(mreq));
	inet_pton(AF_INET6, ALLROUTER, &mreq.ipv6mr_multiaddr);
	mreq.ipv6mr_interface = ifp->ifindex;

	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_JOIN_GROUP, (char *)&mreq,
			 sizeof(mreq));

	if (ret < 0 && errno == EADDRINUSE)
		return 0;

	if (ret < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "%s(%u): Failed to join group, socket %u error %s",
			     ifp->name, ifp->ifindex, sock,
			     safe_strerror(errno));

		return ret;
	}

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug(
			"%s(%s:%u): Join All-Routers multicast group, socket %u",
			ifp->name, ifp->vrf->name, ifp->ifindex, sock);

	return 0;
}

static int if_leave_all_router(int sock, struct interface *ifp)
{
	int ret;

	struct ipv6_mreq mreq;

	memset(&mreq, 0, sizeof(mreq));
	inet_pton(AF_INET6, ALLROUTER, &mreq.ipv6mr_multiaddr);
	mreq.ipv6mr_interface = ifp->ifindex;

	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_LEAVE_GROUP, (char *)&mreq,
			 sizeof(mreq));
	if (ret < 0)
		flog_err_sys(
			EC_LIB_SOCKET,
			"%s(%s:%u): Failed to leave group, socket %u error %s",
			ifp->name, ifp->vrf->name, ifp->ifindex, sock,
			safe_strerror(errno));

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug(
			"%s(%s:%u): Leave All-Routers multicast group, socket %u",
			ifp->name, ifp->vrf->name, ifp->ifindex, sock);

	return 0;
}

bool rtadv_compiled_in(void)
{
	return true;
}

uint32_t rtadv_get_interfaces_configured_from_bgp(void)
{
	return interfaces_configured_for_ra_from_bgp;
}

void rtadv_init(void)
{
	if (CMSG_SPACE(sizeof(struct in6_pktinfo)) > RTADV_ADATA_SIZE) {
		zlog_debug("%s: RTADV_ADATA_SIZE chosen will not work on this platform, please use a larger size",
			   __func__);

		frr_exit_with_buffer_flush(-1);
	}
}
