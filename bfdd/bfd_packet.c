// SPDX-License-Identifier: GPL-2.0-or-later
/*********************************************************************
 * Copyright 2017 Cumulus Networks, Inc.  All rights reserved.
 *
 * bfd_packet.c: implements the BFD protocol packet handling.
 *
 * Authors
 * -------
 * Shrijeet Mukherjee [shm@cumulusnetworks.com]
 * Kanna Rajagopal [kanna@cumulusnetworks.com]
 * Radhika Mahankali [Radhika@cumulusnetworks.com]
 */

#include <zebra.h>
#include <sys/ioctl.h>

#ifdef GNU_LINUX
#include <linux/filter.h>
#include <linux/seg6.h>
#include <linux/ipv6.h>
#endif

#ifdef BFD_LINUX
#include <linux/if_packet.h>
#include <linux/seg6.h>
#include <linux/ipv6.h>
#endif /* BFD_LINUX */

#ifdef BFD_BSD
#include <fcntl.h>
#include <sys/sysctl.h>
#include <net/bpf.h>
#include <net/if_dl.h>
#include <net/route.h>

/* NetBSD only has the new name. */
#ifndef RTF_LLINFO
#define RTF_LLINFO RTF_LLDATA
#endif
#endif /* BFD_BSD */

#ifdef CRYPTO_OPENSSL
#include <openssl/hmac.h>
#include <openssl/evp.h>
#endif

#include <netinet/if_ether.h>
#include <netinet/udp.h>
#include <netinet/ip6.h>
#include <ifaddrs.h>

#include "lib/sockopt.h"
#include "lib/checksum.h"
#include "lib/network.h"

#include "lib/keychain.h"
#include "bfd.h"
#include "bfd_trace.h"
#define BUF_SIZ		   1024
#define SOCK_OPT_PRIO_HIGH 6

/*
 * Prototypes
 */
static int ptm_bfd_process_echo_pkt(struct bfd_vrf_global *bvrf, int s);
static int ptm_bfd_echo_rx(struct bfd_session *bfd, uint64_t my_rtt);
int _ptm_bfd_send(struct bfd_session *bs, uint16_t *port, const void *data,
		  size_t datalen);

static void bfd_sd_reschedule(struct bfd_vrf_global *bvrf, int sd);
ssize_t bfd_recv_ipv4(int sd, uint8_t *msgbuf, size_t msgbuflen, uint8_t *ttl,
		      ifindex_t *ifindex, struct sockaddr_any *local,
		      struct sockaddr_any *peer);
ssize_t bfd_recv_ipv6(int sd, uint8_t *msgbuf, size_t msgbuflen, uint8_t *ttl,
		      ifindex_t *ifindex, struct sockaddr_any *local,
		      struct sockaddr_any *peer);
int bp_udp_send(int sd, uint8_t ttl, uint8_t *data, size_t datalen, struct sockaddr *to,
		socklen_t tolen, const struct in6_pktinfo *pktinfo);
int bp_bfd_echo_in(struct bfd_vrf_global *bvrf, int sd, uint8_t *ttl,
		   uint32_t *my_discr, uint64_t *my_rtt);
static int ptm_bfd_reflector_process_init_packet(struct bfd_vrf_global *bvrf, int s);
int _ptm_sbfd_init_send(struct bfd_session *bs, const void *data, size_t datalen);

#ifdef BFD_LINUX
static int bp_raw_sbfd_red_send(int sd, uint8_t *data, size_t datalen, uint16_t family,
				struct in6_addr *out_sip, struct in6_addr *sip,
				struct in6_addr *dip, uint16_t src_port, uint16_t dst_port,
				uint8_t seg_num, struct in6_addr *segment_list);
static ssize_t bfd_recv_ipv4_fp(int sd, uint8_t *msgbuf, size_t msgbuflen, uint8_t *ttl,
				ifindex_t *ifindex, struct sockaddr_any *local,
				struct sockaddr_any *peer);
static void bfd_peer_mac_set(int sd, struct bfd_session *bfd, struct sockaddr_any *peer,
			     struct interface *ifp);
int bp_udp_send_fp(int sd, uint8_t *data, size_t datalen,
		   struct bfd_session *bfd);
ssize_t bfd_recv_fp_echo(int sd, uint8_t *msgbuf, size_t msgbuflen,
			 uint8_t *ttl, ifindex_t *ifindex,
			 struct sockaddr_any *local, struct sockaddr_any *peer);
#endif

/* socket related prototypes */
static void bp_set_ipopts(int sd);
static void bp_set_ip_recvopts(int sd);
static void bp_bind_ip(int sd, uint16_t port);
static void bp_set_ipv6opts(int sd);
static void bp_set_ipv6_recvopts(int sd);
static void bp_bind_ipv6(int sd, uint16_t port);

/*
 * Functions
 */
int _ptm_bfd_send(struct bfd_session *bs, uint16_t *port, const void *data,
		  size_t datalen)
{
	struct sockaddr *sa;
	struct sockaddr_in sin;
	struct sockaddr_in6 sin6;
	socklen_t slen;
	ssize_t rv;
	int sd = -1;

	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_IPV6)) {
		memset(&sin6, 0, sizeof(sin6));
		sin6.sin6_family = AF_INET6;
		memcpy(&sin6.sin6_addr, &bs->key.peer, sizeof(sin6.sin6_addr));
		if (bs->ifp && IN6_IS_ADDR_LINKLOCAL(&sin6.sin6_addr))
			sin6.sin6_scope_id = bs->ifp->ifindex;

		sin6.sin6_port =
			(port) ? *port
			       : (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH))
					 ? htons(BFD_DEF_MHOP_DEST_PORT)
					 : htons(BFD_DEFDESTPORT);

		sd = bs->sock;
		sa = (struct sockaddr *)&sin6;
		slen = sizeof(sin6);
	} else {
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		memcpy(&sin.sin_addr, &bs->key.peer, sizeof(sin.sin_addr));
		sin.sin_port =
			(port) ? *port
			       : (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH))
					 ? htons(BFD_DEF_MHOP_DEST_PORT)
					 : htons(BFD_DEFDESTPORT);

		sd = bs->sock;
		sa = (struct sockaddr *)&sin;
		slen = sizeof(sin);
	}

#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
	sa->sa_len = slen;
#endif /* HAVE_STRUCT_SOCKADDR_SA_LEN */
	rv = sendto(sd, data, datalen, 0, sa, slen);
	if (rv <= 0) {
		if (bglobal.debug_network)
			zlog_debug("packet-send: send failure: %s",
				   strerror(errno));
		frrtrace(6, frr_bfd, packet_send_error, 1, bs, sd, rv, datalen, errno);
		return -1;
	}
	if (rv < (ssize_t)datalen) {
		if (bglobal.debug_network)
			zlog_debug("packet-send: send partial: %s",
				   strerror(errno));
		frrtrace(6, frr_bfd, packet_send_error, 2, bs, sd, rv, datalen, errno);
	}

	return 0;
}

#ifdef BFD_LINUX
/*
 * Compute the UDP checksum.
 *
 * Checksum is not set in the packet, just computed.
 *
 * pkt
 *    Packet, fully filled out except for checksum field.
 *
 * pktsize
 *    sizeof(*pkt)
 *
 * ip
 *    IP address that pkt will be transmitted from and to.
 *
 * Returns:
 *    Checksum in network byte order.
 */
static uint16_t bfd_pkt_checksum(struct udphdr *pkt, size_t pktsize,
				 struct in6_addr *ip, sa_family_t family)
{
	uint16_t chksum;

	pkt->check = 0;

	if (family == AF_INET6) {
		struct ipv6_ph ph = {};

		memcpy(&ph.src, ip, sizeof(ph.src));
		memcpy(&ph.dst, ip, sizeof(ph.dst));
		ph.ulpl = htonl(pktsize);
		ph.next_hdr = IPPROTO_UDP;
		chksum = in_cksum_with_ph6(&ph, pkt, pktsize);
	} else {
		struct ipv4_ph ph = {};

		memcpy(&ph.src, ip, sizeof(ph.src));
		memcpy(&ph.dst, ip, sizeof(ph.dst));
		ph.proto = IPPROTO_UDP;
		ph.len = htons(pktsize);
		chksum = in_cksum_with_ph4(&ph, pkt, pktsize);
	}

	return chksum;
}

/*
 * This routine creates the entire ECHO packet so that it will be looped
 * in the forwarding plane of the peer router instead of going up the
 * stack in BFD to be looped.  If we haven't learned the peers MAC yet
 * no echo is sent.
 *
 * echo packet with src/dst IP equal to local IP
 * dest MAC as peer's MAC
 *
 * currently support ipv4
 */
void ptm_bfd_echo_fp_snd(struct bfd_session *bfd)
{
	int sd;
	struct bfd_vrf_global *bvrf = bfd_vrf_look_by_session(bfd);
	int total_len = 0;
	struct ethhdr *eth;
	struct udphdr *uh;
	struct iphdr *iph;
	struct bfd_echo_pkt *beph;
	static char sendbuff[100];
	struct timeval time_sent;

	if (!bvrf)
		return;
	if (!CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MAC_SET))
		return;
	if (!CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_ECHO_ACTIVE))
		SET_FLAG(bfd->flags, BFD_SESS_FLAG_ECHO_ACTIVE);

	memset(sendbuff, 0, sizeof(sendbuff));

	/* add eth hdr */
	eth = (struct ethhdr *)(sendbuff);
	memcpy(eth->h_source, bfd->ifp->hw_addr, sizeof(eth->h_source));
	memcpy(eth->h_dest, bfd->peer_hw_addr, sizeof(eth->h_dest));

	total_len += sizeof(struct ethhdr);

	sd = bvrf->bg_echo;
	eth->h_proto = htons(ETH_P_IP);

	/* add ip hdr */
	iph = (struct iphdr *)(sendbuff + sizeof(struct ethhdr));

	iph->ihl = sizeof(struct ip) >> 2;
	iph->version = IPVERSION;
	iph->tos = IPTOS_PREC_INTERNETCONTROL;
	iph->id = (uint16_t)frr_weak_random();
	iph->ttl = BFD_TTL_VAL;
	iph->protocol = IPPROTO_UDP;
	memcpy(&iph->saddr, &bfd->local_address.sa_sin.sin_addr,
	       sizeof(bfd->local_address.sa_sin.sin_addr));
	memcpy(&iph->daddr, &bfd->local_address.sa_sin.sin_addr,
	       sizeof(bfd->local_address.sa_sin.sin_addr));
	total_len += sizeof(struct iphdr);

	/* add udp hdr */
	uh = (struct udphdr *)(sendbuff + sizeof(struct iphdr) +
			       sizeof(struct ethhdr));
	uh->source = htons(BFD_DEF_ECHO_PORT);
	uh->dest = htons(BFD_DEF_ECHO_PORT);

	total_len += sizeof(struct udphdr);

	/* add bfd echo */
	beph = (struct bfd_echo_pkt *)(sendbuff + sizeof(struct udphdr) +
				       sizeof(struct iphdr) +
				       sizeof(struct ethhdr));

	beph->ver = BFD_ECHO_VERSION;
	beph->len = BFD_ECHO_PKT_LEN;
	beph->my_discr = htonl(bfd->discrs.my_discr);

	/* RTT calculation: add starting time in packet */
	monotime(&time_sent);
	beph->time_sent_sec = htobe64(time_sent.tv_sec);
	beph->time_sent_usec = htobe64(time_sent.tv_usec);

	total_len += sizeof(struct bfd_echo_pkt);
	uh->len =
		htons(total_len - sizeof(struct iphdr) - sizeof(struct ethhdr));
	uh->check = bfd_pkt_checksum(
		uh, (total_len - sizeof(struct iphdr) - sizeof(struct ethhdr)),
		(struct in6_addr *)&iph->saddr, AF_INET);

	iph->tot_len = htons(total_len - sizeof(struct ethhdr));
	iph->check = in_cksum((const void *)iph, sizeof(struct iphdr));

	if (bp_udp_send_fp(sd, (uint8_t *)&sendbuff, total_len, bfd) == -1)
		return;

	bfd->stats.tx_echo_pkt++;
}
#endif

#ifdef BFD_BSD
/*
 * BSD has no AF_PACKET, so the IPv4 echo goes out through bpf(4). One
 * write-only descriptor is moved to the interface of the session that is
 * sending.
 */
static int echo_bpf_fd = -1;
static ifindex_t echo_bpf_ifindex = IFINDEX_INTERNAL;
static unsigned int echo_bpf_dlt;

static int bfd_echo_bpf_attach(struct interface *ifp)
{
	struct ifreq ifr;

	if (echo_bpf_fd == -1) {
		frr_with_privs (&bglobal.bfdd_privs) {
			echo_bpf_fd = open("/dev/bpf", O_WRONLY);
		}
		if (echo_bpf_fd == -1) {
			zlog_warn("%s: open(/dev/bpf): %s", __func__, strerror(errno));
			return -1;
		}
		echo_bpf_ifindex = IFINDEX_INTERNAL;
	}

	if (echo_bpf_ifindex == ifp->ifindex)
		return 0;

	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifp->name, sizeof(ifr.ifr_name));
	if (ioctl(echo_bpf_fd, BIOCSETIF, &ifr) == -1 ||
	    ioctl(echo_bpf_fd, BIOCGDLT, &echo_bpf_dlt) == -1) {
		if (bglobal.debug_network)
			zlog_debug("%s: bpf on %s: %s", __func__, ifp->name, strerror(errno));
		echo_bpf_ifindex = IFINDEX_INTERNAL;
		return -1;
	}
	echo_bpf_ifindex = ifp->ifindex;

	return 0;
}

/*
 * Find the MAC of the peer in the ARP table, the way arp(8) does.
 */
static bool bfd_peer_mac_lookup(const struct in_addr *addr, ifindex_t ifindex, uint8_t *mac)
{
	int mib[6] = { CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO };
	struct rt_msghdr *rtm;
	char *buf, *next, *lim;
	size_t needed;
	bool found = false;

	if (sysctl(mib, array_size(mib), NULL, &needed, NULL, 0) == -1 || needed == 0)
		return false;

	buf = XMALLOC(MTYPE_TMP, needed);
	if (sysctl(mib, array_size(mib), buf, &needed, NULL, 0) == -1)
		goto out;

	lim = buf + needed;
	for (next = buf; next < lim; next += rtm->rtm_msglen) {
		struct sockaddr_in *sin;
		struct sockaddr_dl *sdl;

		rtm = (struct rt_msghdr *)next;
		sin = (struct sockaddr_in *)(rtm + 1);
		sdl = (struct sockaddr_dl *)(sin + 1);

		if (sin->sin_addr.s_addr != addr->s_addr)
			continue;
		if (sdl->sdl_family != AF_LINK || sdl->sdl_alen != ETH_ALEN)
			continue;
		if (sdl->sdl_index != ifindex)
			continue;

		memcpy(mac, LLADDR(sdl), ETH_ALEN);
		found = true;
		break;
	}

out:
	XFREE(MTYPE_TMP, buf);
	return found;
}

static void bfd_peer_mac_set(struct bfd_session *bfd, struct sockaddr_any *peer,
			     struct interface *ifp)
{
	if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MAC_SET))
		return;
	if (peer->sa_sin.sin_family != AF_INET)
		return;

	/* Point-to-point links take the address family instead of a MAC. */
	if (if_is_pointopoint(ifp)) {
		SET_FLAG(bfd->flags, BFD_SESS_FLAG_MAC_SET);
		return;
	}

	if (bfd_peer_mac_lookup(&peer->sa_sin.sin_addr, ifp->ifindex, bfd->peer_hw_addr))
		SET_FLAG(bfd->flags, BFD_SESS_FLAG_MAC_SET);
	else if (bglobal.debug_network)
		zlog_debug("BFD: no ARP entry for %pI4 on %s", &peer->sa_sin.sin_addr, ifp->name);
}

/*
 * The echo comes back with our address as source, which ip_input() drops
 * with net.inet.ip.source_address_validation. Read it with bpf(4) instead,
 * like Linux reads it with AF_PACKET: one descriptor per interface, opened
 * when the first echo goes out there.
 */
struct echo_bpf_rx {
	ifindex_t ifindex;
	int fd;
	size_t hlen;
	size_t buflen;
	uint8_t *buf;
	struct event *ev;
	struct echo_bpf_rx *next;
};

static struct echo_bpf_rx *echo_bpf_rx_list;

/*
 * IPv4, UDP, not a fragment, source == destination, destination port 3785.
 * The IP header starts at @hlen, after an Ethernet header or the 4 byte
 * address family. Returns the number of instructions written to @insn.
 */
static unsigned int bfd_echo_bpf_prog(struct bpf_insn *insn, unsigned int hlen)
{
	struct bpf_insn ether[] = {
		BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 12),
		BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, ETHERTYPE_IP, 0, 11),
	};
	struct bpf_insn ip[] = {
		BPF_STMT(BPF_LD + BPF_B + BPF_ABS, hlen + 9),
		BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, IPPROTO_UDP, 0, 9),
		BPF_STMT(BPF_LD + BPF_H + BPF_ABS, hlen + 6),
		BPF_JUMP(BPF_JMP + BPF_JSET + BPF_K, 0x1fff, 7, 0),
		BPF_STMT(BPF_LD + BPF_W + BPF_ABS, hlen + 12),
		BPF_STMT(BPF_MISC + BPF_TAX, 0),
		BPF_STMT(BPF_LD + BPF_W + BPF_ABS, hlen + 16),
		BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_X, 0, 0, 3),
		BPF_STMT(BPF_LDX + BPF_B + BPF_MSH, hlen),
		BPF_STMT(BPF_LD + BPF_H + BPF_IND, hlen + 2),
		BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, BFD_DEF_ECHO_PORT, 1, 0),
		BPF_STMT(BPF_RET + BPF_K, 0),
		BPF_STMT(BPF_RET + BPF_K, (unsigned int)-1),
	};
	unsigned int n = 0;

	if (hlen == ETHER_HDR_LEN) {
		memcpy(insn, ether, sizeof(ether));
		n = array_size(ether);
	}
	memcpy(insn + n, ip, sizeof(ip));

	return n + array_size(ip);
}

/* Only inbound packets, or our own echo going out would count as returned. */
static int bfd_echo_bpf_inbound(int fd)
{
#if defined(BIOCSDIRECTION)
	unsigned int dir = BPF_D_IN;

	return ioctl(fd, BIOCSDIRECTION, &dir);
#elif defined(BIOCSDIRFILT)
	unsigned int dir = BPF_DIRECTION_OUT;

	return ioctl(fd, BIOCSDIRFILT, &dir);
#elif defined(BIOCSSEESENT)
	unsigned int seesent = 0;

	return ioctl(fd, BIOCSSEESENT, &seesent);
#else
#error "bpf(4) can't filter by direction"
#endif
}

static void bfd_echo_bpf_read(struct event *t)
{
	struct echo_bpf_rx *rx = EVENT_ARG(t);
	uint8_t *p, *end;
	ssize_t len;

	len = read(rx->fd, rx->buf, rx->buflen);
	if (len <= 0) {
		if (len == -1 && (errno == EAGAIN || errno == EINTR))
			goto again;
		/* The interface is gone, the next echo opens a new one. */
		if (bglobal.debug_network)
			zlog_debug("%s: read on ifindex %u: %s", __func__, rx->ifindex,
				   len == 0 ? "eof" : strerror(errno));
		close(rx->fd);
		rx->fd = -1;
		rx->ifindex = IFINDEX_INTERNAL;
		return;
	}

	end = rx->buf + len;
	for (p = rx->buf; p < end;) {
		struct bpf_hdr *bh = (struct bpf_hdr *)p;
		const uint8_t *pkt = p + bh->bh_hdrlen;
		const struct bfd_echo_pkt *bep;
		const struct ip *ip;
		struct bfd_session *bfd;
		struct timeval time_sent;
		uint64_t rtt;
		size_t iplen;

		p += BPF_WORDALIGN(bh->bh_hdrlen + bh->bh_caplen);
		if (bh->bh_caplen < rx->hlen + sizeof(*ip))
			continue;
		ip = (const struct ip *)(pkt + rx->hlen);
		iplen = ip->ip_hl << 2;
		if (bh->bh_caplen < rx->hlen + iplen + sizeof(struct udphdr) + sizeof(*bep))
			continue;
		bep = (const struct bfd_echo_pkt *)(pkt + rx->hlen + iplen + sizeof(struct udphdr));

		/* Only our own echoes: a peer's echo passes here on its way back. */
		bfd = bfd_id_lookup(ntohl(bep->my_discr));
		if (bfd == NULL || bfd->ifp == NULL || bfd->ifp->ifindex != rx->ifindex ||
		    bfd->local_address.sa_sin.sin_family != AF_INET ||
		    bfd->local_address.sa_sin.sin_addr.s_addr != ip->ip_src.s_addr)
			continue;

		time_sent.tv_sec = be64toh(bep->time_sent_sec);
		time_sent.tv_usec = be64toh(bep->time_sent_usec);
		rtt = monotime_since(&time_sent, NULL);
		ptm_bfd_echo_rx(bfd, rtt);
	}

again:
	event_add_read(master, bfd_echo_bpf_read, rx, rx->fd, &rx->ev);
}

static void bfd_echo_bpf_rx_open(struct interface *ifp, unsigned int dlt)
{
	struct bpf_insn insn[16];
	struct bpf_program prog;
	struct echo_bpf_rx *rx;
	struct ifreq ifr;
	unsigned int on = 1;
	unsigned int buflen;
	unsigned int hlen;

	for (rx = echo_bpf_rx_list; rx; rx = rx->next)
		if (rx->ifindex == ifp->ifindex)
			return;

	switch (dlt) {
	case DLT_EN10MB:
		hlen = ETHER_HDR_LEN;
		break;
	case DLT_NULL:
	case DLT_LOOP:
		hlen = 4;
		break;
	default:
		return;
	}
	prog.bf_insns = insn;
	prog.bf_len = bfd_echo_bpf_prog(insn, hlen);

	/* Reuse a slot left by an interface that went away. */
	for (rx = echo_bpf_rx_list; rx; rx = rx->next)
		if (rx->fd == -1)
			break;
	if (rx == NULL) {
		rx = XCALLOC(MTYPE_TMP, sizeof(*rx));
		rx->fd = -1;
		rx->next = echo_bpf_rx_list;
		echo_bpf_rx_list = rx;
	}

	frr_with_privs (&bglobal.bfdd_privs) {
		rx->fd = open("/dev/bpf", O_RDONLY | O_NONBLOCK);
	}
	if (rx->fd == -1) {
		zlog_warn("%s: open(/dev/bpf): %s", __func__, strerror(errno));
		return;
	}

	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifp->name, sizeof(ifr.ifr_name));
	if (ioctl(rx->fd, BIOCSETIF, &ifr) == -1 || ioctl(rx->fd, BIOCIMMEDIATE, &on) == -1 ||
	    bfd_echo_bpf_inbound(rx->fd) == -1 || ioctl(rx->fd, BIOCSETF, &prog) == -1 ||
	    ioctl(rx->fd, BIOCGBLEN, &buflen) == -1) {
		zlog_warn("%s: bpf on %s: %s", __func__, ifp->name, strerror(errno));
		close(rx->fd);
		rx->fd = -1;
		return;
	}

	if (rx->buflen < buflen) {
		XFREE(MTYPE_TMP, rx->buf);
		rx->buf = XMALLOC(MTYPE_TMP, buflen);
		rx->buflen = buflen;
	}
	rx->hlen = hlen;
	rx->ifindex = ifp->ifindex;
	event_add_read(master, bfd_echo_bpf_read, rx, rx->fd, &rx->ev);
}

/*
 * Send an IPv4 echo with the local address as source and destination, so
 * the peer loops it back in its forwarding plane (RFC 5881 section 4).
 */
void ptm_bfd_echo_fp_snd(struct bfd_session *bfd)
{
	uint8_t buf[sizeof(struct ether_header) + sizeof(struct ip) + sizeof(struct udphdr) +
		    sizeof(struct bfd_echo_pkt)];
	struct bfd_echo_pkt *bep;
	struct udphdr *uh;
	struct timeval time_sent;
	struct ip *ip;
	size_t hlen;
	ssize_t len;

	if (bfd->ifp == NULL || !CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MAC_SET))
		return;
	if (bfd_echo_bpf_attach(bfd->ifp) == -1)
		return;
	bfd_echo_bpf_rx_open(bfd->ifp, echo_bpf_dlt);
	if (!CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_ECHO_ACTIVE))
		SET_FLAG(bfd->flags, BFD_SESS_FLAG_ECHO_ACTIVE);

	memset(buf, 0, sizeof(buf));
	switch (echo_bpf_dlt) {
	case DLT_EN10MB: {
		/* The kernel fills in our MAC. */
		struct ether_header *eh = (struct ether_header *)buf;

		memcpy(eh->ether_dhost, bfd->peer_hw_addr, sizeof(eh->ether_dhost));
		eh->ether_type = htons(ETHERTYPE_IP);
		hlen = sizeof(*eh);
		break;
	}
	case DLT_NULL: {
		uint32_t af = AF_INET;

		memcpy(buf, &af, sizeof(af));
		hlen = sizeof(af);
		break;
	}
	case DLT_LOOP: {
		uint32_t af = htonl(AF_INET);

		memcpy(buf, &af, sizeof(af));
		hlen = sizeof(af);
		break;
	}
	default:
		if (bglobal.debug_network)
			zlog_debug("%s: unsupported link type %u on %s", __func__, echo_bpf_dlt,
				   bfd->ifp->name);
		return;
	}

	ip = (struct ip *)(buf + hlen);
	uh = (struct udphdr *)(ip + 1);
	bep = (struct bfd_echo_pkt *)(uh + 1);

	ip->ip_v = IPVERSION;
	ip->ip_hl = sizeof(*ip) >> 2;
	ip->ip_tos = IPTOS_PREC_INTERNETCONTROL;
	ip->ip_len = htons(sizeof(*ip) + sizeof(*uh) + sizeof(*bep));
	ip->ip_id = htons((uint16_t)frr_weak_random());
	ip->ip_ttl = BFD_TTL_VAL;
	ip->ip_p = IPPROTO_UDP;
	ip->ip_src = bfd->local_address.sa_sin.sin_addr;
	ip->ip_dst = bfd->local_address.sa_sin.sin_addr;
	ip->ip_sum = in_cksum(ip, sizeof(*ip));

	/* The UDP checksum is optional over IPv4. */
	uh->uh_sport = htons(BFD_DEF_ECHO_PORT);
	uh->uh_dport = htons(BFD_DEF_ECHO_PORT);
	uh->uh_ulen = htons(sizeof(*uh) + sizeof(*bep));

	bep->ver = BFD_ECHO_VERSION;
	bep->len = BFD_ECHO_PKT_LEN;
	bep->my_discr = htonl(bfd->discrs.my_discr);
	monotime(&time_sent);
	bep->time_sent_sec = htobe64(time_sent.tv_sec);
	bep->time_sent_usec = htobe64(time_sent.tv_usec);

	len = write(echo_bpf_fd, buf, hlen + sizeof(*ip) + sizeof(*uh) + sizeof(*bep));
	if (len == -1) {
		if (bglobal.debug_network)
			zlog_debug("%s: write on %s: %s", __func__, bfd->ifp->name,
				   strerror(errno));
		/* The interface may be gone, attach again next time. */
		echo_bpf_ifindex = IFINDEX_INTERNAL;
		return;
	}

	bfd->stats.tx_echo_pkt++;
}
#endif /* BFD_BSD */

void ptm_bfd_echo_snd(struct bfd_session *bfd)
{
	struct sockaddr *sa;
	socklen_t salen;
	int sd;
	struct bfd_echo_pkt bep;
	struct sockaddr_in sin;
	struct sockaddr_in6 sin6;
	struct in6_pktinfo pktinfo = {};
	const struct in6_pktinfo *pktinfop = NULL;
	struct bfd_vrf_global *bvrf = bfd_vrf_look_by_session(bfd);

	if (!bvrf)
		return;
	if (!CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_ECHO_ACTIVE))
		SET_FLAG(bfd->flags, BFD_SESS_FLAG_ECHO_ACTIVE);

	memset(&bep, 0, sizeof(bep));
	bep.ver = BFD_ECHO_VERSION;
	bep.len = BFD_ECHO_PKT_LEN;
	bep.my_discr = htonl(bfd->discrs.my_discr);

	if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_IPV6)) {
		if (bvrf->bg_echov6 == -1)
			return;
		sd = bvrf->bg_echov6;
		memset(&sin6, 0, sizeof(sin6));
		sin6.sin6_family = AF_INET6;
		memcpy(&sin6.sin6_addr, &bfd->key.peer, sizeof(sin6.sin6_addr));
		if (bfd->ifp && IN6_IS_ADDR_LINKLOCAL(&sin6.sin6_addr))
			sin6.sin6_scope_id = bfd->ifp->ifindex;

		sin6.sin6_port = htons(BFD_DEF_ECHO_PORT);
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
		sin6.sin6_len = sizeof(sin6);
#endif /* HAVE_STRUCT_SOCKADDR_SA_LEN */

		/*
		 * The echo socket is shared and unbound, so the kernel would
		 * otherwise pick any address on the outgoing interface. The peer
		 * reflects only echoes whose source names a known session, so an
		 * arbitrary source gets the echo dropped there.
		 */
		memcpy(&pktinfo.ipi6_addr, &bfd->key.local, sizeof(pktinfo.ipi6_addr));
		if (bfd->ifp)
			pktinfo.ipi6_ifindex = bfd->ifp->ifindex;
		pktinfop = &pktinfo;

		sa = (struct sockaddr *)&sin6;
		salen = sizeof(sin6);
	} else {
		sd = bvrf->bg_echo;
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		memcpy(&sin.sin_addr, &bfd->key.peer, sizeof(sin.sin_addr));
		sin.sin_port = htons(BFD_DEF_ECHO_PORT);
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
		sin.sin_len = sizeof(sin);
#endif /* HAVE_STRUCT_SOCKADDR_SA_LEN */

		sa = (struct sockaddr *)&sin;
		salen = sizeof(sin);
	}
	if (bp_udp_send(sd, BFD_TTL_VAL, (uint8_t *)&bep, sizeof(bep), sa, salen, pktinfop) == -1)
		return;

	bfd->stats.tx_echo_pkt++;
}

static int ptm_bfd_process_echo_pkt(struct bfd_vrf_global *bvrf, int s)
{
	struct bfd_session *bfd;
	uint32_t my_discr = 0;
	uint64_t my_rtt = 0;
	uint8_t ttl = 0;

	/* Receive and parse echo packet. */
	if (bp_bfd_echo_in(bvrf, s, &ttl, &my_discr, &my_rtt) == -1)
		return 0;

	/* Your discriminator not zero - use it to find session */
	bfd = bfd_id_lookup(my_discr);
	if (bfd == NULL) {
		if (bglobal.debug_network)
			zlog_debug("echo-packet: no matching session (id:%u)",
				   my_discr);
		return -1;
	}

	return ptm_bfd_echo_rx(bfd, my_rtt);
}

/* Account an echo packet that came back for @bfd. */
static int ptm_bfd_echo_rx(struct bfd_session *bfd, uint64_t my_rtt)
{
	if (!CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_ECHO_ACTIVE)) {
		if (bglobal.debug_network)
			zlog_debug("echo-packet: echo disabled [%s] (id:%u)", bs_to_string(bfd),
				   bfd->discrs.my_discr);
		return -1;
	}

	/* RTT Calculation: add current RTT to samples */
	if (my_rtt != 0) {
		bfd->rtt[bfd->rtt_index] = my_rtt;
		bfd->rtt_index++;
		if (bfd->rtt_index >= BFD_RTT_SAMPLE)
			bfd->rtt_index = 0;
		if (bfd->rtt_valid < BFD_RTT_SAMPLE)
			bfd->rtt_valid++;
	}

	bfd->stats.rx_echo_pkt++;

	/* Compute detect time */
	bfd->echo_detect_TO = bfd->remote_detect_mult * bfd->echo_xmt_TO;

	/* Update sbfd-echo session state */
	if (bfd->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO) {
		sbfd_echo_state_handler(bfd, PTM_BFD_UP);

		if (bfd->echo_xmt_TO != bfd->timers.desired_min_echo_tx) {
			bfd->echo_xmt_TO = bfd->timers.desired_min_echo_tx;
			//reset xmt timer TO after UP
			ptm_bfd_start_xmt_timer(bfd, true);
		}

		bfd->echo_detect_TO = bfd->detect_mult * bfd->echo_xmt_TO;
		/* Update sbfd echo receive timeout. */
		if (bfd->echo_detect_TO > 0)
			sbfd_echo_recvtimer_update(bfd);
		return 0;
	}

	/* Update bfd-echo receive timeout. */
	if (bfd->echo_detect_TO > 0)
		bfd_echo_recvtimer_update(bfd);

	return 0;
}

void ptm_bfd_snd(struct bfd_session *bfd, int fbit)
{
	unsigned char send_buffer[256];
	struct bfd_pkt cp = {};
	size_t packet_len = BFD_PKT_LEN;
	struct key *key = NULL;
	enum bfd_auth_type pkt_auth_type = BFD_AUTH_TYPE_RESERVED;
	unsigned char *auth_payload_ptr;
	uint8_t auth_section_len;

	/* Check for passive mode with zero discriminator */
	if (bfd->discrs.remote_discr == 0 && CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_PASSIVE))
		return;

	memset(send_buffer, 0, sizeof(send_buffer));

	/* Set fields according to section 6.5.7 */
	cp.diag = bfd->local_diag;
	BFD_SETVER(cp.diag, BFD_VERSION);
	cp.flags = 0;
	BFD_SETSTATE(cp.flags, bfd->ses_state);

	if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_CBIT))
		BFD_SETCBIT(cp.flags, BFD_CBIT);

	/*
	 * The Demand bit is only set once both systems are Up.
	 *
	 * RFC 5880, Section 6.8.6.
	 */
	BFD_SETDEMANDBIT(cp.flags, CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_DEMAND) &&
					   bfd->ses_state == PTM_BFD_UP &&
					   bfd->remote_ses_state == PTM_BFD_UP);

	/* Polling and Final can't be set at the same time.
	 *
	 * RFC 5880, Section 6.5.
	 */
	BFD_SETFBIT(cp.flags, fbit);
	if (fbit == 0)
		BFD_SETPBIT(cp.flags, bfd->polling);

	cp.detect_mult = bfd->detect_mult;

	cp.discrs.my_discr = htonl(bfd->discrs.my_discr);
	cp.discrs.remote_discr = htonl(bfd->discrs.remote_discr);
	if (bfd->ses_state == PTM_BFD_UP) {
		cp.timers.desired_min_tx = htonl(bfd->timers.desired_min_tx);
		cp.timers.required_min_rx = htonl(bfd->timers.required_min_rx);
	} else {
		/*
		 * RFC 5880 6.8.1
		 * When state is not Up, we must use 1 second to avoid
		 * packet storms.
		 */
		cp.timers.desired_min_tx = htonl(MAX(bfd->timers.desired_min_tx, 1000000));
		cp.timers.required_min_rx = htonl(MAX(bfd->timers.required_min_rx, 1000000));
	}
	cp.timers.required_min_echo = htonl(bfd->timers.required_min_echo_rx);

	/* Authentication Handling */
	if (bfd->kc) {
		key = bfd_keychain_key_find_active(bfd->kc, bfd->auth_meticulous);
		if (key)
			pkt_auth_type = map_keychain_algo_to_bfd_auth_type(key->hash_algo,
									   bfd->auth_meticulous);
	}
	if (pkt_auth_type == BFD_AUTH_TYPE_SIMPLE_PASSWORD) {
		auth_section_len = 3 + strlen(key->string);
		packet_len = BFD_PKT_LEN + auth_section_len;

		cp.len = packet_len;
		SET_FLAG(cp.flags, BFD_ABIT);

		/* Copy base header into buffer NOW, before appending auth payload */
		memcpy(send_buffer, &cp, BFD_PKT_LEN);

		auth_payload_ptr = send_buffer + BFD_PKT_LEN;
		*auth_payload_ptr++ = BFD_AUTH_TYPE_SIMPLE_PASSWORD;
		*auth_payload_ptr++ = auth_section_len;
		*auth_payload_ptr++ = key->index;
		memcpy(auth_payload_ptr, key->string, strlen(key->string));

#ifdef CRYPTO_OPENSSL
	} else if ((pkt_auth_type == BFD_AUTH_TYPE_KEYED_SHA1) ||
		   (pkt_auth_type == BFD_AUTH_TYPE_METICULOUS_KEYED_SHA1)) {
		const EVP_MD *md_alg = EVP_sha1();
		unsigned int digest_len = 0;
		unsigned char digest[20]; // SHA1 is always 20 bytes
		uint32_t seq_num_n;

		if (md_alg) {
			/* RFC 5880: Keyed SHA1 Auth section is exactly 28 bytes */
			auth_section_len = 28;
			packet_len = BFD_PKT_LEN + auth_section_len;
			cp.len = packet_len;

			SET_FLAG(cp.flags, BFD_ABIT);

			memcpy(send_buffer, &cp, BFD_PKT_LEN);
			auth_payload_ptr = send_buffer + BFD_PKT_LEN;

			*auth_payload_ptr++ = pkt_auth_type;
			*auth_payload_ptr++ = auth_section_len;
			*auth_payload_ptr++ = key->index;
			*auth_payload_ptr++ = 0; /* Reserved */

			bfd->auth_seq_num++;
			seq_num_n = htonl(bfd->auth_seq_num);
			memcpy(auth_payload_ptr, &seq_num_n, sizeof(seq_num_n));
			auth_payload_ptr += sizeof(seq_num_n);

			/* SHA1 Auth Data is 20 bytes. */
			memset(auth_payload_ptr, 0, 20);
			if (key->hash_algo == KEYCHAIN_ALGO_SHA1) {
				/*
				 * RFC 5880 Section 6.7.4: the key, zero
				 * padded, in place of the digest, then SHA1
				 * over the whole packet.
				 */
				memcpy(auth_payload_ptr, key->string, strlen(key->string));
				EVP_Digest(send_buffer, packet_len, digest, &digest_len, md_alg,
					   NULL);
			} else {
				/* HMAC-SHA1 over the packet, digest zeroed. */
				HMAC(md_alg, key->string, strlen(key->string), send_buffer,
				     packet_len, digest, &digest_len);
			}

			memcpy(auth_payload_ptr, digest, 20);
		}
#endif /* CRYPTO_OPENSSL */
	} else {
		/*
		 * RFC 5880 Section 6.7 has no unauthenticated mode for a
		 * session configured to authenticate. Reaching here with a
		 * keychain attached means nothing could be built for it: no
		 * usable key, or a type this build cannot produce. Sending in
		 * the clear would leave the link unprotected while `show bfd
		 * peer` still reports authentication, so send nothing.
		 */
		if (bfd->kc)
			return;

		cp.len = packet_len;
		/* No Auth: Ensure we still copy the header to the send buffer! */
		memcpy(send_buffer, &cp, BFD_PKT_LEN);
	}

	if (_ptm_bfd_send(bfd, NULL, send_buffer, cp.len) != 0)
		return;

	bfd->stats.tx_ctrl_pkt++;
}

#ifdef BFD_LINUX
/*
 * receive the ipv4 echo packet that was loopback in the peers forwarding plane
 */
static ssize_t bfd_recv_ipv4_fp(int sd, uint8_t *msgbuf, size_t msgbuflen, uint8_t *ttl,
				ifindex_t *ifindex, struct sockaddr_any *local,
				struct sockaddr_any *peer)
{
	ssize_t mlen;
	struct sockaddr_ll msgaddr;
	struct msghdr msghdr;
	struct iovec iov[1];
	uint16_t recv_checksum;
	uint16_t checksum;
	struct iphdr *ip;
	struct udphdr *uh;

	/* Prepare the recvmsg params. */
	iov[0].iov_base = msgbuf;
	iov[0].iov_len = msgbuflen;

	memset(&msghdr, 0, sizeof(msghdr));
	msghdr.msg_name = &msgaddr;
	msghdr.msg_namelen = sizeof(msgaddr);
	msghdr.msg_iov = iov;
	msghdr.msg_iovlen = 1;

	mlen = recvmsg(sd, &msghdr, MSG_DONTWAIT);
	if (mlen == -1) {
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
			frrtrace(3, frr_bfd, socket_error, 4, 0, errno);
			zlog_err("%s: recv failed: %s", __func__,
				 strerror(errno));
		}

		return -1;
	}

	/* Validate read size: must have the headers */
	if (mlen < (int)(sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr))) {
		if (bglobal.debug_network)
			zlog_debug("%s: invalid read: len %zd too short", __func__, mlen);
		return -1;
	}

	ip = (struct iphdr *)(msgbuf + sizeof(struct ethhdr));

	/* verify ip checksum */
	recv_checksum = ip->check;
	ip->check = 0;
	checksum = in_cksum((const void *)ip, sizeof(struct iphdr));
	if (recv_checksum != checksum) {
		if (bglobal.debug_network)
			zlog_debug(
				"%s: invalid iphdr checksum expected 0x%x rcvd 0x%x",
				__func__, checksum, recv_checksum);
		return -1;
	}

	*ttl = ip->ttl;
	if (*ttl != 254) {
		if (bglobal.debug_network)
			zlog_debug("%s: invalid TTL: %u", __func__, *ttl);
		return -1;
	}

	local->sa_sin.sin_family = AF_INET;
	memcpy(&local->sa_sin.sin_addr, &ip->saddr, sizeof(ip->saddr));
	peer->sa_sin.sin_family = AF_INET;
	memcpy(&peer->sa_sin.sin_addr, &ip->daddr, sizeof(ip->daddr));

	*ifindex = msgaddr.sll_ifindex;

	/* verify udp checksum */
	uh = (struct udphdr *)(msgbuf + sizeof(struct iphdr) +
			       sizeof(struct ethhdr));

	/* Validate read size: UDP header length */
	if ((mlen < (ssize_t)(sizeof(struct ethhdr) + sizeof(struct iphdr) + ntohs(uh->len)))) {
		if (bglobal.debug_network)
			zlog_debug("%s: invalid UDP len %d overflows recv len %zd ",
				   __func__, ntohs(uh->len), mlen);
		return -1;
	}

	recv_checksum = uh->check;
	uh->check = 0;
	checksum = bfd_pkt_checksum(uh, ntohs(uh->len),
				    (struct in6_addr *)&ip->saddr, AF_INET);
	if (recv_checksum != checksum) {
		if (bglobal.debug_network)
			zlog_debug(
				"%s: invalid udphdr checksum expected 0x%x rcvd 0x%x",
				__func__, checksum, recv_checksum);
		return -1;
	}
	return mlen;
}
#endif

ssize_t bfd_recv_ipv4(int sd, uint8_t *msgbuf, size_t msgbuflen, uint8_t *ttl,
		      ifindex_t *ifindex, struct sockaddr_any *local,
		      struct sockaddr_any *peer)
{
	struct cmsghdr *cm;
	ssize_t mlen;
	struct sockaddr_in msgaddr;
	struct msghdr msghdr;
	struct iovec iov[1];
	uint8_t cmsgbuf[255];

	/* Prepare the recvmsg params. */
	iov[0].iov_base = msgbuf;
	iov[0].iov_len = msgbuflen;

	memset(&msghdr, 0, sizeof(msghdr));
	msghdr.msg_name = &msgaddr;
	msghdr.msg_namelen = sizeof(msgaddr);
	msghdr.msg_iov = iov;
	msghdr.msg_iovlen = 1;
	msghdr.msg_control = cmsgbuf;
	msghdr.msg_controllen = sizeof(cmsgbuf);

	mlen = recvmsg(sd, &msghdr, MSG_DONTWAIT);
	if (mlen == -1) {
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
			frrtrace(3, frr_bfd, socket_error, 4, 2, errno);
			zlog_err("ipv4-recv: recv failed: %s", strerror(errno));
		}

		return -1;
	}

	/* Get source address */
	peer->sa_sin = *((struct sockaddr_in *)(msghdr.msg_name));

	/* Get and check TTL */
	for (cm = CMSG_FIRSTHDR(&msghdr); cm != NULL;
	     cm = CMSG_NXTHDR(&msghdr, cm)) {
		if (cm->cmsg_level != IPPROTO_IP)
			continue;

		switch (cm->cmsg_type) {
#ifdef BFD_LINUX
		case IP_TTL: {
			uint32_t ttlval;

			memcpy(&ttlval, CMSG_DATA(cm), sizeof(ttlval));
			if (ttlval > 255) {
				if (bglobal.debug_network)
					zlog_debug("%s: invalid TTL: %u",
						   __func__, ttlval);
				return -1;
			}
			*ttl = ttlval;
			break;
		}

		case IP_PKTINFO: {
			struct in_pktinfo *pi =
				(struct in_pktinfo *)CMSG_DATA(cm);

			if (pi == NULL)
				break;

			local->sa_sin.sin_family = AF_INET;
			local->sa_sin.sin_addr = pi->ipi_addr;
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
			local->sa_sin.sin_len = sizeof(local->sa_sin);
#endif /* HAVE_STRUCT_SOCKADDR_SA_LEN */

			*ifindex = pi->ipi_ifindex;
			break;
		}
#endif /* BFD_LINUX */
#ifdef BFD_BSD
		case IP_RECVTTL: {
			memcpy(ttl, CMSG_DATA(cm), sizeof(*ttl));
			break;
		}

		case IP_RECVDSTADDR: {
			struct in_addr ia;

			memcpy(&ia, CMSG_DATA(cm), sizeof(ia));
			local->sa_sin.sin_family = AF_INET;
			local->sa_sin.sin_addr = ia;
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
			local->sa_sin.sin_len = sizeof(local->sa_sin);
#endif /* HAVE_STRUCT_SOCKADDR_SA_LEN */
			break;
		}
#endif /* BFD_BSD */

		default:
			/*
			 * On *BSDs we expect to land here when skipping
			 * the IP_RECVIF header. It will be handled by
			 * getsockopt_ifindex() below.
			 */
			/* NOTHING */
			break;
		}
	}

	/* OS agnostic way of getting interface name. */
	if (*ifindex == IFINDEX_INTERNAL)
		*ifindex = getsockopt_ifindex(AF_INET, &msghdr);

	return mlen;
}

ssize_t bfd_recv_ipv6(int sd, uint8_t *msgbuf, size_t msgbuflen, uint8_t *ttl,
		      ifindex_t *ifindex, struct sockaddr_any *local,
		      struct sockaddr_any *peer)
{
	struct cmsghdr *cm;
	struct in6_pktinfo *pi6 = NULL;
	ssize_t mlen;
	uint32_t ttlval;
	struct sockaddr_in6 msgaddr6;
	struct msghdr msghdr6;
	struct iovec iov[1];
	uint8_t cmsgbuf6[255];

	/* Prepare the recvmsg params. */
	iov[0].iov_base = msgbuf;
	iov[0].iov_len = msgbuflen;

	memset(&msghdr6, 0, sizeof(msghdr6));
	msghdr6.msg_name = &msgaddr6;
	msghdr6.msg_namelen = sizeof(msgaddr6);
	msghdr6.msg_iov = iov;
	msghdr6.msg_iovlen = 1;
	msghdr6.msg_control = cmsgbuf6;
	msghdr6.msg_controllen = sizeof(cmsgbuf6);

	mlen = recvmsg(sd, &msghdr6, MSG_DONTWAIT);
	if (mlen == -1) {
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
			frrtrace(3, frr_bfd, socket_error, 4, 4, errno);
			zlog_err("ipv6-recv: recv failed: %s", strerror(errno));
		}

		return -1;
	}

	/* Get source address */
	peer->sa_sin6 = *((struct sockaddr_in6 *)(msghdr6.msg_name));

	/* Get and check TTL */
	for (cm = CMSG_FIRSTHDR(&msghdr6); cm != NULL;
	     cm = CMSG_NXTHDR(&msghdr6, cm)) {
		if (cm->cmsg_level != IPPROTO_IPV6)
			continue;

		if (cm->cmsg_type == IPV6_HOPLIMIT) {
			memcpy(&ttlval, CMSG_DATA(cm), sizeof(ttlval));
			if (ttlval > 255) {
				if (bglobal.debug_network)
					zlog_debug("%s: invalid TTL: %u",
						   __func__, ttlval);
				return -1;
			}

			*ttl = ttlval;
		} else if (cm->cmsg_type == IPV6_PKTINFO) {
			pi6 = (struct in6_pktinfo *)CMSG_DATA(cm);
			if (pi6) {
				local->sa_sin6.sin6_family = AF_INET6;
				local->sa_sin6.sin6_addr = pi6->ipi6_addr;
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
				local->sa_sin6.sin6_len = sizeof(local->sa_sin6);
#endif /* HAVE_STRUCT_SOCKADDR_SA_LEN */

				*ifindex = pi6->ipi6_ifindex;

				/* Set scope ID for link local addresses. */
				if (IN6_IS_ADDR_LINKLOCAL(
					    &peer->sa_sin6.sin6_addr))
					peer->sa_sin6.sin6_scope_id = *ifindex;
				if (IN6_IS_ADDR_LINKLOCAL(
					    &local->sa_sin6.sin6_addr))
					local->sa_sin6.sin6_scope_id = *ifindex;
			}
		}
	}

	return mlen;
}

/*
 * An initiator's transmission interval: one second or more while not Up,
 * which covers a reflector's AdminDown (RFC 7880, Section 7.3.3); when Up,
 * the slower of its own Desired Min TX and the reflector's Required Min RX
 * (RFC 5880, Section 6.8.7), an increase waiting for the Poll Sequence to
 * end (Section 6.8.3).
 */
static void sbfd_init_xmt_update(struct bfd_session *bs)
{
	uint64_t xmt_TO = BFD_DEF_SLOWTX;

	if (bs->ses_state == PTM_BFD_UP)
		xmt_TO = MAX(bs->timers.desired_min_tx, bs->remote_timers.required_min_rx);

	if (xmt_TO == bs->xmt_TO || (bs->polling && xmt_TO > bs->xmt_TO))
		return;

	bs->xmt_TO = xmt_TO;
	ptm_bfd_start_xmt_timer(bs, false);
}

static void bfd_sd_reschedule(struct bfd_vrf_global *bvrf, int sd)
{
	if (sd == bvrf->bg_shop) {
		event_cancel(&bvrf->bg_ev[0]);
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_shop,
			       &bvrf->bg_ev[0]);
	} else if (sd == bvrf->bg_mhop) {
		event_cancel(&bvrf->bg_ev[1]);
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_mhop,
			       &bvrf->bg_ev[1]);
	} else if (sd == bvrf->bg_shop6) {
		event_cancel(&bvrf->bg_ev[2]);
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_shop6,
			       &bvrf->bg_ev[2]);
	} else if (sd == bvrf->bg_mhop6) {
		event_cancel(&bvrf->bg_ev[3]);
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_mhop6,
			       &bvrf->bg_ev[3]);
	} else if (sd == bvrf->bg_echo) {
		event_cancel(&bvrf->bg_ev[4]);
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_echo,
			       &bvrf->bg_ev[4]);
	} else if (sd == bvrf->bg_echov6) {
		event_cancel(&bvrf->bg_ev[5]);
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_echov6,
			       &bvrf->bg_ev[5]);
	} else if (sd == bvrf->bg_initv6) {
		event_cancel(&bvrf->bg_ev[6]);
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_initv6, &bvrf->bg_ev[6]);
	} else if (sd == bvrf->bg_initv4) {
		event_cancel(&bvrf->bg_ev[7]);
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_initv4, &bvrf->bg_ev[7]);
	}
}

PRINTFRR(6, 7)
static void cp_debug(bool mhop, struct sockaddr_any *peer,
		     struct sockaddr_any *local, ifindex_t ifindex,
		     vrf_id_t vrfid, const char *fmt, ...)
{
	char buf[512], peerstr[128], localstr[128], portstr[64], vrfstr[64];
	va_list vl;

	/* Don't to any processing if debug is disabled. */
	if (bglobal.debug_network == false)
		return;

	if (peer->sa_sin.sin_family)
		snprintf(peerstr, sizeof(peerstr), " peer:%s", satostr(peer));
	else
		peerstr[0] = 0;

	if (local->sa_sin.sin_family)
		snprintf(localstr, sizeof(localstr), " local:%s",
			 satostr(local));
	else
		localstr[0] = 0;

	if (ifindex != IFINDEX_INTERNAL)
		snprintf(portstr, sizeof(portstr), " port:%u", ifindex);
	else
		portstr[0] = 0;

	if (vrfid != VRF_DEFAULT)
		snprintf(vrfstr, sizeof(vrfstr), " vrf:%u", vrfid);
	else
		vrfstr[0] = 0;

	va_start(vl, fmt);
	vsnprintf(buf, sizeof(buf), fmt, vl);
	va_end(vl);

	zlog_debug("control-packet: %s [mhop:%s%s%s%s%s]", buf,
		   mhop ? "yes" : "no", peerstr, localstr, portstr, vrfstr);
}

static bool bfd_check_auth(struct bfd_session *bfd, const struct bfd_pkt *cp)
{
	struct sockaddr_any peer_sa, local_sa;
	const uint8_t *auth_section;
	uint8_t received_auth_type;
	uint8_t auth_len;
	const char *local_pwd = NULL;
	const char *remote_pwd;
	size_t remote_pwd_len;
	uint8_t expected_auth_type = BFD_AUTH_TYPE_RESERVED;
	struct key *active_key = NULL;
	uint8_t received_key_id;
	struct key *key;

	(void)bfd;

	/* Prepare sockaddr_any structures for cp_debug */
	memset(&peer_sa, 0, sizeof(peer_sa));
	memset(&local_sa, 0, sizeof(local_sa));

	if (bfd->key.family == AF_INET) {
		peer_sa.sa_sin.sin_family = AF_INET;
		memcpy(&peer_sa.sa_sin.sin_addr, &bfd->key.peer, sizeof(struct in_addr));
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
		peer_sa.sa_sin.sin_len = sizeof(struct sockaddr_in);
#endif
		local_sa.sa_sin.sin_family = AF_INET;
		memcpy(&local_sa.sa_sin.sin_addr, &bfd->key.local, sizeof(struct in_addr));
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
		local_sa.sa_sin.sin_len = sizeof(struct sockaddr_in);
#endif
	} else if (bfd->key.family == AF_INET6) {
		peer_sa.sa_sin6.sin6_family = AF_INET6;
		memcpy(&peer_sa.sa_sin6.sin6_addr, &bfd->key.peer, sizeof(struct in6_addr));
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
		peer_sa.sa_sin6.sin6_len = sizeof(struct sockaddr_in6);
#endif
		local_sa.sa_sin6.sin6_family = AF_INET6;
		memcpy(&local_sa.sa_sin6.sin6_addr, &bfd->key.local, sizeof(struct in6_addr));
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
		local_sa.sa_sin6.sin6_len = sizeof(struct sockaddr_in6);
#endif
	}

	/* Check current expected auth type to prevent stale cache drops */
	if (bfd->kc)
		active_key = bfd_keychain_key_find_active(bfd->kc, bfd->auth_meticulous);
	if (bfd->kc && active_key)
		expected_auth_type = map_keychain_algo_to_bfd_auth_type(active_key->hash_algo,
									bfd->auth_meticulous);
	if (!CHECK_FLAG(cp->flags, BFD_ABIT)) {
		/*
		 * Tested on the keychain rather than on the key found in it.
		 * A keychain holding nothing usable must still refuse an
		 * unauthenticated peer, or a key the local system cannot load
		 * silently disables authentication on the link.
		 */
		if (bfd->kc) {
			cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa, &local_sa,
				 bfd->ifp ? bfd->ifp->ifindex : 0, bfd->vrf ? bfd->vrf->vrf_id : 0,
				 "Auth: enabled on session, but peer sent no auth");
			return false;
		}
		return true;
	}

	if (expected_auth_type == BFD_AUTH_TYPE_RESERVED) {
		cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa, &local_sa,
			 bfd->ifp ? bfd->ifp->ifindex : 0, bfd->vrf ? bfd->vrf->vrf_id : 0,
			 "Auth: not enabled on session but peer sent auth");
		return false;
	}

	if (cp->len < BFD_PKT_LEN + 2) {
		cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa, &local_sa,
			 bfd->ifp ? bfd->ifp->ifindex : 0, bfd->vrf ? bfd->vrf->vrf_id : 0,
			 "Auth: packet too short to contain auth type/length");
		return false;
	}

	auth_section = (const uint8_t *)cp + BFD_PKT_LEN;
	received_auth_type = auth_section[0];
	auth_len = auth_section[1];

	if (cp->len < (BFD_PKT_LEN + auth_len)) {
		cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa, &local_sa,
			 bfd->ifp ? bfd->ifp->ifindex : 0, bfd->vrf ? bfd->vrf->vrf_id : 0,
			 "Auth: packet length too short for auth data");
		return false;
	}

	if (received_auth_type != expected_auth_type) {
		cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa, &local_sa,
			 bfd->ifp ? bfd->ifp->ifindex : 0, bfd->vrf ? bfd->vrf->vrf_id : 0,
			 "Auth: type mismatch (remote %s)",
			 bfd_auth_type_get_description(received_auth_type));
		bfd->stats.rx_pkt_authentication_type_mismatch++;
		return false;
	}

	switch (received_auth_type) {
	case BFD_AUTH_TYPE_SIMPLE_PASSWORD: {
		if (auth_len < 3) {
			cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa, &local_sa,
				 bfd->ifp ? bfd->ifp->ifindex : 0, bfd->vrf ? bfd->vrf->vrf_id : 0,
				 "Auth: authentication length header too short");
			return false;
		}

		if (bfd->kc) {
			received_key_id = auth_section[2];
			key = key_lookup_for_accept(bfd->kc, received_key_id, false);
			if (!key || !key->string) {
				cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa,
					 &local_sa, bfd->ifp ? bfd->ifp->ifindex : 0,
					 bfd->vrf ? bfd->vrf->vrf_id : 0,
					 "Auth: key ID %u not found for simple password",
					 received_key_id);
				return false;
			}
			local_pwd = key->string;
		}

		remote_pwd = (const char *)&auth_section[3];
		remote_pwd_len = auth_len - 3;

		if (!local_pwd || strlen(local_pwd) != remote_pwd_len ||
		    memcmp(local_pwd, remote_pwd, remote_pwd_len) != 0) {
			cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa, &local_sa,
				 bfd->ifp ? bfd->ifp->ifindex : 0, bfd->vrf ? bfd->vrf->vrf_id : 0,
				 "Auth: simple password mismatch");
			bfd->stats.rx_pkt_authentication_simple_password_mismatch++;
			return false;
		}
		break;
	}
#ifdef CRYPTO_OPENSSL
	case BFD_AUTH_TYPE_KEYED_SHA1:
	case BFD_AUTH_TYPE_METICULOUS_KEYED_SHA1: {
		uint32_t received_seq_num;
		unsigned int digest_len;
		unsigned char computed_digest[KEYCHAIN_MAX_HASH_SIZE];
		const unsigned char *received_digest;
		unsigned char msgbuf[BFD_PACKET_SIZE];
		const EVP_MD *md_alg = EVP_sha1();

		if (auth_len < 28) {
			cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa, &local_sa,
				 bfd->ifp ? bfd->ifp->ifindex : 0, bfd->vrf ? bfd->vrf->vrf_id : 0,
				 "Auth SHA1 length too short");
			return false;
		}
		if (!bfd->kc) {
			cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa, &local_sa,
				 bfd->ifp ? bfd->ifp->ifindex : 0, bfd->vrf ? bfd->vrf->vrf_id : 0,
				 "Auth: keychain configured but no keychain found");
			return false;
		}
		received_key_id = auth_section[2];
		key = key_lookup_for_accept(bfd->kc, received_key_id, true);
		if (!key || !key->string) {
			cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa, &local_sa,
				 bfd->ifp ? bfd->ifp->ifindex : 0, bfd->vrf ? bfd->vrf->vrf_id : 0,
				 "Auth: key ID %u not found or invalid in keychain %s",
				 received_key_id, bfd->kc->name);
			return false;
		}

		/* RFC 5880 6.8.1: Sequence Number Validation for ALL Cryptographic Auth */
		memcpy(&received_seq_num, auth_section + 4, sizeof(received_seq_num));
		received_seq_num = ntohl(received_seq_num);

		/*
		 * RFC 5880 Section 6.8.1: the expected sequence number is no
		 * longer known once nothing has been received for twice the
		 * detection time, so that it resynchronises when the remote
		 * system restarts.
		 */
		if (bfd->auth_seq_known && bfd->detect_TO &&
		    monotime_since(&bfd->auth_last_rx_time, NULL) >
			    (int64_t)(2 * bfd->detect_TO))
			bfd->auth_seq_known = false;

		if (bfd->auth_seq_known) {
			bool meticulous = received_auth_type ==
					  BFD_AUTH_TYPE_METICULOUS_KEYED_SHA1;
			uint32_t lowest = meticulous ? 1 : 0;
			/*
			 * RFC 5880 names the local state variable
			 * bfd.DetectMult and the header field Detect Mult;
			 * Section 6.7.4 asks for the latter, which is the
			 * value carried by the packet being checked.
			 * bfd_recv_cb() has already discarded the packet if
			 * that field is zero.
			 */
			uint32_t highest = 3 * cp->detect_mult;
			uint32_t distance;

			/*
			 * The window is bfd.RcvAuthSeq to bfd.RcvAuthSeq +
			 * (3 * Detect Mult) inclusive, one past that for the
			 * meticulous variants. Unsigned subtraction gives the
			 * circular number space the RFC asks for: a sequence
			 * number behind the stored one wraps to a distance
			 * larger than the window and is rejected.
			 */
			distance = received_seq_num - bfd->auth_last_rx_seq_num;
			if (distance < lowest || distance > highest) {
				cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa,
					 &local_sa, bfd->ifp ? bfd->ifp->ifindex : 0,
					 bfd->vrf ? bfd->vrf->vrf_id : 0,
					 "Auth: sequence number %u outside window %u..%u",
					 received_seq_num, bfd->auth_last_rx_seq_num + lowest,
					 bfd->auth_last_rx_seq_num + highest);
				if (meticulous)
					bfd->stats.rx_pkt_authentication_keyed_sha1_sequence_meticulous_error++;
				else
					bfd->stats.rx_pkt_authentication_keyed_sha1_sequence_error++;
				return false;
			}
		}

		/* Validate Digest */
		digest_len = keychain_get_hash_len(key->hash_algo);
		if (digest_len > KEYCHAIN_MAX_HASH_SIZE || digest_len == 0)
			return false;

		received_digest = auth_section + 8;

		memcpy(msgbuf, cp, cp->len);
		/* Recompute over the packet as sent, as in ptm_bfd_snd(). */
		memset(msgbuf + BFD_PKT_LEN + 8, 0, digest_len);
		if (key->hash_algo == KEYCHAIN_ALGO_SHA1) {
			if (strlen(key->string) > digest_len)
				return false;
			memcpy(msgbuf + BFD_PKT_LEN + 8, key->string, strlen(key->string));
			EVP_Digest(msgbuf, cp->len, computed_digest, &digest_len, md_alg, NULL);
		} else {
			HMAC(md_alg, key->string, strlen(key->string), msgbuf, cp->len,
			     computed_digest, &digest_len);
		}

		if (memcmp(received_digest, computed_digest, digest_len) != 0) {
			cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa, &local_sa,
				 bfd->ifp ? bfd->ifp->ifindex : 0, bfd->vrf ? bfd->vrf->vrf_id : 0,
				 "BFD: Auth digest mismatch for key ID %u", received_key_id);
			bfd->stats.rx_pkt_authentication_keyed_sha1_mismatch++;
			return false;
		}

		/*
		 * Accepted. The replay window moves only now, after the digest
		 * has been verified, so that a packet failing authentication
		 * cannot advance it.
		 */
		bfd->auth_last_rx_seq_num = received_seq_num;
		bfd->auth_seq_known = true;
		monotime(&bfd->auth_last_rx_time);

		break;
	}
#endif /* CRYPTO_OPENSSL */
	default:
		cp_debug(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MH), &peer_sa, &local_sa,
			 bfd->ifp ? bfd->ifp->ifindex : 0, bfd->vrf ? bfd->vrf->vrf_id : 0,
			 "Auth: unsupported authentication type %u", received_auth_type);
		return false;
	}

	return true;
}

/* Whether a packet came to the address an S-BFD initiator sends from. */
static bool sbfd_init_dst_ok(const struct bfd_session *bs, const struct sockaddr_any *local)
{
	static const struct in6_addr any = {};

	if (!memcmp(&bs->key.local, &any, sizeof(any)))
		return true;
	if (bs->key.family == AF_INET)
		return !memcmp(&bs->key.local, &local->sa_sin.sin_addr, sizeof(struct in_addr));
	return IPV6_ADDR_SAME(&bs->key.local, &local->sa_sin6.sin6_addr);
}

/*
 * Validate a control packet received on sd and run it through its session.
 * The addresses are copies the processing may change. owner is the S-BFD
 * initiator whose port sd is, NULL for the shared sockets.
 */
static void bfd_recv_ctrl(struct bfd_vrf_global *bvrf, int sd, bool is_mhop, uint8_t *msgbuf,
			  ssize_t mlen, uint8_t ttl, ifindex_t ifindex, struct sockaddr_any local,
			  struct sockaddr_any peer, struct bfd_session *owner)
{
	struct bfd_session *bfd;
	struct bfd_pkt *cp;
	vrf_id_t vrfid;
	struct interface *ifp = NULL;

	/*
	 * With netns backend, we have a separate socket in each VRF. It means
	 * that bvrf here is correct and we believe the bvrf->vrf->vrf_id.
	 * With VRF-lite backend, we have a single socket in the default VRF.
	 * It means that we can't believe the bvrf->vrf->vrf_id. But in
	 * VRF-lite, the ifindex is globally unique, so we can retrieve the
	 * correct vrf_id from the interface.
	 */
	vrfid = bvrf->vrf->vrf_id;
	if (ifindex) {
		ifp = if_lookup_by_index(ifindex, vrfid);
		if (ifp)
			vrfid = ifp->vrf->vrf_id;
	}

	/* Require a full fixed BFD control header before parsing/session lookup. */
	if (mlen < BFD_PKT_LEN) {
		/* No resolved session at this point to charge rx_bad_ctrl_pkt. */
		frrtrace(8, frr_bfd, packet_validation_error, 1, is_mhop, &peer, &local, ifindex,
			 vrfid, (uint32_t)mlen, BFD_PKT_LEN);
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid, "too small (%zd bytes)", mlen);
		return;
	}

	/* Find the session that this packet belongs. */
	cp = (struct bfd_pkt *)(msgbuf);
	bfd = ptm_bfd_sess_find(cp, &peer, &local, ifp, vrfid, is_mhop);
	if (bfd == NULL) {
		frrtrace(6, frr_bfd, packet_session_not_found, is_mhop, &peer, &local, ifindex,
			 vrfid, ntohl(cp->discrs.my_discr));
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid, "no session found");
		return;
	}

	/*
	 * bfdd listens with a data plane connected for the sessions it
	 * declined; a packet of one it runs is the data plane's to handle.
	 */
	if (bfd->bdc) {
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid, "session runs in a data plane");
		return;
	}

	/*
	 * An initiator takes replies on its own port only, and there only
	 * its own, sent to its address (RFC 7881, Section 2).
	 */
	if (owner && (bfd != owner || !sbfd_init_dst_ok(owner, &local))) {
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid,
			 "not for the initiator on this port");
		owner->stats.rx_bad_ctrl_pkt++;
		return;
	}
	if (!owner && bfd->bfd_mode == BFD_MODE_TYPE_SBFD_INIT) {
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid, "initiator reply off its port");
		bfd->stats.rx_bad_ctrl_pkt++;
		return;
	}

	/* Validate single hop packet TTL. */
	if ((!is_mhop) && (ttl != BFD_TTL_VAL)) {
		frrtrace(8, frr_bfd, packet_validation_error, 2, is_mhop, &peer, &local, ifindex,
			 vrfid, ttl, BFD_TTL_VAL);
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid,
			 "invalid TTL: %d expected %d", ttl, BFD_TTL_VAL);
		bfd->stats.rx_bad_ctrl_pkt++;
		return;
	}

	/*
	 * Parse the control header for inconsistencies:
	 * - Invalid version;
	 * - Bad multiplier configuration;
	 * - Short packets;
	 * - Invalid discriminator;
	 */
	if (BFD_GETVER(cp->diag) != BFD_VERSION) {
		frrtrace(8, frr_bfd, packet_validation_error, 3, is_mhop, &peer, &local, ifindex,
			 vrfid, BFD_GETVER(cp->diag), BFD_VERSION);
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid,
			 "bad version %d", BFD_GETVER(cp->diag));
		bfd->stats.rx_bad_ctrl_pkt++;
		return;
	}

	if (cp->detect_mult == 0) {
		frrtrace(8, frr_bfd, packet_validation_error, 4, is_mhop, &peer, &local, ifindex,
			 vrfid, 0, 1); /* actual=0, expected>=1 */
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid,
			 "detect multiplier set to zero");
		bfd->stats.rx_bad_ctrl_pkt++;
		return;
	}

	if ((cp->len < BFD_PKT_LEN) || (cp->len > mlen)) {
		frrtrace(8, frr_bfd, packet_validation_error, 5, is_mhop, &peer, &local, ifindex,
			 vrfid, cp->len, (uint32_t)mlen);
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid, "too small");
		bfd->stats.rx_bad_ctrl_pkt++;
		return;
	}

	if (BFD_GETMBIT(cp->flags)) {
		frrtrace(8, frr_bfd, packet_validation_error, 6, is_mhop, &peer, &local, ifindex,
			 vrfid, 1, 0); /* actual=1 (M bit set), expected=0 */
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid,
			 "detect non-zero Multipoint (M) flag");
		bfd->stats.rx_bad_ctrl_pkt++;
		return;
	}

	if (cp->discrs.my_discr == 0) {
		frrtrace(8, frr_bfd, packet_validation_error, 7, is_mhop, &peer, &local, ifindex,
			 vrfid, ntohl(cp->discrs.my_discr),
			 1); /* actual discriminator from packet, expected!=0 */
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid,
			 "'my discriminator' is zero");
		bfd->stats.rx_bad_ctrl_pkt++;
		return;
	}

	/*
	 * We may have a situation where received packet is on wrong vrf
	 */
	if (bfd->vrf && bfd->vrf->vrf_id != vrfid) {
		frrtrace(8, frr_bfd, packet_validation_error, 8, is_mhop, &peer, &local, ifindex,
			 vrfid, vrfid, bfd->vrf->vrf_id); /* actual pkt vrf, expected session vrf */
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid,
			 "wrong vrfid.");
		bfd->stats.rx_bad_ctrl_pkt++;
		return;
	}

	/*
	 * RFC 5880 Section 6.8.6: a packet carrying a zero Your Discriminator
	 * is discarded when the State field in that packet is not Down or
	 * AdminDown. Testing the local state instead would refuse a peer that
	 * has lost its state and is correctly announcing Down, which in demand
	 * mode is never recovered from because no detection timer is running.
	 */
	if (!cp->discrs.remote_discr && BFD_GETSTATE(cp->flags) != PTM_BFD_DOWN &&
	    BFD_GETSTATE(cp->flags) != PTM_BFD_ADM_DOWN) {
		frrtrace(6, frr_bfd, packet_remote_discr_zero, is_mhop, &peer, &local, ifindex,
			 vrfid, bfd->ses_state);
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid,
			 "'remote discriminator' is zero, not overridden");
		bfd->stats.rx_bad_ctrl_pkt++;
		return;
	}

	/*
	 * Multi hop: validate packet TTL.
	 * Single hop: set local address that received the packet.
	 *             set peers mac address for echo packets
	 */
	if (is_mhop) {
		if (ttl < bfd->mh_ttl) {
			frrtrace(7, frr_bfd, packet_ttl_exceeded, is_mhop, &peer, &local, ifindex,
				 vrfid, ttl, bfd->mh_ttl);
			cp_debug(is_mhop, &peer, &local, ifindex, vrfid,
				 "exceeded max hop count (expected %d, got %d)",
				 bfd->mh_ttl, ttl);
			bfd->stats.rx_bad_ctrl_pkt++;
			return;
		}
	} else {

		if (bfd->local_address.sa_sin.sin_family == AF_UNSPEC)
			bfd->local_address = local;
#ifdef BFD_LINUX
		if (ifp)
			bfd_peer_mac_set(sd, bfd, &peer, ifp);
#endif
#ifdef BFD_BSD
		if (ifp)
			bfd_peer_mac_set(bfd, &peer, ifp);
#endif
	}

	bfd->stats.rx_ctrl_pkt++;

	/*
	 * If no interface was detected, save the interface where the
	 * packet came in.
	 */
	if (!is_mhop && bfd->ifp == NULL)
		bfd->ifp = ifp;

	/* Log remote discriminator changes. */
	if ((bfd->discrs.remote_discr != 0) &&
	    (bfd->discrs.remote_discr != ntohl(cp->discrs.my_discr))) {
		frrtrace(8, frr_bfd, remote_discriminator_change, bfd, bfd->discrs.remote_discr,
			 ntohl(cp->discrs.my_discr), is_mhop, &peer, &local, ifindex, vrfid);
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid,
			 "remote discriminator mismatch (expected %u, got %u)",
			 bfd->discrs.remote_discr, ntohl(cp->discrs.my_discr));
	}

	bfd->discrs.remote_discr = ntohl(cp->discrs.my_discr);

	/* Check authentication. */
	if (!bfd_check_auth(bfd, cp)) {
		/* Extract auth type from packet for tracing */
		uint8_t auth_type __attribute__((unused)) = BFD_AUTH_TYPE_RESERVED;

		if (CHECK_FLAG(cp->flags, BFD_ABIT)) {
			if (cp->len >= BFD_PKT_LEN + sizeof(struct bfd_auth)) {
				struct bfd_auth *auth = (struct bfd_auth *)(cp + 1);

				auth_type = auth->type;
			}
		}

		frrtrace(8, frr_bfd, auth_event, false, bfd, auth_type, is_mhop, &peer, &local,
			 ifindex, vrfid);
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid,
			 "Authentication failed");
		bfd->stats.rx_pkt_authentication_failure++;
		return;
	}

	/*
	 * RFC 7880: an initiator discards a packet with the Demand bit, which
	 * only an initiator sets (Section 7.3.3); a reflector sends Up or
	 * AdminDown only (Section 7.3.1).
	 */
	if (bfd->bfd_mode == BFD_MODE_TYPE_SBFD_INIT &&
	    (BFD_GETDEMANDBIT(cp->flags) || (BFD_GETSTATE(cp->flags) != PTM_BFD_UP &&
					     BFD_GETSTATE(cp->flags) != PTM_BFD_ADM_DOWN))) {
		cp_debug(is_mhop, &peer, &local, ifindex, vrfid,
			 "S-BFD reply with Demand bit or state %s",
			 state_list[BFD_GETSTATE(cp->flags)].str);
		bfd->stats.rx_bad_ctrl_pkt++;
		return;
	}

	/* Save remote diagnostics before state switch. */
	bfd->remote_diag = CHECK_FLAG(cp->diag, BFD_DIAGMASK);

	/* Update remote timers settings. */
	bfd->remote_timers.desired_min_tx = ntohl(cp->timers.desired_min_tx);
	bfd->remote_timers.required_min_rx = ntohl(cp->timers.required_min_rx);
	bfd->remote_timers.required_min_echo =
		ntohl(cp->timers.required_min_echo);
	bfd->remote_detect_mult = cp->detect_mult;

	if (BFD_GETCBIT(cp->flags))
		bfd->remote_cbit = 1;
	else
		bfd->remote_cbit = 0;

	bfd->remote_ses_state = BFD_GETSTATE(cp->flags);
	bfd->remote_demand_mode = BFD_GETDEMANDBIT(cp->flags) ? 1 : 0;

	/* The initiator handle SBFD reflect packet. */
	if (bfd->bfd_mode == BFD_MODE_TYPE_SBFD_INIT) {
		sbfd_initiator_state_handler(bfd, BFD_GETSTATE(cp->flags));

		if (bfd->polling && BFD_GETFBIT(cp->flags)) {
			/* Disable polling. */
			bfd->polling = 0;
			/* Start using our new timers. */
			bfd->cur_timers.desired_min_tx = bfd->timers.desired_min_tx;
			bfd->cur_timers.required_min_rx = bfd->timers.required_min_rx;
		}

		/*
		 * RFC 7880, Section 7.5: the reflector's Poll gets a Final in
		 * the next packet, not in an extra one, which a reflector
		 * polling every reply would turn into a loop.
		 */
		if (BFD_GETPBIT(cp->flags))
			bfd->sbfd_final = 1;

		sbfd_init_xmt_update(bfd);
		bfd->detect_TO = bfd->detect_mult * bfd->xmt_TO;
		sbfd_init_recvtimer_update(bfd);

		return;
	}

	/* State switch from section 6.2. */
	bs_state_handler(bfd, BFD_GETSTATE(cp->flags));

	/* RFC 5880, Section 6.5: handle POLL/FINAL negotiation sequence. */
	if (bfd->polling && BFD_GETFBIT(cp->flags)) {
		/* Disable polling. */
		bfd->polling = 0;

		/* Handle poll finalization. */
		bs_final_handler(bfd);
	}

	/*
	 * Detection timeout calculation:
	 * The minimum detection timeout is the remote detection
	 * multiplier (number of packets to be missed) times the agreed
	 * transmission interval.
	 *
	 * RFC 5880, Section 6.8.4.
	 */
	bfd->detect_TO = bfd_detection_timeout_us(bfd->remote_detect_mult,
						  bfd->cur_timers.required_min_rx,
						  bfd->remote_timers.desired_min_tx);

	/*
	 * Apply new receive timer immediately, unless demand mode is
	 * active: the peer ceases periodic transmission, so there is
	 * nothing to time out. Liveness is then verified by Poll
	 * Sequence instead.
	 *
	 * RFC 5880, Section 6.6.
	 */
	if (!(CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_DEMAND) && bfd->ses_state == PTM_BFD_UP &&
	      bfd->remote_ses_state == PTM_BFD_UP && !bfd->polling))
		bfd_recvtimer_update(bfd);
	else
		bfd_recvtimer_delete(bfd);

	/* Handle echo timers changes. */
	bs_echo_timer_handler(bfd);

	/*
	 * We've received a packet with the POLL bit set, we must send
	 * a control packet back with the FINAL bit set.
	 *
	 * RFC 5880, Section 6.5.
	 */
	if (BFD_GETPBIT(cp->flags)) {
		/* We are finalizing a poll negotiation. */
		bs_final_handler(bfd);

		/* Send the control packet with the final bit immediately. */
		ptm_bfd_snd(bfd, 1);
	}
}

void bfd_recv_cb(struct event *t)
{
	int sd = EVENT_FD(t);
	bool is_mhop;
	ssize_t mlen = 0;
	uint8_t ttl = 0;
	ifindex_t ifindex = IFINDEX_INTERNAL;
	struct sockaddr_any local, peer;
	uint8_t msgbuf[BFD_PACKET_SIZE];
	struct bfd_vrf_global *bvrf = EVENT_ARG(t);

	/* Schedule next read. */
	bfd_sd_reschedule(bvrf, sd);

	/* The reflector handle SBFD init packets. */
	if (sd == bvrf->bg_initv6 || sd == bvrf->bg_initv4) {
		ptm_bfd_reflector_process_init_packet(bvrf, sd);
		return;
	}
	/* Handle echo packets. */
	if (sd == bvrf->bg_echo || sd == bvrf->bg_echov6) {
		ptm_bfd_process_echo_pkt(bvrf, sd);
		return;
	}

	/* Sanitize input/output. */
	memset(&local, 0, sizeof(local));
	memset(&peer, 0, sizeof(peer));

	/* Handle control packets. */
	is_mhop = false;
	if (sd == bvrf->bg_shop || sd == bvrf->bg_mhop) {
		is_mhop = sd == bvrf->bg_mhop;
		mlen = bfd_recv_ipv4(sd, msgbuf, sizeof(msgbuf), &ttl, &ifindex, &local, &peer);
	} else if (sd == bvrf->bg_shop6 || sd == bvrf->bg_mhop6) {
		is_mhop = sd == bvrf->bg_mhop6;
		mlen = bfd_recv_ipv6(sd, msgbuf, sizeof(msgbuf), &ttl, &ifindex, &local, &peer);
	}

	if (mlen < 0) {
		/* bfd_recv_ipv4/v6 already logged the receive error. */
		return;
	}

	bfd_recv_ctrl(bvrf, sd, is_mhop, msgbuf, mlen, ttl, ifindex, local, peer, NULL);
}

/* Whether an IPv6 echo packet is an S-BFD echo of ours that came back. */
static bool bfd_sbfd_echo_returned(const struct bfd_echo_pkt *bep, const struct sockaddr_any *peer,
				   const struct sockaddr_any *local)
{
	const struct bfd_session *bs = bfd_id_lookup(ntohl(bep->my_discr));

	return bs && bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO &&
	       IPV6_ADDR_SAME(&peer->sa_sin6.sin6_addr, &local->sa_sin6.sin6_addr) &&
	       IPV6_ADDR_SAME(&peer->sa_sin6.sin6_addr, &bs->key.local);
}

/*
 * bp_bfd_echo_in: processes an BFD echo packet. On TTL == BFD_TTL_VAL
 * the packet is looped back or returns the my discriminator ID along
 * with the TTL.
 *
 * Returns -1 on error or loopback or 0 on success.
 */
int bp_bfd_echo_in(struct bfd_vrf_global *bvrf, int sd, uint8_t *ttl,
		   uint32_t *my_discr, uint64_t *my_rtt)
{
	struct bfd_echo_pkt *bep;
	ssize_t rlen;
	struct sockaddr_any local, peer;
	ifindex_t ifindex = IFINDEX_INTERNAL;
	vrf_id_t vrfid = VRF_DEFAULT;
	uint8_t msgbuf[BFD_PACKET_SIZE];
	size_t bfd_offset = 0;

	memset(&local, 0, sizeof(local));
	memset(&peer, 0, sizeof(peer));

	if (sd == bvrf->bg_echo) {
#ifdef BFD_LINUX
		rlen = bfd_recv_ipv4_fp(sd, msgbuf, sizeof(msgbuf), ttl,
					&ifindex, &local, &peer);

		/* silently drop echo packet that is looped in fastpath but
		 * still comes up to BFD
		 */
		if (rlen == -1)
			return -1;
		bfd_offset = sizeof(struct udphdr) + sizeof(struct iphdr) +
			     sizeof(struct ethhdr);
#else
		rlen = bfd_recv_ipv4(sd, msgbuf, sizeof(msgbuf), ttl, &ifindex,
				     &local, &peer);
		bfd_offset = 0;

		/* Our own looped echo is read with bpf(4), don't count it twice. */
		if (rlen >= 0 && peer.sa_sin.sin_addr.s_addr == local.sa_sin.sin_addr.s_addr)
			return -1;
#endif
	} else {
		rlen = bfd_recv_ipv6(sd, msgbuf, sizeof(msgbuf), ttl, &ifindex,
				     &local, &peer);
		bfd_offset = 0;
	}

	if (rlen < 0) {
		/* bfd_recv_ipv4/v6 already logged the receive error. */
		return -1;
	}

	/* Short packet, better not risk reading it at selected offset. */
	if (rlen < (ssize_t)(bfd_offset + sizeof(*bep))) {
		frrtrace(6, frr_bfd, echo_packet_error, 1, &peer, &local, ifindex, vrfid, rlen);
		cp_debug(false, &peer, &local, ifindex, vrfid,
			 "small echo packet");
		return -1;
	}

	bep = (struct bfd_echo_pkt *)(msgbuf + bfd_offset);

	/*
	 * Test for loopback for ipv6, ipv4 is looped in forwarding plane.
	 * An S-BFD echo comes back to its initiator, source and destination
	 * its own address: it may keep the hop limit it was sent with (the
	 * node that decapsulated it need not decrement it), and it is the
	 * session's echo, not a peer's to reflect.
	 */
	if ((*ttl == BFD_TTL_VAL) && (sd == bvrf->bg_echov6) &&
	    !bfd_sbfd_echo_returned(bep, &peer, &local)) {
		struct bfd_key key;
		struct vrf *vrf;
		struct interface *ifp = NULL;

		/*
		 * Reflect only for known sessions to avoid turning the echo
		 * socket into an unauthenticated packet reflector.
		 */
		vrfid = bvrf->vrf->vrf_id;
		if (ifindex) {
			ifp = if_lookup_by_index(ifindex, vrfid);
			if (ifp)
				vrfid = ifp->vrf->vrf_id;
		}
		vrf = vrf_lookup_by_id(vrfid);
		gen_bfd_key(&key, &peer, &local, false, ifp ? ifp->name : NULL,
			    vrf ? vrf->name : VRF_DEFAULT_NAME, NULL);
		if (!bfd_key_lookup(&key)) {
			frrtrace(6, frr_bfd, echo_packet_error, 3, &peer, &local, ifindex, vrfid,
				 0);
			cp_debug(false, &peer, &local, ifindex, vrfid,
				 "unknown IPv6 echo source, dropping");
			return -1;
		}

		if (bep->len < sizeof(*bep) || (ssize_t)bep->len > rlen - (ssize_t)bfd_offset) {
			cp_debug(false, &peer, &local, ifindex, vrfid,
				 "invalid echo length %u (rx %zd), dropping", bep->len, rlen);
			return -1;
		}

		bp_udp_send(sd, *ttl - 1, msgbuf, bep->len, (struct sockaddr *)&peer,
			    (sd == bvrf->bg_echo) ? sizeof(peer.sa_sin) : sizeof(peer.sa_sin6),
			    NULL);
		return -1;
	}

	/* Read my discriminator from BFD Echo packet. */
	*my_discr = ntohl(bep->my_discr);
	if (*my_discr == 0) {
		frrtrace(6, frr_bfd, echo_packet_error, 2, &peer, &local, ifindex, vrfid, rlen);
		cp_debug(false, &peer, &local, ifindex, vrfid,
			 "invalid echo packet discriminator (zero)");
		return -1;
	}

#if defined(BFD_LINUX) || defined(BFD_BSD)
	/* RTT Calculation: determine RTT time of IPv4 echo pkt */
	if (sd == bvrf->bg_echo) {
		struct timeval time_sent = {0, 0};

		time_sent.tv_sec = be64toh(bep->time_sent_sec);
		time_sent.tv_usec = be64toh(bep->time_sent_usec);
		*my_rtt = monotime_since(&time_sent, NULL);
	}
#endif

	return 0;
}

#ifdef BFD_LINUX
/*
 * send a bfd packet with src/dst same IP so that the peer will receive
 * the packet and forward it back to sender in the forwarding plane
 */
int bp_udp_send_fp(int sd, uint8_t *data, size_t datalen,
		   struct bfd_session *bfd)
{
	ssize_t wlen;
	struct msghdr msg = {0};
	struct iovec iov[1];
	uint8_t msgctl[255];
	struct sockaddr_ll sadr_ll = {0};

	sadr_ll.sll_ifindex = bfd->ifp->ifindex;
	sadr_ll.sll_halen = ETH_ALEN;
	memcpy(sadr_ll.sll_addr, bfd->peer_hw_addr, sizeof(bfd->peer_hw_addr));
	sadr_ll.sll_protocol = htons(ETH_P_IP);

	/* Prepare message data. */
	iov[0].iov_base = data;
	iov[0].iov_len = datalen;

	memset(msgctl, 0, sizeof(msgctl));
	msg.msg_name = &sadr_ll;
	msg.msg_namelen = sizeof(sadr_ll);
	msg.msg_iov = iov;
	msg.msg_iovlen = 1;

	/* Send echo to peer */
	wlen = sendmsg(sd, &msg, 0);

	if (wlen <= 0) {
		if (bglobal.debug_network)
			zlog_debug("%s: loopback failure: (%d) %s", __func__,
				   errno, strerror(errno));
		return -1;
	} else if (wlen < (ssize_t)datalen) {
		if (bglobal.debug_network)
			zlog_debug("%s: partial send: %zd expected %zu",
				   __func__, wlen, datalen);
		return -1;
	}

	return 0;
}
#endif

int bp_udp_send(int sd, uint8_t ttl, uint8_t *data, size_t datalen, struct sockaddr *to,
		socklen_t tolen, const struct in6_pktinfo *pktinfo)
{
	struct cmsghdr *cmsg;
	ssize_t wlen;
	int ttlval = ttl;
	bool is_ipv6 = to->sa_family == AF_INET6;
	struct msghdr msg;
	struct iovec iov[1];
	uint8_t msgctl[255];

	/* Prepare message data. */
	iov[0].iov_base = data;
	iov[0].iov_len = datalen;

	memset(&msg, 0, sizeof(msg));
	memset(msgctl, 0, sizeof(msgctl));
	msg.msg_name = to;
	msg.msg_namelen = tolen;
	msg.msg_iov = iov;
	msg.msg_iovlen = 1;

	/* Prepare the packet TTL information. */
	if (ttl > 0) {
		/* Use ancillary data. */
		msg.msg_control = msgctl;
		msg.msg_controllen = CMSG_LEN(sizeof(ttlval));

		/* Configure the ancillary data. */
		cmsg = CMSG_FIRSTHDR(&msg);
		cmsg->cmsg_len = CMSG_LEN(sizeof(ttlval));
		if (is_ipv6) {
			cmsg->cmsg_level = IPPROTO_IPV6;
			cmsg->cmsg_type = IPV6_HOPLIMIT;
		} else {
#ifdef BFD_LINUX
			cmsg->cmsg_level = IPPROTO_IP;
			cmsg->cmsg_type = IP_TTL;
#else
			/* FreeBSD does not support TTL in ancillary data. */
			msg.msg_control = NULL;
			msg.msg_controllen = 0;

			bp_set_ttl(sd, ttl);
#endif /* BFD_BSD */
		}
		memcpy(CMSG_DATA(cmsg), &ttlval, sizeof(ttlval));
	}

	/*
	 * Pick the source address when the caller supplies one. The echo
	 * socket is shared by every session in the VRF, so this cannot be a
	 * sticky socket option: it has to travel with the message.
	 */
	if (pktinfo != NULL) {
		size_t used = msg.msg_controllen ? CMSG_SPACE(sizeof(ttlval)) : 0;

		msg.msg_control = msgctl;
		msg.msg_controllen = used + CMSG_SPACE(sizeof(*pktinfo));

		cmsg = used ? CMSG_NXTHDR(&msg, CMSG_FIRSTHDR(&msg)) : CMSG_FIRSTHDR(&msg);
		cmsg->cmsg_level = IPPROTO_IPV6;
		cmsg->cmsg_type = IPV6_PKTINFO;
		cmsg->cmsg_len = CMSG_LEN(sizeof(*pktinfo));
		memcpy(CMSG_DATA(cmsg), pktinfo, sizeof(*pktinfo));
	}

	/* Send echo back. */
	wlen = sendmsg(sd, &msg, 0);
	if (wlen <= 0) {
		if (bglobal.debug_network)
			zlog_debug("%s: loopback failure: (%d) %s", __func__,
				   errno, strerror(errno));
		return -1;
	} else if (wlen < (ssize_t)datalen) {
		if (bglobal.debug_network)
			zlog_debug("%s: partial send: %zd expected %zu",
				   __func__, wlen, datalen);
		return -1;
	}

	return 0;
}


/*
 * Sockets creation.
 */


/*
 * IPv4 sockets
 */
int bp_set_ttl(int sd, uint8_t value)
{
	int ttl = value;

	if (setsockopt(sd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) == -1) {
		zlog_warn("%s: setsockopt(IP_TTL, %d): %s", __func__, value,
			  strerror(errno));
		return -1;
	}

	return 0;
}

int bp_set_tos(int sd, uint8_t value)
{
	int tos = value;

	if (setsockopt(sd, IPPROTO_IP, IP_TOS, &tos, sizeof(tos)) == -1) {
		zlog_warn("%s: setsockopt(IP_TOS, %d): %s", __func__, value,
			  strerror(errno));
		return -1;
	}

	return 0;
}

static bool bp_set_reuse_addr(int sd)
{
	int one = 1;

	if (setsockopt(sd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == -1) {
		zlog_warn("%s: setsockopt(SO_REUSEADDR, %d): %s", __func__, one,
			  strerror(errno));
		return false;
	}
	return true;
}

static bool bp_set_reuse_port(int sd)
{
	int one = 1;

	if (setsockopt(sd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) == -1) {
		zlog_warn("%s: setsockopt(SO_REUSEPORT, %d): %s", __func__, one,
			  strerror(errno));
		return false;
	}
	return true;
}


static void bp_set_ipopts(int sd)
{
	if (!bp_set_reuse_addr(sd))
		zlog_err("set-reuse-addr: failed");

	if (!bp_set_reuse_port(sd))
		zlog_err("set-reuse-port: failed");

	if (bp_set_ttl(sd, BFD_TTL_VAL) != 0)
		zlog_err("set-ipopts: TTL configuration failed");

	bp_set_ip_recvopts(sd);
}

/* What bfd_recv_ipv4() reads besides the packet: TTL, address, interface. */
static void bp_set_ip_recvopts(int sd)
{
	int rcvttl = BFD_RCV_TTL_VAL;

	if (setsockopt(sd, IPPROTO_IP, IP_RECVTTL, &rcvttl, sizeof(rcvttl))
	    == -1)
		zlog_err("set-ipopts: setsockopt(IP_RECVTTL, %d): %s", rcvttl, strerror(errno));

#ifdef BFD_LINUX
	int pktinfo = BFD_PKT_INFO_VAL;

	/* Figure out address and interface to do the peer matching. */
	if (setsockopt(sd, IPPROTO_IP, IP_PKTINFO, &pktinfo, sizeof(pktinfo))
	    == -1)
		zlog_err("set-ipopts: setsockopt(IP_PKTINFO, %d): %s", pktinfo, strerror(errno));
#endif /* BFD_LINUX */
#ifdef BFD_BSD
	int yes = 1;

	/* Find out our address for peer matching. */
	if (setsockopt(sd, IPPROTO_IP, IP_RECVDSTADDR, &yes, sizeof(yes)) == -1)
		zlog_err("set-ipopts: setsockopt(IP_RECVDSTADDR, %d): %s", yes, strerror(errno));

	/* Find out interface where the packet came in. */
	if (setsockopt_ifindex(AF_INET, sd, yes) == -1)
		zlog_err("set-ipopts: setsockopt_ipv4_ifindex(%d): %s", yes, strerror(errno));
#endif /* BFD_BSD */
}

static void bp_bind_ip(int sd, uint16_t port)
{
	struct sockaddr_in sin;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_ANY);
	sin.sin_port = htons(port);
	if (bind(sd, (struct sockaddr *)&sin, sizeof(sin)) == -1)
		zlog_err("bind-ip: bind: %s", strerror(errno));
}

void bp_set_prio(int sd, int value)
{
#if defined(GNU_LINUX)
	int priority = value;

	if (setsockopt(sd, SOL_SOCKET, SO_PRIORITY, &priority, sizeof(priority)) < 0)
		zlog_warn("set_prio: setsockopt(SO_PRIORITY, %d): %s", value, strerror(errno));
#endif
}

int bp_udp_shop(const struct vrf *vrf)
{
	int sd;

	frr_with_privs(&bglobal.bfdd_privs) {
		sd = vrf_socket(AF_INET, SOCK_DGRAM, PF_UNSPEC, vrf->vrf_id,
				vrf->name);
	}
	if (sd < 0) {
		zlog_err("udp-shop: socket: %s", strerror(errno));
		return sd;
	}

	bp_set_ipopts(sd);
	bp_bind_ip(sd, BFD_DEFDESTPORT);
	return sd;
}

int bp_udp_mhop(const struct vrf *vrf)
{
	int sd;

	frr_with_privs(&bglobal.bfdd_privs) {
		sd = vrf_socket(AF_INET, SOCK_DGRAM, PF_UNSPEC, vrf->vrf_id,
				vrf->name);
	}
	if (sd < 0) {
		zlog_err("udp-mhop: socket: %s", strerror(errno));
		return sd;
	}

	bp_set_ipopts(sd);
	bp_bind_ip(sd, BFD_DEF_MHOP_DEST_PORT);

	return sd;
}

int bp_peer_socket(const struct bfd_session *bs)
{
	int sd, pcount;
	struct sockaddr_in sin;
	static int srcPort = BFD_SRCPORTINIT;
	const char *device_to_bind = NULL;

	if (bs->key.ifname[0])
		device_to_bind = (const char *)bs->key.ifname;
	else if ((!vrf_is_backend_netns() && bs->vrf->vrf_id != VRF_DEFAULT)
		 || ((CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH)
		      && bs->key.vrfname[0])))
		device_to_bind = (const char *)bs->key.vrfname;

	frr_with_privs(&bglobal.bfdd_privs) {
		sd = vrf_socket(AF_INET, SOCK_DGRAM, PF_UNSPEC,
				bs->vrf->vrf_id, device_to_bind);
	}
	if (sd == -1) {
		frrtrace(3, frr_bfd, socket_error, 1, 2, errno);
		zlog_err("ipv4-new: failed to create socket: %s",
			 strerror(errno));
		return -1;
	}

	/* Set TTL to 255 for all transmitted packets */
	if (bp_set_ttl(sd, BFD_TTL_VAL) != 0) {
		close(sd);
		return -1;
	}

	/* Set TOS to CS6 for all transmitted packets */
	if (bp_set_tos(sd, BFD_TOS_VAL) != 0) {
		close(sd);
		return -1;
	}

	bp_set_prio(sd, SOCK_OPT_PRIO_HIGH);

	/* Find an available source port in the proper range */
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
	sin.sin_len = sizeof(sin);
#endif /* HAVE_STRUCT_SOCKADDR_SA_LEN */
	memcpy(&sin.sin_addr, &bs->key.local, sizeof(sin.sin_addr));

	pcount = 0;
	do {
		if ((++pcount) > (BFD_SRCPORTMAX - BFD_SRCPORTINIT)) {
			/* Searched all ports, none available */
			frrtrace(3, frr_bfd, socket_error, 2, 2, errno);
			zlog_err("ipv4-new: failed to bind port: %s",
				 strerror(errno));
			close(sd);
			return -1;
		}
		if (srcPort >= BFD_SRCPORTMAX)
			srcPort = BFD_SRCPORTINIT;
		sin.sin_port = htons(srcPort++);
	} while (bind(sd, (struct sockaddr *)&sin, sizeof(sin)) < 0);

	return sd;
}


/*
 * IPv6 sockets
 */

int bp_peer_socketv6(const struct bfd_session *bs)
{
	int sd, pcount;
	struct sockaddr_in6 sin6;
	static int srcPort = BFD_SRCPORTINIT;
	const char *device_to_bind = NULL;

	if (bs->key.ifname[0])
		device_to_bind = (const char *)bs->key.ifname;
	else if ((!vrf_is_backend_netns() && bs->vrf->vrf_id != VRF_DEFAULT)
		 || ((CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH)
		      && bs->key.vrfname[0])))
		device_to_bind = (const char *)bs->key.vrfname;

	frr_with_privs(&bglobal.bfdd_privs) {
		sd = vrf_socket(AF_INET6, SOCK_DGRAM, PF_UNSPEC,
				bs->vrf->vrf_id, device_to_bind);
	}
	if (sd == -1) {
		frrtrace(3, frr_bfd, socket_error, 1, 4, errno);
		zlog_err("ipv6-new: failed to create socket: %s",
			 strerror(errno));
		return -1;
	}

	/* Set TTL to 255 for all transmitted packets */
	if (bp_set_ttlv6(sd, BFD_TTL_VAL) != 0) {
		close(sd);
		return -1;
	}

	/* Set TOS to CS6 for all transmitted packets */
	if (bp_set_tosv6(sd, BFD_TOS_VAL) != 0) {
		close(sd);
		return -1;
	}

	bp_set_prio(sd, SOCK_OPT_PRIO_HIGH);

	/* Find an available source port in the proper range */
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
	sin6.sin6_len = sizeof(sin6);
#endif /* HAVE_STRUCT_SOCKADDR_SA_LEN */
	memcpy(&sin6.sin6_addr, &bs->key.local, sizeof(sin6.sin6_addr));
	if (bs->ifp && IN6_IS_ADDR_LINKLOCAL(&sin6.sin6_addr))
		sin6.sin6_scope_id = bs->ifp->ifindex;

	pcount = 0;
	do {
		if ((++pcount) > (BFD_SRCPORTMAX - BFD_SRCPORTINIT)) {
			/* Searched all ports, none available */
			frrtrace(3, frr_bfd, socket_error, 2, 4, errno);
			zlog_err("ipv6-new: failed to bind port: %s",
				 strerror(errno));
			close(sd);
			return -1;
		}
		if (srcPort >= BFD_SRCPORTMAX)
			srcPort = BFD_SRCPORTINIT;
		sin6.sin6_port = htons(srcPort++);
	} while (bind(sd, (struct sockaddr *)&sin6, sizeof(sin6)) < 0);

	return sd;
}

int bp_set_ttlv6(int sd, uint8_t value)
{
	int ttl = value;

	if (setsockopt(sd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof(ttl))
	    == -1) {
		zlog_warn("set-ttlv6: setsockopt(IPV6_UNICAST_HOPS, %d): %s",
			  value, strerror(errno));
		return -1;
	}

	return 0;
}

int bp_set_tosv6(int sd, uint8_t value)
{
	int tos = value;

	if (setsockopt(sd, IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof(tos))
	    == -1) {
		zlog_warn("set-tosv6: setsockopt(IPV6_TCLASS, %d): %s", value,
			  strerror(errno));
		return -1;
	}

	return 0;
}

static void bp_set_ipv6opts(int sd)
{
	if (!bp_set_reuse_addr(sd))
		zlog_err("set-reuse-addr: failed");

	if (!bp_set_reuse_port(sd))
		zlog_err("set-reuse-port: failed");

	if (bp_set_ttlv6(sd, BFD_TTL_VAL) == -1)
		zlog_err("set-ipv6opts: setsockopt(IPV6_UNICAST_HOPS, %d): %s", BFD_TTL_VAL,
			 strerror(errno));

	bp_set_ipv6_recvopts(sd);
}

/* What bfd_recv_ipv6() reads besides the packet: hop limit, address, interface. */
static void bp_set_ipv6_recvopts(int sd)
{
	int ipv6_pktinfo = BFD_IPV6_PKT_INFO_VAL;
	int ipv6_only = BFD_IPV6_ONLY_VAL;

	if (setsockopt_ipv6_hoplimit(sd, BFD_RCV_TTL_VAL) == -1)
		zlog_err("set-ipv6opts: setsockopt(IPV6_HOPLIMIT, %d): %s", BFD_RCV_TTL_VAL,
			 strerror(errno));

	if (setsockopt_ipv6_pktinfo(sd, ipv6_pktinfo) == -1)
		zlog_err("set-ipv6opts: setsockopt(IPV6_PKTINFO, %d): %s", ipv6_pktinfo,
			 strerror(errno));

	if (setsockopt(sd, IPPROTO_IPV6, IPV6_V6ONLY, &ipv6_only,
		       sizeof(ipv6_only))
	    == -1)
		zlog_err("set-ipv6opts: setsockopt(IPV6_V6ONLY, %d): %s", ipv6_only,
			 strerror(errno));
}

static void bp_bind_ipv6(int sd, uint16_t port)
{
	struct sockaddr_in6 sin6;

	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	sin6.sin6_addr = in6addr_any;
	sin6.sin6_port = htons(port);
#ifdef HAVE_STRUCT_SOCKADDR_SA_LEN
	sin6.sin6_len = sizeof(sin6);
#endif /* HAVE_STRUCT_SOCKADDR_SA_LEN */
	if (bind(sd, (struct sockaddr *)&sin6, sizeof(sin6)) == -1)
		zlog_err("bind-ipv6: bind: %s", strerror(errno));
}

int bp_udp6_shop(const struct vrf *vrf)
{
	int sd;

	frr_with_privs(&bglobal.bfdd_privs) {
		sd = vrf_socket(AF_INET6, SOCK_DGRAM, PF_UNSPEC, vrf->vrf_id,
				vrf->name);
	}
	if (sd == -1) {
		if (errno != EAFNOSUPPORT)
			zlog_err("udp6-shop: socket: %s", strerror(errno));
		else
			zlog_warn("udp6-shop: V6 is not supported, continuing");

		return -1;
	}

	bp_set_ipv6opts(sd);
	bp_bind_ipv6(sd, BFD_DEFDESTPORT);

	return sd;
}

int bp_udp6_mhop(const struct vrf *vrf)
{
	int sd;

	frr_with_privs(&bglobal.bfdd_privs) {
		sd = vrf_socket(AF_INET6, SOCK_DGRAM, PF_UNSPEC, vrf->vrf_id,
				vrf->name);
	}
	if (sd == -1) {
		if (errno != EAFNOSUPPORT)
			zlog_err("udp6-mhop: socket: %s", strerror(errno));
		else
			zlog_warn("udp6-mhop: V6 is not supported, continuing");

		return -1;
	}

	bp_set_ipv6opts(sd);
	bp_bind_ipv6(sd, BFD_DEF_MHOP_DEST_PORT);

	return sd;
}

#ifdef BFD_LINUX
/* tcpdump -dd udp dst port 3785 */
struct sock_filter my_filterudp[] = {
	{0x28, 0, 0, 0x0000000c}, {0x15, 0, 8, 0x00000800},
	{0x30, 0, 0, 0x00000017}, {0x15, 0, 6, 0x00000011},
	{0x28, 0, 0, 0x00000014}, {0x45, 4, 0, 0x00001fff},
	{0xb1, 0, 0, 0x0000000e}, {0x48, 0, 0, 0x00000010},
	{0x15, 0, 1, 0x00000ec9}, {0x6, 0, 0, 0x00040000},
	{0x6, 0, 0, 0x00000000},
};

#define MY_FILTER_LENGTH 11

int bp_echo_socket(const struct vrf *vrf)
{
	int s;

	frr_with_privs (&bglobal.bfdd_privs) {
		s = vrf_socket(AF_PACKET, SOCK_RAW, ETH_P_IP, vrf->vrf_id,
			       vrf->name);
	}

	if (s == -1) {
		zlog_err("echo-socket: socket: %s", strerror(errno));
		return -1;
	}

	struct sock_fprog pf;
	struct sockaddr_ll sll = {0};

	/* adjust filter for socket to only receive ECHO packets */
	pf.filter = my_filterudp;
	pf.len = MY_FILTER_LENGTH;
	if (setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &pf, sizeof(pf)) ==
	    -1) {
		zlog_warn("%s: setsockopt(SO_ATTACH_FILTER): %s", __func__,
			  strerror(errno));
		close(s);
		return -1;
	}

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_IP);
	sll.sll_ifindex = 0;
	if (bind(s, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		zlog_warn("Failed to bind echo socket: %s",
			  safe_strerror(errno));
		close(s);
		return -1;
	}

	return s;
}
#else
int bp_echo_socket(const struct vrf *vrf)
{
	int s;

	frr_with_privs(&bglobal.bfdd_privs) {
		s = vrf_socket(AF_INET, SOCK_DGRAM, 0, vrf->vrf_id, vrf->name);
	}
	if (s == -1) {
		zlog_err("echo-socket: socket: %s", strerror(errno));
		return -1;
	}

	bp_set_ipopts(s);
	bp_bind_ip(s, BFD_DEF_ECHO_PORT);

	return s;
}
#endif

int bp_echov6_socket(const struct vrf *vrf)
{
	int s;

	frr_with_privs(&bglobal.bfdd_privs) {
		s = vrf_socket(AF_INET6, SOCK_DGRAM, 0, vrf->vrf_id, vrf->name);
	}
	if (s == -1) {
		if (errno != EAFNOSUPPORT)
			zlog_err("echov6-socket: socket: %s", strerror(errno));
		else
			zlog_warn("echov6-socket: V6 is not supported, continuing");

		return -1;
	}

	bp_set_ipv6opts(s);
	bp_bind_ipv6(s, BFD_DEF_ECHO_PORT);

	/* As the control sockets and the IPv4 echo header. */
	if (bp_set_tosv6(s, BFD_TOS_VAL) != 0) {
		close(s);
		return -1;
	}

	return s;
}

#ifdef BFD_LINUX
/* get peer's mac address to be used with Echo packets when they are looped in
 * peers forwarding plane
 */
static void bfd_peer_mac_set(int sd, struct bfd_session *bfd, struct sockaddr_any *peer,
			     struct interface *ifp)
{
	struct arpreq arpreq_;

	if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_MAC_SET))
		return;
	if (CHECK_FLAG(ifp->flags, IFF_NOARP))
		return;

	if (peer->sa_sin.sin_family == AF_INET) {
		/* IPV4 */
		struct sockaddr_in *addr =
			(struct sockaddr_in *)&arpreq_.arp_pa;

		memset(&arpreq_, 0, sizeof(struct arpreq));
		addr->sin_family = AF_INET;
		memcpy(&addr->sin_addr.s_addr, &peer->sa_sin.sin_addr,
		       sizeof(addr->sin_addr));
		strlcpy(arpreq_.arp_dev, ifp->name, sizeof(arpreq_.arp_dev));

		if (ioctl(sd, SIOCGARP, &arpreq_) < 0) {
			if (bglobal.debug_network)
				zlog_debug(
					"BFD: getting peer's mac on %s failed error %s",
					ifp->name, strerror(errno));
			UNSET_FLAG(bfd->flags, BFD_SESS_FLAG_MAC_SET);
			memset(bfd->peer_hw_addr, 0, sizeof(bfd->peer_hw_addr));

		} else {
			memcpy(bfd->peer_hw_addr, arpreq_.arp_ha.sa_data,
			       sizeof(bfd->peer_hw_addr));
			SET_FLAG(bfd->flags, BFD_SESS_FLAG_MAC_SET);
		}
	}
}
#endif

int _ptm_sbfd_init_send(struct bfd_session *bfd, const void *data, size_t datalen)
{
#ifdef BFD_LINUX
	int sd = -1;
	struct bfd_vrf_global *bvrf = bfd_vrf_look_by_session(bfd);

	int seg_num;
	struct in6_addr *segment_list = NULL;
	struct in6_addr peer;
	struct in6_addr local;
	int dst_af;

	if (!bvrf)
		return -1;

	seg_num = bfd->segnum;
	if (seg_num > 0)
		segment_list = bfd->seg_list;
	/* The first segment, else the peer. */
	dst_af = seg_num > 0 ? AF_INET6 : bfd->key.family;

	sd = bfd->sock;

	local = bfd->key.local;
	peer = bfd->key.peer;

	/* To port 7784, from the session's own (RFC 7881, Section 2). */
	if (bp_raw_sbfd_red_send(sd, (uint8_t *)data, datalen, bfd->key.family, &bfd->out_sip6,
				 &local, &peer, bfd->sbfd_port, BFD_DEF_SBFD_DEST_PORT, seg_num,
				 segment_list) < 0) {
		if (bfd->stats.tx_fail_pkt <= 1) {
			char dst[INET6_ADDRSTRLEN] = { 0 };

			inet_ntop(dst_af, seg_num > 0 ? segment_list : (&bfd->key.peer), dst,
				  sizeof(dst));
			zlog_err("sbfd initiator send failed, dst:%s, errno:%s", dst,
				 safe_strerror(errno));
		}

		bfd->stats.tx_fail_pkt++;
		return -1;
	}

	if (bfd->stats.tx_fail_pkt > 0) {
		char dst[INET6_ADDRSTRLEN] = { 0 };

		inet_ntop(dst_af, seg_num > 0 ? segment_list : (&bfd->key.peer), dst, sizeof(dst));
		zlog_warn("sbfd initiator send success, dst:%s, previous tx_fail_pkt:%d", dst,
			  (int)bfd->stats.tx_fail_pkt);
	}
	bfd->stats.tx_fail_pkt = 0;

	bfd->stats.tx_ctrl_pkt++;
#endif
	return 0;
}

static int _ptm_sbfd_echo_send(struct bfd_session *bfd, const void *data, size_t datalen)
{
#ifdef BFD_LINUX
	int sd = -1;
	struct bfd_vrf_global *bvrf = bfd_vrf_look_by_session(bfd);

	int seg_num;
	struct in6_addr *segment_list = NULL;
	struct in6_addr peer;
	struct in6_addr local;

	if (!bvrf)
		return -1;

	seg_num = bfd->segnum;
	if (seg_num > 0)
		segment_list = bfd->seg_list;

	sd = bfd->sock;

	local = bfd->key.local;
	peer = bfd->key.peer;

	/*SBFD echo pkt dst port should use BFD Echo port 3785, src port can be any according to RFC7881*/
	if (bp_raw_sbfd_red_send(sd, (uint8_t *)data, datalen, bfd->key.family, &bfd->out_sip6,
				 &local, &peer, BFD_DEF_ECHO_PORT, BFD_DEF_ECHO_PORT, seg_num,
				 segment_list) < 0) {
		if (bfd->stats.tx_fail_pkt <= 1) {
			char dst[INET6_ADDRSTRLEN] = { 0 };

			inet_ntop(AF_INET6, seg_num > 0 ? segment_list : (&bfd->key.peer), dst,
				  sizeof(dst));
			zlog_err("sbfd echo send failed, bfd_name:%s, dst:%s, errno:%s",
				 bfd->bfd_name, dst, safe_strerror(errno));
		}

		bfd->stats.tx_fail_pkt++;
		return -1;
	}

	if (bfd->stats.tx_fail_pkt > 0) {
		char dst[INET6_ADDRSTRLEN] = { 0 };

		inet_ntop(AF_INET6, seg_num > 0 ? segment_list : (&bfd->key.peer), dst, sizeof(dst));
		zlog_warn("sbfd echo send success, bfd_name:%s, dst:%s, previous tx_fail_pkt:%d",
			  bfd->bfd_name, dst, (int)bfd->stats.tx_fail_pkt);
	}
	bfd->stats.tx_fail_pkt = 0;

	bfd->stats.tx_echo_pkt++;
#endif
	return 0;
}

void ptm_sbfd_initiator_snd(struct bfd_session *bfd, int fbit)
{
	struct bfd_pkt cp = {};

	/* Set fields according to section 6.5.7 */
	cp.diag = bfd->local_diag;
	BFD_SETVER(cp.diag, BFD_VERSION);
	cp.flags = 0;
	BFD_SETSTATE(cp.flags, bfd->ses_state);

	if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_CBIT))
		BFD_SETCBIT(cp.flags, BFD_CBIT);

	BFD_SETDEMANDBIT(cp.flags, BFD_SBFD_INITIATOR_DEMAND);

	/*
	 * Polling and Final can't be set at the same time.
	 *
	 * RFC 5880, Section 6.5.
	 */
	BFD_SETFBIT(cp.flags, fbit);
	if (fbit == 0)
		BFD_SETPBIT(cp.flags, bfd->polling);

	cp.detect_mult = bfd->detect_mult;
	cp.len = BFD_PKT_LEN;
	cp.discrs.my_discr = htonl(bfd->discrs.my_discr);
	cp.discrs.remote_discr = htonl(bfd->discrs.remote_discr);
	if (bfd->polling) {
		cp.timers.desired_min_tx = htonl(bfd->timers.desired_min_tx);
	} else {
		/*
		 * We can only announce current setting on poll, this
		 * avoids timing mismatch with our peer and give it
		 * the opportunity to learn. See `bs_final_handler` for
		 * more information.
		 */
		cp.timers.desired_min_tx = htonl(bfd->cur_timers.desired_min_tx);
	}
	cp.timers.required_min_rx = 0;
	cp.timers.required_min_echo = 0;

	if (_ptm_sbfd_init_send(bfd, &cp, BFD_PKT_LEN) != 0)
		return;

	bfd->stats.tx_ctrl_pkt++;
}
void ptm_sbfd_echo_snd(struct bfd_session *bfd)
{
	struct bfd_echo_pkt bep;

	memset(&bep, 0, sizeof(bep));
	BFD_SETVER(bep.ver, BFD_ECHO_VERSION);
	bep.len = BFD_ECHO_PKT_LEN;
	bep.my_discr = htonl(bfd->discrs.my_discr);

	if (_ptm_sbfd_echo_send(bfd, &bep, BFD_ECHO_PKT_LEN) != 0)
		return;

	if (!CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_ECHO_ACTIVE))
		SET_FLAG(bfd->flags, BFD_SESS_FLAG_ECHO_ACTIVE);
}

/*
 * RFC 7881, Section 6.1: answer from the address the packet was sent to,
 * unless it is in 127/8 or ::ffff:127.0.0.0/104, which only label switched
 * packets carry; the kernel picks one then.
 */
static ssize_t bp_sbfd_reflect_send(int sd, const void *buf, size_t len, struct sockaddr_any *peer,
				    const struct sockaddr_any *local, ifindex_t ifindex)
{
	struct iovec iov = { .iov_base = (void *)buf, .iov_len = len };
	uint8_t cbuf[CMSG_SPACE(sizeof(struct in6_pktinfo))] = {};
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
	struct cmsghdr *cm;

	if (peer->sa_sin.sin_family == AF_INET) {
		msg.msg_name = &peer->sa_sin;
		msg.msg_namelen = sizeof(peer->sa_sin);
		if (local->sa_sin.sin_family == AF_INET &&
		    (ntohl(local->sa_sin.sin_addr.s_addr) >> 24) != IN_LOOPBACKNET) {
#if defined(BFD_LINUX)
			struct in_pktinfo *pi;

			msg.msg_control = cbuf;
			msg.msg_controllen = CMSG_SPACE(sizeof(*pi));
			cm = CMSG_FIRSTHDR(&msg);
			cm->cmsg_level = IPPROTO_IP;
			cm->cmsg_type = IP_PKTINFO;
			cm->cmsg_len = CMSG_LEN(sizeof(*pi));
			pi = (struct in_pktinfo *)CMSG_DATA(cm);
			pi->ipi_spec_dst = local->sa_sin.sin_addr;
#elif defined(IP_SENDSRCADDR)
			msg.msg_control = cbuf;
			msg.msg_controllen = CMSG_SPACE(sizeof(struct in_addr));
			cm = CMSG_FIRSTHDR(&msg);
			cm->cmsg_level = IPPROTO_IP;
			cm->cmsg_type = IP_SENDSRCADDR;
			cm->cmsg_len = CMSG_LEN(sizeof(struct in_addr));
			memcpy(CMSG_DATA(cm), &local->sa_sin.sin_addr, sizeof(struct in_addr));
#endif
		}
	} else {
		const struct in6_addr *src = &local->sa_sin6.sin6_addr;

		msg.msg_name = &peer->sa_sin6;
		msg.msg_namelen = sizeof(peer->sa_sin6);
		if (local->sa_sin6.sin6_family == AF_INET6 &&
		    !(IN6_IS_ADDR_V4MAPPED(src) && src->s6_addr[12] == IN_LOOPBACKNET)) {
			struct in6_pktinfo *pi6;

			msg.msg_control = cbuf;
			msg.msg_controllen = CMSG_SPACE(sizeof(*pi6));
			cm = CMSG_FIRSTHDR(&msg);
			cm->cmsg_level = IPPROTO_IPV6;
			cm->cmsg_type = IPV6_PKTINFO;
			cm->cmsg_len = CMSG_LEN(sizeof(*pi6));
			pi6 = (struct in6_pktinfo *)CMSG_DATA(cm);
			pi6->ipi6_addr = *src;
			/* A link local source names its interface. */
			if (IN6_IS_ADDR_LINKLOCAL(src))
				pi6->ipi6_ifindex = ifindex;
		}
	}

	return sendmsg(sd, &msg, 0);
}

static int ptm_bfd_reflector_process_init_packet(struct bfd_vrf_global *bvrf, int sd)
{
	uint8_t ttl = 0;
	struct sbfd_reflector *sr;
	struct bfd_pkt *cp;
	ssize_t rlen;
	struct sockaddr_any local = {}, peer = {};
	ifindex_t ifindex = IFINDEX_INTERNAL;
	uint8_t msgbuf[BFD_PACKET_SIZE];
	uint16_t sport;
	uint8_t flags;

	if (sd == bvrf->bg_initv4) {
		rlen = bfd_recv_ipv4(sd, msgbuf, sizeof(msgbuf), &ttl, &ifindex, &local, &peer);
		sport = ntohs(peer.sa_sin.sin_port);
	} else {
		rlen = bfd_recv_ipv6(sd, msgbuf, sizeof(msgbuf), &ttl, &ifindex, &local, &peer);
		sport = ntohs(peer.sa_sin6.sin6_port);
	}
	if (rlen < 0) {
		/* bfd_recv_ipv4/v6 already logged the receive error. */
		return 0;
	}
	/* Short packet, better not risk reading it. */
	if (rlen < (ssize_t)sizeof(*cp)) {
		zlog_debug("small bfd packet");
		return 0;
	}

	/*
	 * RFC 7880, Section 7.2: the packet has to be valid as RFC 5880,
	 * Section 6.8.6 describes. A reflector runs no authentication, so a
	 * packet with the A bit is discarded too.
	 */
	cp = (struct bfd_pkt *)(msgbuf);
	if (BFD_GETVER(cp->diag) != BFD_VERSION) {
		zlog_debug("drop sbfd init packet: bad version %u", BFD_GETVER(cp->diag));
		return 0;
	}
	if ((cp->len < BFD_PKT_LEN) || (cp->len > rlen)) {
		zlog_debug("drop sbfd init packet: bad len %u (rx %zd)", cp->len, rlen);
		return 0;
	}
	if (cp->detect_mult == 0 || BFD_GETMBIT(cp->flags) || cp->discrs.my_discr == 0 ||
	    CHECK_FLAG(cp->flags, BFD_ABIT)) {
		zlog_debug("drop sbfd init packet: invalid (mult %u, flags 0x%02x, my discr %u)",
			   cp->detect_mult, cp->flags, ntohl(cp->discrs.my_discr));
		return 0;
	}
	/* RFC 7881, Section 6: never from the reflector's own port. */
	if (sport == BFD_DEF_SBFD_DEST_PORT) {
		zlog_debug("drop sbfd init packet: source port %u", sport);
		return 0;
	}
	/* RFC 7880, Section 7.2.3: only an initiator sets the Demand bit. */
	if (!CHECK_FLAG(cp->flags, BFD_DEMANDBIT))
		return 0;

	sr = sbfd_discr_lookup(ntohl(cp->discrs.remote_discr));
	if (!sr) {
		zlog_debug("no reflector found in %u", ntohl(cp->discrs.remote_discr));
		return 0;
	}

	/*
	 * RFC 7880, Section 7.2.2: Up, Demand clear, a Final for a Poll;
	 * Detect Mult and Desired Min TX as received, the discriminators
	 * swapped. Required Min RX is the shortest interval bfdd takes
	 * anywhere; no echo is looped back.
	 */
	flags = 0;
	BFD_SETSTATE(flags, PTM_BFD_UP);
	if (CHECK_FLAG(cp->flags, BFD_PBIT))
		SET_FLAG(flags, BFD_FBIT);
	cp->flags = flags;
	cp->diag = 0;
	BFD_SETVER(cp->diag, BFD_VERSION);
	cp->len = BFD_PKT_LEN;
	cp->discrs.remote_discr = cp->discrs.my_discr;
	cp->discrs.my_discr = htonl(sr->discr);
	cp->timers.required_min_rx = htonl(BFD_SBFD_REFLECTOR_MIN_RX);
	cp->timers.required_min_echo = 0;

	if (bp_sbfd_reflect_send(sd, msgbuf, cp->len, &peer, &local, ifindex) <= 0) {
		zlog_debug("packet-send: send failure: %s", strerror(errno));
		return -1;
	}

	return 0;
}

int bp_peer_srh_socketv6(struct bfd_session *bs)
{
	int sd; //, pcount;
	//struct sockaddr_in6 sin6;
	//static int srcPort = BFD_SRCPORTINIT;
	const char *device_to_bind = NULL;

	if (bs->key.ifname[0]) {
		device_to_bind = (const char *)bs->key.ifname;
		zlog_debug("device_to_bind to ifname:%s", device_to_bind);
	} else if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH) && bs->key.vrfname[0]) {
		device_to_bind = (const char *)bs->key.vrfname;
		zlog_debug("device_to_bind to vrf:%s", device_to_bind);
	} else {
		zlog_debug("device_to_bind to NULL");
	}

	frr_with_privs (&bglobal.bfdd_privs) {
		sd = vrf_socket(AF_INET6, SOCK_RAW, IPPROTO_RAW, bs->vrf->vrf_id, device_to_bind);
	}
	if (sd == -1) {
		zlog_err("ipv6-new: failed to create socket: %s", strerror(errno));
		return -1;
	}

	/* Set TTL to 255 for all transmitted packets */
	if (bp_set_ttlv6(sd, BFD_TTL_VAL) != 0) {
		close(sd);
		return -1;
	}

	/* Set TOS to CS6 for all transmitted packets */
	if (bp_set_tosv6(sd, BFD_TOS_VAL) != 0) {
		close(sd);
		return -1;
	}
#ifdef IPV6_HDRINCL
	int on = 1;

	/*manage the IP6 header all on own onwn*/
	if (setsockopt(sd, IPPROTO_IPV6, IPV6_HDRINCL, &on, sizeof(on))) {
#else
	if (true) {
#endif
		zlog_err("setsockopt IPV6_HDRINCL error: %s", strerror(errno));
		close(sd);
		return -1;
	}

	return sd;
}

static void sbfd_init_recv_cb(struct event *t)
{
	struct bfd_session *bs = EVENT_ARG(t);
	int sd = EVENT_FD(t);
	struct bfd_vrf_global *bvrf;
	struct sockaddr_any local = {}, peer = {};
	ifindex_t ifindex = IFINDEX_INTERNAL;
	uint8_t msgbuf[BFD_PACKET_SIZE];
	uint8_t ttl = 0;
	ssize_t mlen;

	event_add_read(master, sbfd_init_recv_cb, bs, sd, &bs->sbfd_rx_ev);

	if (bs->key.family == AF_INET)
		mlen = bfd_recv_ipv4(sd, msgbuf, sizeof(msgbuf), &ttl, &ifindex, &local, &peer);
	else
		mlen = bfd_recv_ipv6(sd, msgbuf, sizeof(msgbuf), &ttl, &ifindex, &local, &peer);
	if (mlen < 0)
		return;

	bvrf = bfd_vrf_look_by_session(bs);
	if (!bvrf)
		return;

	bfd_recv_ctrl(bvrf, sd, CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH), msgbuf, mlen, ttl,
		      ifindex, local, peer, bs);
}

struct sbfd_port_lookup {
	const struct bfd_session *bs;
	uint16_t port;
	bool taken;
};

static void _sbfd_port_taken(struct hash_bucket *hb, void *arg)
{
	const struct bfd_session *bs = hb->data;
	struct sbfd_port_lookup *spl = arg;

	if (bs != spl->bs && bs->sbfd_port == spl->port)
		spl->taken = true;
}

/* Ports the kernel is asked for before an initiator settles for a shared one. */
#define SBFD_INIT_PORT_TRIES 8

/*
 * An S-BFD initiator sends from a UDP port of its own, the same for all its
 * packets and held by no other initiator on the system, and listens there for
 * the reflected ones (RFC 7881, Section 2). The kernel picks one no socket of
 * the same family holds, so one an initiator of the other family, or in
 * another VRF, already uses is picked again, as is 7784. When the ports run
 * short, the last one picked is kept even if another initiator holds it: its
 * socket is of another family or VRF, so each still gets its own packets.
 * The port stays the session's while it is disabled, and is bound again
 * when it comes back.
 */
int bp_sbfd_init_rx_start(struct bfd_session *bs)
{
	struct sbfd_port_lookup spl = { .bs = bs };
	const char *device_to_bind = NULL;
	struct sockaddr_any sa = {};
	socklen_t salen;
	int sd = -1;
	int tries;

	if (bs->key.ifname[0])
		device_to_bind = (const char *)bs->key.ifname;
	else if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH) && bs->key.vrfname[0])
		device_to_bind = (const char *)bs->key.vrfname;

	for (tries = 0; tries < SBFD_INIT_PORT_TRIES; tries++) {
		frr_with_privs (&bglobal.bfdd_privs) {
			sd = vrf_socket(bs->key.family, SOCK_DGRAM, 0, bs->vrf->vrf_id,
					device_to_bind);
		}
		if (sd == -1) {
			zlog_err("sbfd-init-socket: socket: %s", strerror(errno));
			return -1;
		}

		memset(&sa, 0, sizeof(sa));
		if (bs->key.family == AF_INET) {
			bp_set_ip_recvopts(sd);
			sa.sa_sin.sin_family = AF_INET;
			sa.sa_sin.sin_port = htons(tries ? 0 : bs->sbfd_port);
			salen = sizeof(sa.sa_sin);
		} else {
			bp_set_ipv6_recvopts(sd);
			sa.sa_sin6.sin6_family = AF_INET6;
			sa.sa_sin6.sin6_port = htons(tries ? 0 : bs->sbfd_port);
			salen = sizeof(sa.sa_sin6);
		}
		if (tries == 0 && bs->sbfd_port) {
			if (bind(sd, (struct sockaddr *)&sa, salen) == 0) {
				spl.port = bs->sbfd_port;
				break;
			}
			zlog_warn("sbfd-init-socket: [%s] port %u is in use, picking another",
				  bs_to_string(bs), bs->sbfd_port);
			close(sd);
			sd = -1;
			continue;
		}
		if (bind(sd, (struct sockaddr *)&sa, salen) == -1 ||
		    getsockname(sd, (struct sockaddr *)&sa, &salen) == -1) {
			zlog_err("sbfd-init-socket: bind: %s", strerror(errno));
			close(sd);
			return -1;
		}

		spl.port = ntohs(bs->key.family == AF_INET ? sa.sa_sin.sin_port
							   : sa.sa_sin6.sin6_port);
		if (spl.port != BFD_DEF_SBFD_DEST_PORT) {
			spl.taken = false;
			bfd_id_iterate(_sbfd_port_taken, &spl);
			if (!spl.taken)
				break;
			if (tries == SBFD_INIT_PORT_TRIES - 1) {
				zlog_warn("sbfd-init-socket: [%s] no port of its own, sharing %u with another initiator",
					  bs_to_string(bs), spl.port);
				break;
			}
		}
		close(sd);
		sd = -1;
	}
	if (sd == -1) {
		zlog_err("sbfd-init-socket: no port other than %u", BFD_DEF_SBFD_DEST_PORT);
		return -1;
	}

	bs->sbfd_port = spl.port;
	bs->sbfd_rx_sock = sd;
	event_add_read(master, sbfd_init_recv_cb, bs, sd, &bs->sbfd_rx_ev);

	return 0;
}

void bp_sbfd_init_rx_stop(struct bfd_session *bs)
{
	event_cancel(&bs->sbfd_rx_ev);
	if (bs->sbfd_rx_sock != -1) {
		close(bs->sbfd_rx_sock);
		bs->sbfd_rx_sock = -1;
	}
}

int bp_initv4_socket(const struct vrf *vrf)
{
	int sd;

	frr_with_privs (&bglobal.bfdd_privs) {
		sd = vrf_socket(AF_INET, SOCK_DGRAM, PF_UNSPEC, vrf->vrf_id, vrf->name);
	}
	if (sd == -1) {
		zlog_err("sbfd-reflector-socket: socket: %s", strerror(errno));
		return -1;
	}

	bp_set_ipopts(sd);
	bp_bind_ip(sd, BFD_DEF_SBFD_DEST_PORT);

	return sd;
}

/* An S-BFD initiator's IPv4 packets, headers included. */
int bp_peer_raw_socketv4(struct bfd_session *bs)
{
	const char *device_to_bind = NULL;
	int sd;

	if (bs->key.ifname[0])
		device_to_bind = (const char *)bs->key.ifname;
	else if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH) && bs->key.vrfname[0])
		device_to_bind = (const char *)bs->key.vrfname;

	/* IPPROTO_RAW implies IP_HDRINCL. */
	frr_with_privs (&bglobal.bfdd_privs) {
		sd = vrf_socket(AF_INET, SOCK_RAW, IPPROTO_RAW, bs->vrf->vrf_id, device_to_bind);
	}
	if (sd == -1) {
		zlog_err("ipv4-new: failed to create socket: %s", strerror(errno));
		return -1;
	}

	return sd;
}

int bp_initv6_socket(const struct vrf *vrf)
{
	int sd;

	frr_with_privs (&bglobal.bfdd_privs) {
		sd = vrf_socket(AF_INET6, SOCK_DGRAM, 0, vrf->vrf_id, vrf->name);
	}
	if (sd == -1) {
		if (errno != EAFNOSUPPORT)
			zlog_err("echov6-socket: socket: %s", strerror(errno));
		else
			zlog_warn("echov6-socket: V6 is not supported, continuing");

		return -1;
	}

	bp_set_ipv6opts(sd);
	bp_bind_ipv6(sd, BFD_DEF_SBFD_DEST_PORT);

	return sd;
}

#ifdef BFD_LINUX
static uint16_t checksum(uint16_t *addr, int len)
{
	int count = len;
	uint16_t answer = 0;

	register uint32_t sum = 0;

	// Sum up 2-byte values until none or only one byte left.
	while (count > 1) {
		sum += *(addr++);
		count -= 2;
	}

	// Add left-over byte, if any.
	if (count > 0)
		sum += *(uint8_t *)addr;

	// Fold 32-bit sum into 16 bits; we lose information by doing this,
	// increasing the chances of a collision.
	// sum = (lower 16 bits) + (upper 16 bits shifted right 16 bits)
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);

	// Checksum is one's compliment of sum.
	answer = ~sum;

	return answer;
}

static uint16_t udp6_checksum(struct ip6_hdr iphdr, struct udphdr udp_hdr, uint8_t *payload,
			      int payloadlen)
{
	char buf[IP_MAXPACKET];
	char *ptr;
	int chksumlen = 0;
	int i;

	ptr = &buf[0]; // ptr points to beginning of buffer buf

	// Copy source IP address into buf (128 bits)
	memcpy(ptr, &iphdr.ip6_src.s6_addr, sizeof(iphdr.ip6_src.s6_addr));
	ptr += sizeof(iphdr.ip6_src.s6_addr);
	chksumlen += sizeof(iphdr.ip6_src.s6_addr);

	// Copy destination IP address into buf (128 bits)
	memcpy(ptr, &iphdr.ip6_dst.s6_addr, sizeof(iphdr.ip6_dst.s6_addr));
	ptr += sizeof(iphdr.ip6_dst.s6_addr);
	chksumlen += sizeof(iphdr.ip6_dst.s6_addr);

	// Copy UDP length into buf (32 bits)
	memcpy(ptr, &udp_hdr.len, sizeof(udp_hdr.len));
	ptr += sizeof(udp_hdr.len);
	chksumlen += sizeof(udp_hdr.len);

	// Copy zero field to buf (24 bits)
	*ptr = 0;
	ptr++;
	*ptr = 0;
	ptr++;
	*ptr = 0;
	ptr++;
	chksumlen += 3;

	// Copy next header field to buf (8 bits)
	memcpy(ptr, &iphdr.ip6_nxt, sizeof(iphdr.ip6_nxt));
	ptr += sizeof(iphdr.ip6_nxt);
	chksumlen += sizeof(iphdr.ip6_nxt);

	// Copy UDP source port to buf (16 bits)
	memcpy(ptr, &udp_hdr.source, sizeof(udp_hdr.source));
	ptr += sizeof(udp_hdr.source);
	chksumlen += sizeof(udp_hdr.source);

	// Copy UDP destination port to buf (16 bits)
	memcpy(ptr, &udp_hdr.dest, sizeof(udp_hdr.dest));
	ptr += sizeof(udp_hdr.dest);
	chksumlen += sizeof(udp_hdr.dest);

	// Copy UDP length again to buf (16 bits)
	memcpy(ptr, &udp_hdr.len, sizeof(udp_hdr.len));
	ptr += sizeof(udp_hdr.len);
	chksumlen += sizeof(udp_hdr.len);

	// Copy UDP checksum to buf (16 bits)
	// Zero, since we don't know it yet
	*ptr = 0;
	ptr++;
	*ptr = 0;
	ptr++;
	chksumlen += 2;

	// Copy payload to buf
	memcpy(ptr, payload, payloadlen * sizeof(uint8_t));
	ptr += payloadlen;
	chksumlen += payloadlen;

	// Pad to the next 16-bit boundary
	for (i = 0; i < payloadlen % 2; i++, ptr++) {
		*ptr = 0;
		ptr++;
		chksumlen++;
	}

	return checksum((uint16_t *)buf, chksumlen);
}

// Build IPv4 UDP pseudo-header and call checksum function.
static uint16_t udp4_checksum(struct ip iphdr, struct udphdr udp_hdr, uint8_t *payload,
			      int payloadlen)
{
	char buf[IP_MAXPACKET];
	char *ptr;
	int chksumlen = 0;
	int i;

	ptr = &buf[0]; // ptr points to beginning of buffer buf

	// Copy source IP address into buf (32 bits)
	memcpy(ptr, &iphdr.ip_src.s_addr, sizeof(iphdr.ip_src.s_addr));
	ptr += sizeof(iphdr.ip_src.s_addr);
	chksumlen += sizeof(iphdr.ip_src.s_addr);

	// Copy destination IP address into buf (32 bits)
	memcpy(ptr, &iphdr.ip_dst.s_addr, sizeof(iphdr.ip_dst.s_addr));
	ptr += sizeof(iphdr.ip_dst.s_addr);
	chksumlen += sizeof(iphdr.ip_dst.s_addr);

	// Copy zero field to buf (8 bits)
	*ptr = 0;
	ptr++;
	chksumlen += 1;

	// Copy transport layer protocol to buf (8 bits)
	memcpy(ptr, &iphdr.ip_p, sizeof(iphdr.ip_p));
	ptr += sizeof(iphdr.ip_p);
	chksumlen += sizeof(iphdr.ip_p);

	// Copy UDP length to buf (16 bits)
	memcpy(ptr, &udp_hdr.len, sizeof(udp_hdr.len));
	ptr += sizeof(udp_hdr.len);
	chksumlen += sizeof(udp_hdr.len);

	// Copy UDP source port to buf (16 bits)
	memcpy(ptr, &udp_hdr.source, sizeof(udp_hdr.source));
	ptr += sizeof(udp_hdr.source);
	chksumlen += sizeof(udp_hdr.source);

	// Copy UDP destination port to buf (16 bits)
	memcpy(ptr, &udp_hdr.dest, sizeof(udp_hdr.dest));
	ptr += sizeof(udp_hdr.dest);
	chksumlen += sizeof(udp_hdr.dest);

	// Copy UDP length again to buf (16 bits)
	memcpy(ptr, &udp_hdr.len, sizeof(udp_hdr.len));
	ptr += sizeof(udp_hdr.len);
	chksumlen += sizeof(udp_hdr.len);

	// Copy UDP checksum to buf (16 bits)
	// Zero, since we don't know it yet
	*ptr = 0;
	ptr++;
	*ptr = 0;
	ptr++;
	chksumlen += 2;

	// Copy payload to buf
	memcpy(ptr, payload, payloadlen);
	ptr += payloadlen;
	chksumlen += payloadlen;

	// Pad to the next 16-bit boundary
	for (i = 0; i < payloadlen % 2; i++, ptr++) {
		*ptr = 0;
		ptr++;
		chksumlen++;
	}

	return checksum((uint16_t *)buf, chksumlen);
}
#endif

int bp_sbfd_socket(const struct vrf *vrf)
{
	int s;

	frr_with_privs (&bglobal.bfdd_privs) {
		s = vrf_socket(AF_INET6, SOCK_RAW, IPPROTO_RAW, vrf->vrf_id, vrf->name);
	}
	if (s == -1) {
		if (errno != EAFNOSUPPORT)
			zlog_err("sbfdv6-socket: socket: %s", strerror(errno));
		else
			zlog_warn("sbfdv6-socket: V6 is not supported, continuing");

		return -1;
	}

	bp_set_prio(s, SOCK_OPT_PRIO_HIGH);

	return s;
}

#ifdef BFD_LINUX
static void bp_sbfd_encap_srh_ip6h_red(struct ip6_hdr *srh_ip6h, struct in6_addr *sip,
				       struct in6_addr *dip, uint8_t seg_num, size_t datalen,
				       uint16_t family)
{
	/* SRH IPv6 Header */
	srh_ip6h->ip6_flow = (BFD_TOS_VAL << 20);
	srh_ip6h->ip6_vfc = 6 << 4;

	if (seg_num == 1) {
		if (family == AF_INET6) {
			srh_ip6h->ip6_plen =
				htons(sizeof(struct ip6_hdr) + sizeof(struct udphdr) + datalen);
			srh_ip6h->ip6_nxt = IPPROTO_IPV6;
		} else {
			srh_ip6h->ip6_plen =
				htons(sizeof(struct ip) + sizeof(struct udphdr) + datalen);
			srh_ip6h->ip6_nxt = IPPROTO_IPIP;
		}

	} else {
		srh_ip6h->ip6_plen = htons(sizeof(struct ip6_hdr) + sizeof(struct udphdr) +
					   sizeof(struct ipv6_sr_hdr) +
					   sizeof(struct in6_addr) * (seg_num - 1) + datalen);
		srh_ip6h->ip6_nxt = IPPROTO_ROUTING;
	}
	srh_ip6h->ip6_hlim = BFD_TTL_VAL;

	memcpy(&(srh_ip6h->ip6_src), sip, sizeof(struct in6_addr));
	memcpy(&(srh_ip6h->ip6_dst), dip, sizeof(struct in6_addr));
}

static void bp_sbfd_encap_srh_rth_red(struct ipv6_sr_hdr *srv6h, struct in6_addr *segment_list,
				      uint8_t seg_num)
{
	//caller should make sure: seg_num > 1
	srv6h->nexthdr = IPPROTO_IPV6;
	srv6h->hdrlen =
		GET_RTH_HDR_LEN(RTH_BASE_HEADER_LEN + sizeof(struct in6_addr) * (seg_num - 1));
	srv6h->type = IPV6_SRCRT_TYPE_4;
	srv6h->segments_left = seg_num - 1; //if encap reduce mode , seg_num-1
	srv6h->first_segment = seg_num - 2; //if encap reduce mode , seg_num-2
	srv6h->flags = 0;
	srv6h->tag = 0;

	for (int i = 0; i < seg_num - 1; i++)
		memcpy(&srv6h->segments[i], &segment_list[seg_num - 1 - i], sizeof(struct in6_addr));
}

static void bp_sbfd_encap_inner_ip6h(struct ip6_hdr *ip6h, struct in6_addr *sip,
				     struct in6_addr *dip, size_t datalen)
{
	/* IPv6 Header */
	ip6h->ip6_flow = (BFD_TOS_VAL << 20);
	ip6h->ip6_vfc = 6 << 4;
	ip6h->ip6_plen = htons(sizeof(struct udphdr) + datalen);
	ip6h->ip6_nxt = IPPROTO_UDP;
	ip6h->ip6_hlim = BFD_TTL_VAL;

	memcpy(&(ip6h->ip6_src), sip, sizeof(struct in6_addr));
	memcpy(&(ip6h->ip6_dst), dip, sizeof(struct in6_addr));
}

static void bp_sbfd_encap_inner_iph(struct ip *iph, struct in6_addr *sip, struct in6_addr *dip,
				    size_t datalen)
{
	/* IPv4 Header */
	iph->ip_v = 4;
	iph->ip_hl = 5;
	iph->ip_tos = BFD_TOS_VAL;
	iph->ip_len = htons(sizeof(struct ip) + sizeof(struct udphdr) + datalen);
	iph->ip_id = (uint16_t)frr_weak_random();
	iph->ip_ttl = BFD_TTL_VAL;
	iph->ip_p = IPPROTO_UDP;
	iph->ip_sum = 0;
	memcpy(&iph->ip_src, sip, sizeof(iph->ip_src));
	memcpy(&iph->ip_dst, dip, sizeof(iph->ip_dst));
}

static void bp_sbfd_encap_udp6(struct udphdr *udph, struct ip6_hdr *ip6h, uint16_t src_port,
			       uint16_t dst_port, uint8_t *payload, int payloadlen)
{
	udph->source = htons(src_port);
	udph->dest = htons(dst_port);
	udph->len = htons(sizeof(struct udphdr) + payloadlen);
	udph->check = udp6_checksum(*ip6h, *udph, payload, payloadlen);
}

static void bp_sbfd_encap_udp4(struct udphdr *udph, struct ip *iph, uint16_t src_port,
			       uint16_t dst_port, uint8_t *payload, int payloadlen)
{
	udph->source = htons(src_port);
	udph->dest = htons(dst_port);
	udph->len = htons(sizeof(struct udphdr) + payloadlen);
	udph->check = udp4_checksum(*iph, *udph, payload, payloadlen);
}

/**
 * @brief encap srv6 to send raw socker red mode, just support ecore 2.5 case
 *
 * @param sd  sokcet
 * @param data actual data, e.g. bfd packet or bfd echo packet
 * @param datalen actual data length
 * @param sip source ip address of outer ipv6 header and inner ipv6 header
 * @param dip destination ip address of inner ipv6 header
 * @param src_port source port of udp
 * @param dst_port destination port of udp
 * @param seg_num segment number of srh header
 * @param segment_list segment list of srh header and the last one segment is destination ip address of outer ipv6 header
 * @param ifname out interface name
 * @param vrfname vrf name
 * @param nhp specified nexthop
 * @return int
 */
static int bp_raw_sbfd_red_send(int sd, uint8_t *data, size_t datalen, uint16_t family,
				struct in6_addr *out_sip, struct in6_addr *sip,
				struct in6_addr *dip, uint16_t src_port, uint16_t dst_port,
				uint8_t seg_num, struct in6_addr *segment_list)
{
	static uint8_t sendbuf[BUF_SIZ];
	struct msghdr msg = { 0 };
	struct iovec iov;
	int flags = 0;
	int ret = 0;

	struct ip6_hdr *srh_ip6h;
	struct ipv6_sr_hdr *psrv6h; // srh Routing header
	struct ip6_hdr *ip6h;
	struct ip *iph;
	struct udphdr *udp;
	uint8_t *payload;

	struct ipaddr out_sip_addr = { 0 };
	struct sockaddr_in6 dst_sin6 = { 0 };
	struct sockaddr_in dst_sin = { 0 };
	char buf_addr[INET6_ADDRSTRLEN] = { 0 };

	if (seg_num > SRV6_MAX_SEGS) {
		zlog_err("%s: seg_num %u exceeds SRV6_MAX_SEGS", __func__, seg_num);
		return -1;
	}

	memset(sendbuf, 0, sizeof(sendbuf));
	int total_len = 0;

	/* SRH IPv6 Header */
	if (seg_num > 0) {
		memcpy(&out_sip_addr.ipaddr_v6, out_sip, sizeof(struct in6_addr));

		srh_ip6h = (struct ip6_hdr *)(sendbuf + total_len);
		bp_sbfd_encap_srh_ip6h_red(srh_ip6h, &out_sip_addr.ipaddr_v6, &segment_list[0],
					   seg_num, datalen, family);
		total_len += sizeof(struct ip6_hdr);

		memcpy(&dst_sin6.sin6_addr, &segment_list[0], sizeof(struct in6_addr));
	}

	//case with srh header
	if (seg_num > 1) {
		psrv6h = (struct ipv6_sr_hdr *)(sendbuf + total_len);
		bp_sbfd_encap_srh_rth_red(psrv6h, segment_list, seg_num);
		total_len += sizeof(struct ipv6_sr_hdr) + sizeof(struct in6_addr) * (seg_num - 1);
	}

	if (family == AF_INET6) {
		if (seg_num == 0)
			memcpy(&dst_sin6.sin6_addr, dip, sizeof(struct in6_addr));

		/* Inner IPv6 Header */
		ip6h = (struct ip6_hdr *)(sendbuf + total_len);
		bp_sbfd_encap_inner_ip6h(ip6h, sip, dip, datalen);
		total_len += sizeof(struct ip6_hdr);

		/* UDP  Header */
		udp = (struct udphdr *)(sendbuf + total_len);
		bp_sbfd_encap_udp6(udp, ip6h, src_port, dst_port, data, datalen);
		total_len += sizeof(struct udphdr);
	} else {
		/* Inner IPv4 header, or the only one without a segment list. */
		iph = (struct ip *)(sendbuf + total_len);
		bp_sbfd_encap_inner_iph(iph, sip, dip, datalen);
		total_len += sizeof(struct ip);

		/* UDP  Header */
		udp = (struct udphdr *)(sendbuf + total_len);
		bp_sbfd_encap_udp4(udp, iph, src_port, dst_port, data, datalen);
		total_len += sizeof(struct udphdr);

		iph->ip_sum = in_cksum((const void *)iph, sizeof(struct ip));
	}

	/* BFD payload*/
	if ((size_t)total_len + datalen > sizeof(sendbuf)) {
		zlog_err("%s: packet too large (%d + %zu > %zu)", __func__, total_len, datalen,
			 sizeof(sendbuf));
		return -1;
	}
	payload = (uint8_t *)(sendbuf + total_len);
	memcpy(payload, data, datalen);
	total_len += datalen;

	dst_sin6.sin6_family = AF_INET6;
	dst_sin6.sin6_port = 0; //we don't use sin6_port in raw, but should set to 0!!

	/* message data. */
	iov.iov_base = (uint8_t *)sendbuf;
	iov.iov_len = total_len;

	if (family == AF_INET && seg_num == 0) {
		dst_sin.sin_family = AF_INET;
		memcpy(&dst_sin.sin_addr, dip, sizeof(dst_sin.sin_addr));
		msg.msg_name = &dst_sin;
		msg.msg_namelen = sizeof(dst_sin);
	} else {
		msg.msg_name = &dst_sin6;
		msg.msg_namelen = sizeof(struct sockaddr_in6);
	}
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	/* sendmsg */
	ret = sendmsg(sd, &msg, flags);
	if (ret < 0) {
		if (msg.msg_name == &dst_sin)
			inet_ntop(AF_INET, &dst_sin.sin_addr, buf_addr, sizeof(buf_addr));
		else
			inet_ntop(AF_INET6, &dst_sin6.sin6_addr, buf_addr, sizeof(buf_addr));
		zlog_debug("sbfd send to:%s failed , ret:%d, errno:%s", buf_addr, ret,
			   safe_strerror(errno));

		return ret;
	}

	return 0;
}

#endif
