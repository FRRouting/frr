// SPDX-License-Identifier: GPL-2.0-or-later
/* setsockopt functions
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#include <zebra.h>

#ifndef __linux__
#include <net/if_dl.h>
#endif

#include "log.h"
#include "sockopt.h"
#include "sockunion.h"
#include "lib_errors.h"

#if defined(__APPLE__) && !defined(TCP_KEEPIDLE) && defined(TCP_KEEPALIVE)
/* macOS calls the keepalive idle time option TCP_KEEPALIVE */
#define TCP_KEEPIDLE TCP_KEEPALIVE
#endif

#if (defined(__FreeBSD__) &&                                                   \
     ((__FreeBSD_version >= 500022 && __FreeBSD_version < 700000) ||           \
      (__FreeBSD_version < 500000 && __FreeBSD_version >= 440000))) ||         \
	(defined(__NetBSD__) && defined(__NetBSD_Version__) &&                 \
	 __NetBSD_Version__ >= 106010000) ||                                   \
	defined(__OpenBSD__) || defined(__DragonFly__) || defined(__sun)
#define HAVE_BSD_STRUCT_IP_MREQ_HACK
#endif

int setsockopt_so_recvbuf(int sock, int size)
{
	while (setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) ==
	       -1) {
		if (size == 0)
			break;
		size /= 2;
	}

	return size;
}

int setsockopt_so_sendbuf(const int sock, int size)
{
	while (setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) ==
	       -1) {
		if (size == 0)
			break;
		size /= 2;
	}

	return size;
}

int getsockopt_so_sendbuf(const int sock)
{
	uint32_t optval;
	socklen_t optlen = sizeof(optval);
	int ret = getsockopt(sock, SOL_SOCKET, SO_SNDBUF, (char *)&optval,
			     &optlen);
	if (ret < 0) {
		flog_err_sys(EC_LIB_SYSTEM_CALL,
			     "fd %d: can't getsockopt SO_SNDBUF: %d (%s)", sock,
			     errno, safe_strerror(errno));
		return ret;
	}
	return optval;
}

int getsockopt_so_recvbuf(const int sock)
{
	uint32_t optval;
	socklen_t optlen = sizeof(optval);
	int ret = getsockopt(sock, SOL_SOCKET, SO_RCVBUF, (char *)&optval,
			     &optlen);
	if (ret < 0) {
		flog_err_sys(EC_LIB_SYSTEM_CALL,
			     "fd %d: can't getsockopt SO_RCVBUF: %d (%s)", sock,
			     errno, safe_strerror(errno));
		return ret;
	}
	return optval;
}

static void *getsockopt_cmsg_data(struct msghdr *msgh, int level, int type)
{
	struct cmsghdr *cmsg;

	for (cmsg = CMSG_FIRSTHDR(msgh); cmsg != NULL;
	     cmsg = CMSG_NXTHDR(msgh, cmsg))
		if (cmsg->cmsg_level == level && cmsg->cmsg_type == type)
			return CMSG_DATA(cmsg);

	return NULL;
}

/* Set IPv6 packet info to the socket. */
int setsockopt_ipv6_pktinfo(int sock, int val)
{
	int ret;

#ifdef IPV6_RECVPKTINFO /*2292bis-01*/
	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_RECVPKTINFO, &val,
			 sizeof(val));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET,
			 "can't setsockopt IPV6_RECVPKTINFO : %s",
			 safe_strerror(errno));
#else  /*RFC2292*/
	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_PKTINFO, &val, sizeof(val));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET, "can't setsockopt IPV6_PKTINFO : %s",
			 safe_strerror(errno));
#endif /* IANA_IPV6 */
	return ret;
}

int setsockopt_ipv6_freebind(int sock, int val)
{
	int ret = 0;

#ifdef IPV6_FREEBIND
	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_FREEBIND, &val, sizeof(val));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET, "can't setsockopt IPV6_FREEBIND : %s",
			 safe_strerror(errno));
#endif /* IPV6_FREEBIND */
	return ret;
}

int setsockopt_so_bindtodevice(int sock, const char *ifname)
{
	int ret = 0;

#ifdef SO_BINDTODEVICE
	ret = setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, ifname, strlen(ifname) + 1);
	if (ret < 0)
		flog_err(EC_LIB_SOCKET, "can't setsockopt SO_BINDTODEVICE : %s",
			 safe_strerror(errno));
#endif /* SO_BINDTODEVICE */
	return ret;
}

/* Set multicast hops val to the socket. */
int setsockopt_ipv6_multicast_hops(int sock, int val)
{
	int ret;

	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &val,
			 sizeof(val));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET, "can't setsockopt IPV6_MULTICAST_HOPS");
	return ret;
}

/* Set multicast hops val to the socket. */
int setsockopt_ipv6_unicast_hops(int sock, int val)
{
	int ret;

	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &val,
			 sizeof(val));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET, "can't setsockopt IPV6_UNICAST_HOPS");
	return ret;
}

int setsockopt_ipv6_hoplimit(int sock, int val)
{
	int ret;

#ifdef IPV6_RECVHOPLIMIT /*2292bis-01*/
	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &val,
			 sizeof(val));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET, "can't setsockopt IPV6_RECVHOPLIMIT");
#else /*RFC2292*/
	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_HOPLIMIT, &val, sizeof(val));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET, "can't setsockopt IPV6_HOPLIMIT");
#endif
	return ret;
}

/* Set multicast loop zero to the socket. */
int setsockopt_ipv6_multicast_loop(int sock, int val)
{
	int ret;

	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &val,
			 sizeof(val));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET, "can't setsockopt IPV6_MULTICAST_LOOP");
	return ret;
}

static int getsockopt_ipv6_ifindex(struct msghdr *msgh)
{
	struct in6_pktinfo *pktinfo;

	pktinfo = getsockopt_cmsg_data(msgh, IPPROTO_IPV6, IPV6_PKTINFO);

	return pktinfo->ipi6_ifindex;
}

int setsockopt_ipv6_tclass(int sock, int tclass)
{
	int ret = 0;

#ifdef IPV6_TCLASS /* RFC3542 */
	ret = setsockopt(sock, IPPROTO_IPV6, IPV6_TCLASS, &tclass,
			 sizeof(tclass));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET,
			 "Can't set IPV6_TCLASS option for fd %d to %#x: %s",
			 sock, tclass, safe_strerror(errno));
#endif
	return ret;
}

/**
 * This socket option enables receiving the ancillary data with the
 * flow information. See the helper function:
 * `getsockopt_ipv6_flowlabel`.
 */
int setsockopt_ipv6_flowinfo(int fd, int value)
{
	int ret;

#ifdef IPV6_FLOWINFO
	ret = setsockopt(fd, IPPROTO_IPV6, IPV6_FLOWINFO, &value, sizeof(value));
	if (ret == -1)
		flog_err(EC_LIB_SOCKET, "Can't set IPV6_FLOWINFO option for fd %d to %#x: %s", fd,
			 value, safe_strerror(errno));
#else
	ret = -1;
	errno = ENOTSUP;
	flog_err(EC_LIB_SOCKET, "Can't set IPV6_FLOWINFO option for fd %d to %#x: %s", fd, value,
		 safe_strerror(errno));
#endif /* IPV6_FLOWINFO */

	return ret;
}

/* Macro that defines the flow label mask of the flow information field. */
#ifndef IPV6_FLOWINFO_FLOWLABEL
#define IPV6_FLOWINFO_FLOWLABEL 0xFFFFF
#endif

/**
 * Reads the IPV6_FLOWINFO auxiliary data, masks the flow label part
 * and returns in host byte order.
 *
 * Returns `true` if the ancillary data exists otherwise `false` (and
 * `flow_label` is set to zero).
 */
bool getsockopt_ipv6_flowlabel(struct msghdr *msg, uint32_t *flow_label)
{
	uint32_t *flow_info = NULL;

#ifdef IPV6_FLOWINFO
	flow_info = getsockopt_cmsg_data(msg, IPPROTO_IPV6, IPV6_FLOWINFO);
#endif /* IPV6_FLOWINFO */
	if (!flow_info) {
		*flow_label = 0;
		return false;
	}

	memcpy(flow_label, flow_info, sizeof(*flow_label));
	*flow_label = ntohl(*flow_label) & IPV6_FLOWINFO_FLOWLABEL;
	return true;
}

/**
 * Enable the usage of the `sin6_flowinfo` field from
 * `struct sockaddr_in6`. Remember to always set that field before
 * calling `sendmsg` otherwise the system call will use garbage values
 * from the stack.
 *
 * This only affects IPv6 packet sending.
 */
int setsockopt_ipv6_flowinfo_send(int fd, int value)
{
	int ret;

#ifdef IPV6_FLOWINFO_SEND
	ret = setsockopt(fd, IPPROTO_IPV6, IPV6_FLOWINFO_SEND, &value, sizeof(value));
	if (ret == -1)
		flog_err(EC_LIB_SOCKET, "Can't set IPV6_FLOWINFO_SEND option for fd %d to %#x: %s",
			 fd, value, safe_strerror(errno));
#else
	ret = -1;
	errno = ENOTSUP;
	flog_err(EC_LIB_SOCKET, "Can't set IPV6_FLOWINFO_SEND option for fd %d to %#x: %s", fd,
		 value, safe_strerror(errno));
#endif /* IPV6_FLOWINFO_SEND */

	return ret;
}

/*
 * Process multicast socket options for IPv4 in an OS-dependent manner.
 * Supported options are IP_{ADD,DROP}_MEMBERSHIP.
 *
 * Many operating systems have a limit on the number of groups that
 * can be joined per socket (where each group and local address
 * counts).  This impacts OSPF, which joins groups on each interface
 * using a single socket.  The limit is typically 20, derived from the
 * original BSD multicast implementation.  Some systems have
 * mechanisms for increasing this limit.
 *
 * In many 4.4BSD-derived systems, multicast group operations are not
 * allowed on interfaces that are not UP.  Thus, a previous attempt to
 * leave the group may have failed, leaving it still joined, and we
 * drop/join quietly to recover.  This may not be necessary, but aims to
 * defend against unknown behavior in that we will still return an error
 * if the second join fails.  It is not clear how other systems
 * (e.g. Linux, Solaris) behave when leaving groups on down interfaces,
 * but this behavior should not be harmful if they behave the same way,
 * allow leaves, or implicitly leave all groups joined to down interfaces.
 */
int setsockopt_ipv4_multicast(int sock, int optname, struct in_addr if_addr,
			      unsigned int mcast_addr, ifindex_t ifindex)
{
#ifdef HAVE_RFC3678
	struct group_req gr;
	struct sockaddr_in *si;
	int ret;
	memset(&gr, 0, sizeof(gr));
	si = (struct sockaddr_in *)&gr.gr_group;
	gr.gr_interface = ifindex;
	si->sin_family = AF_INET;
#ifdef HAVE_STRUCT_SOCKADDR_IN_SIN_LEN
	si->sin_len = sizeof(struct sockaddr_in);
#endif /* HAVE_STRUCT_SOCKADDR_IN_SIN_LEN */
	si->sin_addr.s_addr = mcast_addr;
	ret = setsockopt(sock, IPPROTO_IP,
			 (optname == IP_ADD_MEMBERSHIP) ? MCAST_JOIN_GROUP
							: MCAST_LEAVE_GROUP,
			 (void *)&gr, sizeof(gr));
	if ((ret < 0) && (optname == IP_ADD_MEMBERSHIP)
	    && (errno == EADDRINUSE)) {
		setsockopt(sock, IPPROTO_IP, MCAST_LEAVE_GROUP, (void *)&gr,
			   sizeof(gr));
		ret = setsockopt(sock, IPPROTO_IP, MCAST_JOIN_GROUP,
				 (void *)&gr, sizeof(gr));
	}
	return ret;

#elif defined(HAVE_STRUCT_IP_MREQN_IMR_IFINDEX) && !defined(__FreeBSD__)
	struct ip_mreqn mreqn;
	int ret;

	assert(optname == IP_ADD_MEMBERSHIP || optname == IP_DROP_MEMBERSHIP);
	memset(&mreqn, 0, sizeof(mreqn));

	mreqn.imr_multiaddr.s_addr = mcast_addr;
	mreqn.imr_ifindex = ifindex;

	ret = setsockopt(sock, IPPROTO_IP, optname, (void *)&mreqn,
			 sizeof(mreqn));
	if ((ret < 0) && (optname == IP_ADD_MEMBERSHIP)
	    && (errno == EADDRINUSE)) {
		/* see above: handle possible problem when interface comes back
		 * up */
		zlog_info(
			"setsockopt_ipv4_multicast attempting to drop and re-add (fd %d, mcast %pI4, ifindex %u)",
			sock, &mreqn.imr_multiaddr, ifindex);
		setsockopt(sock, IPPROTO_IP, IP_DROP_MEMBERSHIP, (void *)&mreqn,
			   sizeof(mreqn));
		ret = setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP,
				 (void *)&mreqn, sizeof(mreqn));
	}
	return ret;

/* Example defines for another OS, boilerplate off other code in this
   function, AND handle optname as per other sections for consistency !! */
/* #elif  defined(BOGON_NIX) && EXAMPLE_VERSION_CODE > -100000 */
/* Add your favourite OS here! */

#elif defined(HAVE_BSD_STRUCT_IP_MREQ_HACK) /* #if OS_TYPE */
	/* standard BSD API */

	struct ip_mreq mreq;
	int ret;

	assert(optname == IP_ADD_MEMBERSHIP || optname == IP_DROP_MEMBERSHIP);


	memset(&mreq, 0, sizeof(mreq));
	mreq.imr_multiaddr.s_addr = mcast_addr;
#if !defined __OpenBSD__
	mreq.imr_interface.s_addr = htonl(ifindex);
#else
	mreq.imr_interface.s_addr = if_addr.s_addr;
#endif

	ret = setsockopt(sock, IPPROTO_IP, optname, (void *)&mreq,
			 sizeof(mreq));
	if ((ret < 0) && (optname == IP_ADD_MEMBERSHIP)
	    && (errno == EADDRINUSE)) {
		/* see above: handle possible problem when interface comes back
		 * up */
		zlog_info(
			"setsockopt_ipv4_multicast attempting to drop and re-add (fd %d, mcast %pI4, ifindex %u)",
			sock, &mreq.imr_multiaddr, ifindex);
		setsockopt(sock, IPPROTO_IP, IP_DROP_MEMBERSHIP, (void *)&mreq,
			   sizeof(mreq));
		ret = setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP,
				 (void *)&mreq, sizeof(mreq));
	}
	return ret;

#else
#error "Unsupported multicast API"
#endif /* #if OS_TYPE */
}

/*
 * Set IP_MULTICAST_IF socket option in an OS-dependent manner.
 */
int setsockopt_ipv4_multicast_if(int sock, struct in_addr if_addr,
				 ifindex_t ifindex)
{

#ifdef HAVE_STRUCT_IP_MREQN_IMR_IFINDEX
	struct ip_mreqn mreqn;
	memset(&mreqn, 0, sizeof(mreqn));

	mreqn.imr_ifindex = ifindex;
	return setsockopt(sock, IPPROTO_IP, IP_MULTICAST_IF, (void *)&mreqn,
			  sizeof(mreqn));

/* Example defines for another OS, boilerplate off other code in this
   function */
/* #elif  defined(BOGON_NIX) && EXAMPLE_VERSION_CODE > -100000 */
/* Add your favourite OS here! */
#elif defined(HAVE_BSD_STRUCT_IP_MREQ_HACK)
	struct in_addr m;

#if !defined __OpenBSD__
	m.s_addr = htonl(ifindex);
#else
	m.s_addr = if_addr.s_addr;
#endif

	return setsockopt(sock, IPPROTO_IP, IP_MULTICAST_IF, (void *)&m,
			  sizeof(m));
#else
#error "Unsupported multicast API"
#endif
}

int setsockopt_ipv4_multicast_loop(int sock, uint8_t val)
{
	int ret;

	ret = setsockopt(sock, IPPROTO_IP, IP_MULTICAST_LOOP, (void *)&val,
			 sizeof(val));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET, "can't setsockopt IP_MULTICAST_LOOP");

	return ret;
}

static int setsockopt_ipv4_ifindex(int sock, ifindex_t val)
{
	int ret;

#if defined(IP_PKTINFO)
	ret = setsockopt(sock, IPPROTO_IP, IP_PKTINFO, &val, sizeof(val));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET,
			 "Can't set IP_PKTINFO option for fd %d to %d: %s",
			 sock, val, safe_strerror(errno));
#elif defined(IP_RECVIF)
	ret = setsockopt(sock, IPPROTO_IP, IP_RECVIF, &val, sizeof(val));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET,
			 "Can't set IP_RECVIF option for fd %d to %d: %s", sock,
			 val, safe_strerror(errno));
#else
#warning "Neither IP_PKTINFO nor IP_RECVIF is available."
#warning "Will not be able to receive link info."
#warning "Things might be seriously broken.."
	/* XXX Does this ever happen?  Should there be a zlog_warn message here?
	 */
	ret = -1;
#endif
	return ret;
}

int setsockopt_ipv4_tos(int sock, int tos)
{
	int ret;

	ret = setsockopt(sock, IPPROTO_IP, IP_TOS, &tos, sizeof(tos));
	if (ret < 0)
		flog_err(EC_LIB_SOCKET,
			 "Can't set IP_TOS option for fd %d to %#x: %s", sock,
			 tos, safe_strerror(errno));
	return ret;
}


int setsockopt_ifindex(int af, int sock, ifindex_t val)
{
	int ret = -1;

	switch (af) {
	case AF_INET:
		ret = setsockopt_ipv4_ifindex(sock, val);
		break;
	case AF_INET6:
		ret = setsockopt_ipv6_pktinfo(sock, val);
		break;
	default:
		flog_err(EC_LIB_DEVELOPMENT,
			 "setsockopt_ifindex: unknown address family %d", af);
	}
	return ret;
}

/*
 * Requires: msgh is not NULL and points to a valid struct msghdr, which
 * may or may not have control data about the incoming interface.
 *
 * Returns the interface index (small integer >= 1) if it can be
 * determined, or else 0.
 */
static ifindex_t getsockopt_ipv4_ifindex(struct msghdr *msgh)
{
	ifindex_t ifindex;

#if defined(IP_PKTINFO)
	/* Linux pktinfo based ifindex retrieval */
	struct in_pktinfo *pktinfo;

	pktinfo = (struct in_pktinfo *)getsockopt_cmsg_data(msgh, IPPROTO_IP,
							    IP_PKTINFO);

	/* getsockopt_ifindex() will forward this, being 0 "not found" */
	if (pktinfo == NULL)
		return 0;

	ifindex = pktinfo->ipi_ifindex;

#elif defined(IP_RECVIF)

/* retrieval based on IP_RECVIF */

	/* BSD systems use a sockaddr_dl as the control message payload. */
	struct sockaddr_dl *sdl;

	/* BSD */
	sdl = (struct sockaddr_dl *)getsockopt_cmsg_data(msgh, IPPROTO_IP,
							 IP_RECVIF);
	if (sdl != NULL)
		ifindex = sdl->sdl_index;
	else
		ifindex = 0;

#else
/*
 * Neither IP_PKTINFO nor IP_RECVIF defined - warn at compile time.
 * XXX Decide if this is a core service, or if daemons have to cope.
 * Since Solaris 8 and OpenBSD seem not to provide it, it seems that
 * daemons have to cope.
 */
#warning "getsockopt_ipv4_ifindex: Neither IP_PKTINFO nor IP_RECVIF defined."
#warning "Some daemons may fail to operate correctly!"
	ifindex = 0;

#endif /* IP_PKTINFO */

	return ifindex;
}

/* return ifindex, 0 if none found */
ifindex_t getsockopt_ifindex(int af, struct msghdr *msgh)
{
	switch (af) {
	case AF_INET:
		return (getsockopt_ipv4_ifindex(msgh));
	case AF_INET6:
		return (getsockopt_ipv6_ifindex(msgh));
	default:
		flog_err(EC_LIB_DEVELOPMENT,
			 "getsockopt_ifindex: unknown address family %d", af);
		return 0;
	}
}

/* swab iph between order system uses for IP_HDRINCL and host order */
void sockopt_iphdrincl_swab_htosys(struct ip *iph)
{
/* BSD and derived take iph in network order, except for
 * ip_len and ip_off
 */
#ifndef HAVE_IP_HDRINCL_BSD_ORDER
	iph->ip_len = htons(iph->ip_len);
	iph->ip_off = htons(iph->ip_off);
#endif /* HAVE_IP_HDRINCL_BSD_ORDER */

	iph->ip_id = htons(iph->ip_id);
}

void sockopt_iphdrincl_swab_systoh(struct ip *iph)
{
#ifndef HAVE_IP_HDRINCL_BSD_ORDER
	iph->ip_len = ntohs(iph->ip_len);
	iph->ip_off = ntohs(iph->ip_off);
#endif /* HAVE_IP_HDRINCL_BSD_ORDER */

	iph->ip_id = ntohs(iph->ip_id);
}

int sockopt_tcp_rtt(int sock)
{
#ifdef TCP_INFO
	struct tcp_info ti;
	socklen_t len = sizeof(ti);

	if (getsockopt(sock, IPPROTO_TCP, TCP_INFO, &ti, &len) != 0)
		return 0;

	return ti.tcpi_rtt / 1000;
#else
	return 0;
#endif
}

int sockopt_tcp_signature_ext(int sock, union sockunion *su, uint16_t prefixlen,
			      const char *password)
{
#ifndef HAVE_DECL_TCP_MD5SIG
	/*
	 * We have been asked to enable MD5 auth for an address, but our
	 * platform doesn't support that
	 */
	return -2;
#endif

#ifndef TCP_MD5SIG_EXT
	/*
	 * We have been asked to enable MD5 auth for a prefix, but our platform
	 * doesn't support that
	 */
	if (prefixlen > 0)
		return -2;
#endif

#if HAVE_DECL_TCP_MD5SIG
	int ret;

	int optname = TCP_MD5SIG;
#ifndef GNU_LINUX
	/*
	 * XXX Need to do PF_KEY operation here to add/remove an SA entry,
	 * and add/remove an SP entry for this peer's packet flows also.
	 */
	int md5sig = password && *password ? 1 : 0;
#else
	int keylen = password ? strlen(password) : 0;
	struct tcp_md5sig md5sig;
	union sockunion *su2, *susock;

	/* Figure out whether the socket and the sockunion are the same family..
	 * adding AF_INET to AF_INET6 needs to be v4 mapped, you'd think..
	 */
	if (!(susock = sockunion_getsockname(sock)))
		return -1;

	if (susock->sa.sa_family == su->sa.sa_family)
		su2 = su;
	else {
		/* oops.. */
		su2 = susock;

		if (su2->sa.sa_family == AF_INET) {
			sockunion_free(susock);
			return 0;
		}

		/* If this does not work, then all users of this sockopt will
		 * need to
		 * differentiate between IPv4 and IPv6, and keep separate
		 * sockets for
		 * each.
		 *
		 * Sadly, it doesn't seem to work at present. It's unknown
		 * whether
		 * this is a bug or not.
		 */
		if (su2->sa.sa_family == AF_INET6
		    && su->sa.sa_family == AF_INET) {
			su2->sin6.sin6_family = AF_INET6;
			/* V4Map the address */
			memset(&su2->sin6.sin6_addr, 0,
			       sizeof(struct in6_addr));
			su2->sin6.sin6_addr.s6_addr32[2] = htonl(0xffff);
			memcpy(&su2->sin6.sin6_addr.s6_addr32[3],
			       &su->sin.sin_addr, 4);
		}
	}

	memset(&md5sig, 0, sizeof(md5sig));
	memcpy(&md5sig.tcpm_addr, su2, sizeof(*su2));

	md5sig.tcpm_keylen = keylen;
	if (keylen)
		memcpy(md5sig.tcpm_key, password, keylen);
	sockunion_free(susock);

	/*
	 * Handle support for MD5 signatures on prefixes, if available and
	 * requested. Technically the #ifdef check below is not needed because
	 * if prefixlen > 0 and we don't have support for this feature we would
	 * have already returned by now, but leaving it there to be explicit.
	 */
#ifdef TCP_MD5SIG_EXT
	if (prefixlen > 0) {
		md5sig.tcpm_prefixlen = prefixlen;
		md5sig.tcpm_flags = TCP_MD5SIG_FLAG_PREFIX;
		optname = TCP_MD5SIG_EXT;
	}
#endif /* TCP_MD5SIG_EXT */

#endif /* GNU_LINUX */

	ret = setsockopt(sock, IPPROTO_TCP, optname, &md5sig, sizeof(md5sig));
	if (ret < 0) {
		if (ENOENT == errno)
			ret = 0;
		else
			flog_err_sys(
				EC_LIB_SYSTEM_CALL,
				"sockopt_tcp_signature: setsockopt(%d): %s",
				sock, safe_strerror(errno));
	}
	return ret;
#endif /* HAVE_TCP_MD5SIG */

	/*
	 * Making compiler happy.  If we get to this point we probably
	 * have done something really really wrong.
	 */
	return -2;
}

int sockopt_tcp_signature(int sock, union sockunion *su, const char *password)
{
	return sockopt_tcp_signature_ext(sock, su, 0, password);
}

#ifdef __linux__
/* TCP-AO values and structures copied from the Linux 6.7 <linux/tcp.h> */
#ifndef TCP_AO_ADD_KEY
#define TCP_AO_ADD_KEY 38
#endif
#ifndef TCP_AO_DEL_KEY
#define TCP_AO_DEL_KEY 39
#endif
#ifndef TCP_AO_INFO
#define TCP_AO_INFO 40
#endif
#ifndef TCP_AO_GET_KEYS
#define TCP_AO_GET_KEYS 41
#endif
#ifndef TCP_AO_KEYF_IFINDEX
#define TCP_AO_KEYF_IFINDEX (1 << 0)
#endif
#ifndef TCP_AO_KEYF_EXCLUDE_OPT
#define TCP_AO_KEYF_EXCLUDE_OPT (1 << 1)
#endif
/* RFC 5926 algorithms both truncate the MAC to 96 bits */
#define FRR_TCP_AO_MAC_LEN 12

struct frr_tcp_ao_add {
	struct sockaddr_storage addr;
	char alg_name[64];
	int32_t ifindex;
	uint32_t flags;
	uint16_t reserved;
	uint8_t prefix;
	uint8_t sndid;
	uint8_t rcvid;
	uint8_t maclen;
	uint8_t keyflags;
	uint8_t keylen;
	uint8_t key[SOCKOPT_TCP_AO_MAX_KEY_LEN];
} __attribute__((aligned(8)));

struct frr_tcp_ao_del {
	struct sockaddr_storage addr;
	int32_t ifindex;
	uint32_t set_current : 1, set_rnext : 1, del_async : 1, reserved : 29;
	uint16_t reserved2;
	uint8_t prefix;
	uint8_t sndid;
	uint8_t rcvid;
	uint8_t current_key;
	uint8_t rnext;
	uint8_t keyflags;
} __attribute__((aligned(8)));

struct frr_tcp_ao_info {
	uint32_t set_current : 1, set_rnext : 1, ao_required : 1, set_counters : 1,
		accept_icmps : 1, reserved : 27;
	uint16_t reserved2;
	uint8_t current_key;
	uint8_t rnext;
	uint64_t pkt_good;
	uint64_t pkt_bad;
	uint64_t pkt_key_not_found;
	uint64_t pkt_ao_required;
	uint64_t pkt_dropped_icmp;
} __attribute__((aligned(8)));

struct frr_tcp_ao_key_dump {
	struct sockaddr_storage addr;
	char alg_name[64];
	uint8_t key[SOCKOPT_TCP_AO_MAX_KEY_LEN];
	uint32_t nkeys;
	uint16_t is_current : 1, is_rnext : 1, get_all : 1, reserved : 13;
	uint8_t sndid;
	uint8_t rcvid;
	uint8_t prefix;
	uint8_t maclen;
	uint8_t keyflags;
	uint8_t keylen;
	int32_t ifindex;
	uint64_t pkt_good;
	uint64_t pkt_bad;
} __attribute__((aligned(8)));

static_assert(sizeof(struct frr_tcp_ao_add) == 288, "TCP_AO_ADD_KEY ABI");
static_assert(sizeof(struct frr_tcp_ao_del) == 144, "TCP_AO_DEL_KEY ABI");
static_assert(sizeof(struct frr_tcp_ao_info) == 48, "TCP_AO_INFO ABI");
static_assert(sizeof(struct frr_tcp_ao_key_dump) == 304, "TCP_AO_GET_KEYS ABI");

static int tcp_ao_peer_selector(struct sockaddr_storage *addr, const union sockunion *peer,
				uint8_t *prefix)
{
	switch (peer->sa.sa_family) {
	case AF_INET: {
		struct sockaddr_in ipv4 = {
			.sin_family = AF_INET,
			.sin_addr = peer->sin.sin_addr,
		};

		memcpy(addr, &ipv4, sizeof(ipv4));
		*prefix = 32;
		return 0;
	}
	case AF_INET6: {
		struct sockaddr_in6 ipv6 = {
			.sin6_family = AF_INET6,
			.sin6_addr = peer->sin6.sin6_addr,
		};

		memcpy(addr, &ipv6, sizeof(ipv6));
		*prefix = 128;
		return 0;
	}
	default:
		errno = EAFNOSUPPORT;
		return -1;
	}
}

static int tcp_ao_read_info(int sock, struct frr_tcp_ao_info *info)
{
	socklen_t info_len = sizeof(*info);

	return getsockopt(sock, IPPROTO_TCP, TCP_AO_INFO, info, &info_len);
}

static int tcp_ao_read_key(int sock, struct frr_tcp_ao_key_dump *key)
{
	socklen_t key_len = sizeof(*key);

	/* The kernel writes up to nkeys entries, and the buffer holds one */
	assert(key->nkeys == 1);
	if (getsockopt(sock, IPPROTO_TCP, TCP_AO_GET_KEYS, key, &key_len) < 0)
		return -1;
	if (key->nkeys == 0) {
		errno = ENOENT;
		return -1;
	}
	/* Exactly one key matched, with a length and MAC length we configure */
	if (key->nkeys != 1 || !key->keylen || key->keylen > sizeof(key->key) ||
	    key->maclen != FRR_TCP_AO_MAC_LEN) {
		errno = EKEYREJECTED;
		return -1;
	}
	return 0;
}
#endif

int sockopt_tcp_ao_probe(void)
{
#ifdef __linux__
	struct frr_tcp_ao_info info = {};
	int sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
	int ret, saved_errno;

	if (sock < 0)
		return -1;

	ret = tcp_ao_read_info(sock, &info);
	saved_errno = errno;
	close(sock);
	if (ret == 0 || saved_errno == ENOENT)
		return 0;
	errno = saved_errno;
#else
	errno = ENOPROTOOPT;
#endif
	return -1;
}

int sockopt_tcp_ao_add_key(int sock, const union sockunion *peer,
			   const struct sockopt_tcp_ao_key *key)
{
#ifdef __linux__
	struct frr_tcp_ao_add opt = {
		.sndid = key->send_id,
		.rcvid = key->recv_id,
		.maclen = FRR_TCP_AO_MAC_LEN,
		.keyflags = TCP_AO_KEYF_IFINDEX,
	};
	const char *algo;
	int ret, saved_errno;

	switch (key->algorithm) {
	case SOCKOPT_TCP_AO_HMAC_SHA_1_96:
		algo = "hmac(sha1)";
		break;
	case SOCKOPT_TCP_AO_AES_128_CMAC_96:
		algo = "cmac(aes128)";
		break;
	default:
		errno = EINVAL;
		return -1;
	}
	if (!key->secret || !key->secret_len || key->secret_len > sizeof(opt.key)) {
		errno = EINVAL;
		return -1;
	}
	if (tcp_ao_peer_selector(&opt.addr, peer, &opt.prefix) < 0)
		return -1;
	if (key->exclude_options)
		opt.keyflags |= TCP_AO_KEYF_EXCLUDE_OPT;

	strlcpy(opt.alg_name, algo, sizeof(opt.alg_name));
	opt.keylen = key->secret_len;
	memcpy(opt.key, key->secret, opt.keylen);
	ret = setsockopt(sock, IPPROTO_TCP, TCP_AO_ADD_KEY, &opt, sizeof(opt));
	saved_errno = errno;
	explicit_bzero(opt.key, sizeof(opt.key));
	errno = saved_errno;
	return ret;
#else
	errno = ENOPROTOOPT;
	return -1;
#endif
}

int sockopt_tcp_ao_del_key(int sock, const union sockunion *peer, uint8_t send_id, uint8_t recv_id)
{
#ifdef __linux__
	struct frr_tcp_ao_del opt = {
		.sndid = send_id,
		.rcvid = recv_id,
		.keyflags = TCP_AO_KEYF_IFINDEX,
	};

	if (tcp_ao_peer_selector(&opt.addr, peer, &opt.prefix) < 0)
		return -1;
	return setsockopt(sock, IPPROTO_TCP, TCP_AO_DEL_KEY, &opt, sizeof(opt));
#else
	errno = ENOPROTOOPT;
	return -1;
#endif
}

int sockopt_tcp_ao_set_current(int sock, uint8_t send_id, uint8_t recv_id)
{
#ifdef __linux__
	/* TCP_AO_INFO always writes ao_required, so set it with the keys */
	struct frr_tcp_ao_info opt = {
		.set_current = 1,
		.set_rnext = 1,
		.ao_required = 1,
		.current_key = send_id,
		.rnext = recv_id,
	};

	return setsockopt(sock, IPPROTO_TCP, TCP_AO_INFO, &opt, sizeof(opt));
#else
	errno = ENOPROTOOPT;
	return -1;
#endif
}

int sockopt_tcp_ao_get_info(int sock, struct sockopt_tcp_ao_info *info)
{
#ifdef __linux__
	struct frr_tcp_ao_info opt = {};
	int ret = tcp_ao_read_info(sock, &opt);

	if (ret < 0)
		return ret;
	*info = (struct sockopt_tcp_ao_info){
		.pkt_good = opt.pkt_good,
		.pkt_bad = opt.pkt_bad,
		.pkt_key_not_found = opt.pkt_key_not_found,
		.pkt_ao_required = opt.pkt_ao_required,
		.pkt_dropped_icmp = opt.pkt_dropped_icmp,
		.current_key = opt.current_key,
		.rnext = opt.rnext,
		.has_current_key = opt.set_current,
		.has_rnext = opt.set_rnext,
		.ao_required = opt.ao_required,
	};
	return 0;
#else
	errno = ENOPROTOOPT;
	return -1;
#endif
}

int sockopt_tcp_ao_key_count(int sock)
{
#ifdef __linux__
	/* The kernel writes up to nkeys entries, and the buffer holds one */
	struct frr_tcp_ao_key_dump dump = { .nkeys = 1, .get_all = 1 };
	socklen_t dump_len = sizeof(dump);
	int ret;

	ret = getsockopt(sock, IPPROTO_TCP, TCP_AO_GET_KEYS, &dump, &dump_len);
	explicit_bzero(dump.key, sizeof(dump.key));
	if (ret < 0)
		return errno == ENOENT ? 0 : -1;
	/* nkeys reports every matching key, even past the one returned */
	return dump.nkeys;
#else
	errno = ENOPROTOOPT;
	return -1;
#endif
}

#ifdef __linux__
static int tcp_ao_read_peer_key(int sock, const union sockunion *peer, uint8_t send_id,
				uint8_t recv_id, struct frr_tcp_ao_key_dump *key)
{
	*key = (struct frr_tcp_ao_key_dump){
		.nkeys = 1,
		.sndid = send_id,
		.rcvid = recv_id,
		.keyflags = TCP_AO_KEYF_IFINDEX,
	};
	if (tcp_ao_peer_selector(&key->addr, peer, &key->prefix) < 0)
		return -1;
	return tcp_ao_read_key(sock, key);
}
#endif

int sockopt_tcp_ao_key_counters(int sock, const union sockunion *peer, uint8_t send_id,
				uint8_t recv_id, uint64_t *good, uint64_t *bad)
{
#ifdef __linux__
	struct frr_tcp_ao_key_dump key;
	int ret = tcp_ao_read_peer_key(sock, peer, send_id, recv_id, &key);

	explicit_bzero(key.key, sizeof(key.key));
	if (ret < 0)
		return -1;
	*good = key.pkt_good;
	*bad = key.pkt_bad;
	return 0;
#else
	errno = ENOPROTOOPT;
	return -1;
#endif
}

int sockopt_tcp_ao_verify_key(int sock, int listener, const union sockunion *peer, uint8_t send_id,
			      uint8_t recv_id)
{
#ifdef __linux__
	struct frr_tcp_ao_key_dump expected, accepted;
	uint8_t difference = 0;
	int result = -1, saved_errno;

	if (tcp_ao_read_peer_key(listener, peer, send_id, recv_id, &expected) < 0 ||
	    tcp_ao_read_peer_key(sock, peer, send_id, recv_id, &accepted) < 0)
		goto done;

	/* Compare the key bytes in constant time; the kernel zeroes the rest of the buffer */
	for (size_t offset = 0; offset < sizeof(expected.key); offset++)
		difference |= expected.key[offset] ^ accepted.key[offset];
	/* Same peer address, flags, algorithm and lengths as the listener's key, and same bytes */
	if (accepted.prefix != expected.prefix || accepted.keylen != expected.keylen ||
	    accepted.maclen != expected.maclen || accepted.keyflags != expected.keyflags ||
	    accepted.ifindex != expected.ifindex ||
	    memcmp(&accepted.addr, &expected.addr, sizeof(expected.addr)) ||
	    memcmp(accepted.alg_name, expected.alg_name, sizeof(expected.alg_name)) || difference) {
		errno = EKEYREJECTED;
		goto done;
	}
	result = 0;

done:
	saved_errno = errno;
	explicit_bzero(expected.key, sizeof(expected.key));
	explicit_bzero(accepted.key, sizeof(accepted.key));
	errno = saved_errno;
	return result;
#else
	errno = ENOPROTOOPT;
	return -1;
#endif
}

/* set TCP mss value to socket */
int sockopt_tcp_mss_set(int sock, int tcp_maxseg)
{
	int ret = 0;
	socklen_t tcp_maxseg_len = sizeof(tcp_maxseg);

	ret = setsockopt(sock, IPPROTO_TCP, TCP_MAXSEG, &tcp_maxseg,
			 tcp_maxseg_len);
	if (ret != 0) {
		flog_err_sys(EC_LIB_SYSTEM_CALL,
			     "%s failed: setsockopt(%d): %s", __func__, sock,
			     safe_strerror(errno));
	}

	return ret;
}

/* get TCP mss value synced by socket */
int sockopt_tcp_mss_get(int sock)
{
	int ret = 0;
	int tcp_maxseg = 0;
	socklen_t tcp_maxseg_len = sizeof(tcp_maxseg);

	if (sock < 0)
		return 0;

	ret = getsockopt(sock, IPPROTO_TCP, TCP_MAXSEG, &tcp_maxseg,
			 &tcp_maxseg_len);
	if (ret != 0) {
		flog_err_sys(EC_LIB_SYSTEM_CALL,
			     "%s failed: getsockopt(%d): %s", __func__, sock,
			     safe_strerror(errno));
		return 0;
	}

	return tcp_maxseg;
}

int setsockopt_tcp_keepalive(int sock, uint16_t keepalive_idle,
			     uint16_t keepalive_intvl,
			     uint16_t keepalive_probes)
{
	int val = 1;

	if (setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &val, sizeof(val)) < 0) {
		flog_err_sys(EC_LIB_SYSTEM_CALL,
			     "%s failed: setsockopt SO_KEEPALIVE (%d): %s",
			     __func__, sock, safe_strerror(errno));
		return -1;
	}

#if defined __OpenBSD__
	return 0;
#else
	/* Send first probe after keepalive_idle seconds */
	val = keepalive_idle;
	if (setsockopt(sock, IPPROTO_TCP, TCP_KEEPIDLE, &val, sizeof(val)) <
	    0) {
		flog_err_sys(EC_LIB_SYSTEM_CALL,
			     "%s failed: setsockopt TCP_KEEPIDLE (%d): %s",
			     __func__, sock, safe_strerror(errno));
		return -1;
	}

	/* Set interval between two probes */
	val = keepalive_intvl;
	if (setsockopt(sock, IPPROTO_TCP, TCP_KEEPINTVL, &val, sizeof(val)) <
	    0) {
		flog_err_sys(EC_LIB_SYSTEM_CALL,
			     "%s failed: setsockopt TCP_KEEPINTVL (%d): %s",
			     __func__, sock, safe_strerror(errno));
		return -1;
	}

	/* Set maximum probes */
	val = keepalive_probes;
	if (setsockopt(sock, IPPROTO_TCP, TCP_KEEPCNT, &val, sizeof(val)) < 0) {
		flog_err_sys(EC_LIB_SYSTEM_CALL,
			     "%s failed: setsockopt TCP_KEEPCNT (%d): %s",
			     __func__, sock, safe_strerror(errno));
		return -1;
	}

	return 0;
#endif
}

/* set IP_TRANSPARENT to socket */
void sockopt_ip_transparent(int sock)
{
	int err = -1;

#if defined(IP_TRANSPARENT)
	const char flag_on = 1;

	err = setsockopt(sock, SOL_IP, IP_TRANSPARENT, &flag_on, sizeof(flag_on));
#else
	err = ENOPROTOOPT;
#endif
	if (err < 0) {
		flog_err_sys(EC_LIB_SYSTEM_CALL, "%s failed: setsockopt(%d, IP_TRANSPARENT): %s",
			     __func__, sock, safe_strerror(errno));
	}
}

int sockopt_reuseaddr(int sock)
{
	int ret;
	int on = 1;

	ret = setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (void *)&on, sizeof(on));
	if (ret < 0) {
		flog_err(EC_LIB_SOCKET,
			 "can't set sockopt SO_REUSEADDR to socket %d errno=%d: %s",
			 sock, errno, safe_strerror(errno));
		return -1;
	}
	return 0;
}

#ifdef SO_REUSEPORT
int sockopt_reuseport(int sock)
{
	int ret;
	int on = 1;

	ret = setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, (void *)&on, sizeof(on));
	if (ret < 0) {
		flog_err(EC_LIB_SOCKET,
			 "can't set sockopt SO_REUSEPORT to socket %d", sock);
		return -1;
	}
	return 0;
}
#else
int sockopt_reuseport(int sock)
{
	return 0;
}
#endif /* SO_REUSEPORT */

int sockopt_ttl(int family, int sock, int ttl)
{
	int ret;

#ifdef IP_TTL
	if (family == AF_INET) {
		ret = setsockopt(sock, IPPROTO_IP, IP_TTL, (void *)&ttl, sizeof(int));
		if (ret < 0) {
			flog_err(EC_LIB_SOCKET, "can't set sockopt IP_TTL %d to socket %d",
				 ttl, sock);
			return -1;
		}
		return 0;
	}
#endif /* IP_TTL */
	if (family == AF_INET6) {
		ret = setsockopt(sock, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (void *)&ttl,
				 sizeof(int));
		if (ret < 0) {
			flog_err(EC_LIB_SOCKET,
				 "can't set sockopt IPV6_UNICAST_HOPS %d to socket %d",
				 ttl, sock);
			return -1;
		}
		return 0;
	}
	return 0;
}

int sockopt_minttl(int family, int sock, int minttl)
{
#ifdef IP_MINTTL
	if (family == AF_INET) {
		int ret;

		ret = setsockopt(sock, IPPROTO_IP, IP_MINTTL, &minttl, sizeof(minttl));

		if (ret < 0)
			flog_err(EC_LIB_SOCKET,
				 "can't set sockopt IP_MINTTL to %d on socket %d: %s",
				 minttl, sock, safe_strerror(errno));
		return ret;
	}
#endif /* IP_MINTTL */
#ifdef IPV6_MINHOPCOUNT
	if (family == AF_INET6) {
		int ret;

		ret = setsockopt(sock, IPPROTO_IPV6, IPV6_MINHOPCOUNT, &minttl, sizeof(minttl));
		if (ret < 0)
			flog_err(EC_LIB_SOCKET,
				 "can't set sockopt IPV6_MINHOPCOUNT to %d on socket %d: %s",
				 minttl, sock, safe_strerror(errno));
		return ret;
	}
#endif

	errno = EOPNOTSUPP;
	return -1;
}

int sockopt_v6only(int family, int sock)
{
	int ret, on = 1;

#ifdef IPV6_V6ONLY
	if (family == AF_INET6) {
		ret = setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, (void *)&on, sizeof(int));
		if (ret < 0) {
			flog_err(EC_LIB_SOCKET,
				 "can't set sockopt IPV6_V6ONLY to socket %d",
				 sock);
			return -1;
		}
		return 0;
	}
#endif /* IPV6_V6ONLY */
	return 0;
}
