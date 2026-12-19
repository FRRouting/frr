// SPDX-License-Identifier: GPL-2.0-or-later
/* Router advertisement
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _ZEBRA_SOCKOPT_H
#define _ZEBRA_SOCKOPT_H

#include "sockunion.h"

#ifdef __cplusplus
extern "C" {
#endif

extern int setsockopt_so_recvbuf(int sock, int size);
extern int setsockopt_so_sendbuf(const int sock, int size);
extern int getsockopt_so_sendbuf(const int sock);
extern int getsockopt_so_recvbuf(const int sock);

extern int setsockopt_ipv6_pktinfo(int sock, int val);
extern int setsockopt_ipv6_multicast_hops(int sock, int val);
extern int setsockopt_ipv6_unicast_hops(int sock, int val);
extern int setsockopt_ipv6_hoplimit(int sock, int val);
extern int setsockopt_ipv6_multicast_loop(int sock, int val);
extern int setsockopt_ipv6_tclass(int sock, int tclass);
extern int setsockopt_ipv6_freebind(int sock, int val);
extern int setsockopt_so_bindtodevice(int sock, const char *ifname);
/*
 * Enable (`value` non zero) receiving the flow information as ancillary
 * data (IPV6_FLOWINFO): read it with `getsockopt_ipv6_flowlabel`.
 *
 * Returns 0 on success or -1 (with `errno` set) on failure.
 */
extern int setsockopt_ipv6_flowinfo(int fd, int value);

/*
 * Get the flow label (host byte order) from the received message ancillary
 * data.
 *
 * Returns `false` (and sets `flow_label` to zero) when it isn't there.
 */
extern bool getsockopt_ipv6_flowlabel(struct msghdr *msg, uint32_t *flow_label);

/*
 * Enable (`value` non zero) sending packets with the flow information set in
 * `sockaddr_in6.sin6_flowinfo` (IPV6_FLOWINFO_SEND): always initialize that
 * field before calling `sendmsg`.
 *
 * Returns 0 on success or -1 (with `errno` set) on failure.
 */
extern int setsockopt_ipv6_flowinfo_send(int fd, int value);

#define SOPT_SIZE_CMSG_PKTINFO_IPV6() (sizeof(struct in6_pktinfo));

/*
 * Size defines for control messages used to get ifindex.  We define
 * values for each method, and define a macro that can be used by code
 * that is unaware of which method is in use.
 * These values are without any alignment needed (see CMSG_SPACE in RFC3542).
 */
#if defined(IP_PKTINFO)
/* Linux in_pktinfo. */
#define SOPT_SIZE_CMSG_PKTINFO_IPV4()  (CMSG_SPACE(sizeof(struct in_pktinfo)))
/* XXX This should perhaps be defined even if IP_PKTINFO is not. */
#define SOPT_SIZE_CMSG_PKTINFO(af)                                             \
  ((af == AF_INET) ? SOPT_SIZE_CMSG_PKTINFO_IPV4() \
                   : SOPT_SIZE_CMSG_PKTINFO_IPV6()
#endif /* IP_PKTINFO */

#if defined(IP_RECVIF)
/* BSD/Solaris */

#define SOPT_SIZE_CMSG_RECVIF_IPV4()	(sizeof(struct sockaddr_dl))
#endif /* IP_RECVIF */

/* SOPT_SIZE_CMSG_IFINDEX_IPV4 - portable type */
#if defined(SOPT_SIZE_CMSG_PKTINFO)
#define SOPT_SIZE_CMSG_IFINDEX_IPV4() SOPT_SIZE_CMSG_PKTINFO_IPV4()
#elif defined(SOPT_SIZE_CMSG_RECVIF_IPV4)
#define SOPT_SIZE_CMSG_IFINDEX_IPV4() SOPT_SIZE_CMSG_RECVIF_IPV4()
#else  /* Nothing available */
#define SOPT_SIZE_CMSG_IFINDEX_IPV4() (sizeof(char *))
#endif /* SOPT_SIZE_CMSG_IFINDEX_IPV4 */

#define SOPT_SIZE_CMSG_IFINDEX(af)                                             \
  (((af) == AF_INET) : SOPT_SIZE_CMSG_IFINDEX_IPV4() \
                    ? SOPT_SIZE_CMSG_PKTINFO_IPV6())

/*
 * If not defined then define the value for `TCP_MD5SIG_MAXKEYLEN`. This seems
 * to be unavailable for NetBSD 8, FreeBSD 11 and FreeBSD 12.
 *
 * The value below was copied from `linux/tcp.h` from the Linux kernel headers.
 */
#ifndef TCP_MD5SIG_MAXKEYLEN
#define TCP_MD5SIG_MAXKEYLEN 80
#endif

extern int setsockopt_ipv4_multicast_if(int sock, struct in_addr if_addr,
					ifindex_t ifindex);
extern int setsockopt_ipv4_multicast(int sock, int optname,
				     struct in_addr if_addr,
				     unsigned int mcast_addr,
				     ifindex_t ifindex);
extern int setsockopt_ipv4_multicast_loop(int sock, uint8_t val);

extern int setsockopt_ipv4_tos(int sock, int tos);

/* Ask for, and get, ifindex, by whatever method is supported. */
extern int setsockopt_ifindex(int af, int sock, ifindex_t val);
extern ifindex_t getsockopt_ifindex(int af, struct msghdr *msgh);

/* swab the fields in iph between the host order and system order expected
 * for IP_HDRINCL.
 */
extern void sockopt_iphdrincl_swab_htosys(struct ip *iph);
extern void sockopt_iphdrincl_swab_systoh(struct ip *iph);

extern int sockopt_tcp_rtt(int sock);

/*
 * TCP MD5 signature option. This option allows TCP MD5 to be enabled on
 * addresses.
 *
 * sock
 *    Socket to enable option on.
 *
 * su
 *    Sockunion specifying address to enable option on.
 *
 * password
 *    MD5 auth password
 */
extern int sockopt_tcp_signature(int sock, union sockunion *su,
				 const char *password);

/*
 * Extended TCP MD5 signature option. This option allows TCP MD5 to be enabled
 * on prefixes.
 *
 * sock
 *    Socket to enable option on.
 *
 * su
 *    Sockunion specifying address (or prefix) to enable option on.
 *
 * prefixlen
 *    0    - su is an address; fall back to non-extended mode
 *    Else - su is a prefix; prefixlen is the mask length
 *
 * password
 *    MD5 auth password
 */
extern int sockopt_tcp_signature_ext(int sock, union sockunion *su,
				     uint16_t prefixlen, const char *password);

#define SOCKOPT_TCP_AO_MAX_KEY_LEN 80

enum sockopt_tcp_ao_algorithm {
	SOCKOPT_TCP_AO_HMAC_SHA_1_96,
	SOCKOPT_TCP_AO_AES_128_CMAC_96,
};

struct sockopt_tcp_ao_key {
	const uint8_t *secret;
	size_t secret_len;
	enum sockopt_tcp_ao_algorithm algorithm;
	uint8_t send_id;
	uint8_t recv_id;
	/* Leave TCP options other than TCP-AO out of the MAC (RFC 5925 section 3.1) */
	bool exclude_options;
};

struct sockopt_tcp_ao_info {
	uint64_t pkt_good;
	uint64_t pkt_bad;
	uint64_t pkt_key_not_found;
	uint64_t pkt_ao_required;
	uint64_t pkt_dropped_icmp;
	uint8_t current_key;
	uint8_t rnext;
	bool has_current_key;
	bool has_rnext;
	bool ao_required;
};

extern int sockopt_tcp_ao_probe(void);
extern int sockopt_tcp_ao_add_key(int sock, const union sockunion *peer,
				  const struct sockopt_tcp_ao_key *key);
extern int sockopt_tcp_ao_del_key(int sock, const union sockunion *peer, uint8_t send_id,
				  uint8_t recv_id);
/* Require TCP-AO on the socket and select its current and RNext keys */
extern int sockopt_tcp_ao_set_current(int sock, uint8_t send_id, uint8_t recv_id);
extern int sockopt_tcp_ao_get_info(int sock, struct sockopt_tcp_ao_info *info);
extern int sockopt_tcp_ao_key_count(int sock);
extern int sockopt_tcp_ao_key_counters(int sock, const union sockunion *peer, uint8_t send_id,
				       uint8_t recv_id, uint64_t *good, uint64_t *bad);
/* Check an accepted socket holds the listener's key for these IDs */
extern int sockopt_tcp_ao_verify_key(int sock, int listener, const union sockunion *peer,
				     uint8_t send_id, uint8_t recv_id);

/*
 * set TCP max segment size. This option allows user to configure
 * max segment size for TCP session
 *
 * sock
 *    Socket to enable option on.
 *
 * tcp_maxseg
 *    value used for TCP segment size negotiation during SYN
 */
extern int sockopt_tcp_mss_set(int sock, int tcp_maxseg);

/*
 * get TCP max segment size. This option allows user to get
 * the segment size for TCP session
 *
 * sock
 *    Socket to get max segment size.
 */
extern int sockopt_tcp_mss_get(int sock);

/*
 * Configure TCP keepalive for a given socket
 *
 * sock
 *   Socket to enable keepalive option on.
 *
 * keepalive_idle
 *   number of seconds a connection needs to be idle
 *   before sending out keep-alive proves
 *
 * keepalive_intvl
 *   number of seconds between TCP keep-alive probes
 *
 * keepalive_probes
 *   max number of probers to send before giving up
 *   and killing tcp connection
 */
extern int setsockopt_tcp_keepalive(int sock, uint16_t keepalive_idle,
				    uint16_t keepalive_intvl,
				    uint16_t keepalive_probes);

/*
 * Set IP_TRANSPARENT option to socket
 *
 * sock
 *    Socket to enable option on.
 */
extern void sockopt_ip_transparent(int sock);

extern int sockopt_reuseaddr(int sock);
extern int sockopt_reuseport(int sock);
extern int sockopt_v6only(int family, int sock);
extern int sockopt_ttl(int family, int sock, int ttl);
extern int sockopt_minttl(int family, int sock, int minttl);

#ifdef __cplusplus
}
#endif

#endif /*_ZEBRA_SOCKOPT_H */
