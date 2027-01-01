// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FRR_ZAPI_FLOWSPEC_H
#define FRR_ZAPI_FLOWSPEC_H

#include <math.h>

#include "lib/sha256.h"

/* Both daemons use an explicit opt-in. Read at daemon startup/configuration;
 * changing the parent shell does not change a running daemon.
 */
static inline bool fsc_experimental_enabled(void)
{
#ifdef __linux__
	const char *setting = getenv("FRR_FLOWSPEC_PACKET_CONTENT");

	return setting && strcmp(setting, "1") == 0;
#else
	return false;
#endif
}

#define FSC_REDIRECT_IPV4_TYPE	  0x01
#define FSC_REDIRECT_IPV4_SUBTYPE 0x0c
#define FSC_ECOM_UNIT		  8

/* Extended ZEBRA_IPTABLE_ADD/DELETE requests carry this value in the
 * iptable type field and set the legacy interface count to zero.
 */
#define FSC_IPTABLE_TYPE UINT32_MAX

/* ADD/DELETE extension: request ID (u64), NLRI length (u16), extended community
 * length (u16), interface count (u16), redirect VRF table and ID (u32 each),
 * NLRI, extended communities and fixed-width, NUL-terminated interface names.
 * Zero interfaces means any. DELETE sets both VRF fields to zero and omits
 * communities and interface names.
 * ZAPI_IPTABLE_FLOWSPEC_RESULT extends ZEBRA_IPTABLE_NOTIFY_OWNER with
 * request ID (u64), withdraw (u8), result (u8), NLRI length
 * (u16) and NLRI. The receiver matches the latest request for that route.
 */
#define FSC_INSTALL   1
#define FSC_REMOVE    2
#define FSC_RECONCILE 3
#define FSC_OK	      0
#define FSC_RETRY     1
#define FSC_PERMANENT 2
#define FSC_NLRI_MAX  4095
#define FSC_ECOM_MAX  4096
#define FSC_IFACE_MAX 256
#define FSC_IFACE_LEN 16

/* Exact interface names only; no iptables negation, wildcard or options. */
static inline bool fsc_iface_name_valid(const char *name)
{
	size_t len = strnlen(name, FSC_IFACE_LEN);

	return len && len < FSC_IFACE_LEN && name[0] != '-' &&
	       strspn(name,
		      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-") == len;
}

#define FSC_CHAIN	  "FRR-FSCONTENT"
#define FSC_ACTION_PREFIX "FRR-FSC-"
#define FSC_ID_PREFIX	  "match0x"
#define FSC_ID_LEN	  21

/* RFC 8955 operator lists for IP protocol, TCP flags and fragment flags. */
static inline size_t fsc_operator_list_size(const uint8_t *data, size_t len, uint8_t kind)
{
	size_t offset = 0;

	while (offset < len) {
		uint8_t op = data[offset++];
		size_t width = 1U << ((op >> 4) & 3);

		if (width > len - offset || (kind == 9 && width > 2) || (kind == 12 && width != 1))
			return 0;
		offset += width;
		if (op & 0x80)
			return offset;
	}
	return 0;
}

static inline bool fsc_is_rate_community(const uint8_t *ec)
{
	return ec[0] == 0x80 && (ec[1] == 6 || ec[1] == 12);
}

static inline float fsc_decode_rate(const uint8_t *ec)
{
	uint32_t bits = ((uint32_t)ec[4] << 24) | ((uint32_t)ec[5] << 16) |
			((uint32_t)ec[6] << 8) | ec[7];
	float rate;

	memcpy(&rate, &bits, sizeof(rate));
	return rate;
}

/* A finite zero or negative rate takes precedence over redirect actions. */
static inline bool fsc_has_discard_rate(const uint8_t *communities, size_t length)
{
	for (size_t i = 0; i + FSC_ECOM_UNIT <= length; i += FSC_ECOM_UNIT) {
		const uint8_t *ec = communities + i;
		float rate;

		if (!fsc_is_rate_community(ec))
			continue;
		rate = fsc_decode_rate(ec);
		if (isfinite(rate) && rate <= 0)
			return true;
	}
	return false;
}

static inline struct in_addr fsc_redirect_ipv4(const uint8_t *communities, size_t length)
{
	struct in_addr gateway = {};

	for (size_t i = 0; i + FSC_ECOM_UNIT <= length; i += FSC_ECOM_UNIT) {
		const uint8_t *ec = communities + i;

		if (ec[0] == FSC_REDIRECT_IPV4_TYPE && ec[1] == FSC_REDIRECT_IPV4_SUBTYPE &&
		    !(ec[7] & 1)) {
			memcpy(&gateway, ec + 2, sizeof(gateway));
			break;
		}
	}
	return gateway;
}

/* Use the same identifier in BGP, Zebra and the Netfilter rule comment. */
static inline void fsc_rule_id_with_table(char id[FSC_ID_LEN], const uint8_t *nlri,
					  size_t nlri_len, const uint8_t *ecommunity,
					  size_t ecommunity_len, uint32_t table)
{
	static const char hex[] = "0123456789abcdef";
	SHA256_CTX context;
	uint8_t digest[32];

	SHA256_Init(&context);
	SHA256_Update(&context, nlri, nlri_len);
	SHA256_Update(&context, ecommunity, ecommunity_len);
	if (table) {
		uint32_t encoded = htonl(table);

		SHA256_Update(&context, &encoded, sizeof(encoded));
	}
	SHA256_Final(digest, &context);
	for (size_t i = 0; i < (FSC_ID_LEN - 1) / 2; i++) {
		id[2 * i] = hex[digest[i] >> 4];
		id[2 * i + 1] = hex[digest[i] & 0x0f];
	}
	id[FSC_ID_LEN - 1] = '\0';
}

static inline void fsc_rule_id(char id[FSC_ID_LEN], const uint8_t *nlri, size_t nlri_len,
			       const uint8_t *ecommunity, size_t ecommunity_len)
{
	fsc_rule_id_with_table(id, nlri, nlri_len, ecommunity, ecommunity_len, 0);
}

#endif
