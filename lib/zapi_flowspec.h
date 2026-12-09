// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FRR_ZAPI_FLOWSPEC_H
#define FRR_ZAPI_FLOWSPEC_H

#include "lib/sha256.h"

#define FSC_REDIRECT_IPV4_TYPE	  0x01
#define FSC_REDIRECT_IPV4_SUBTYPE 0x0c
#define FSC_ECOM_UNIT		  8

/* Extended ZEBRA_IPTABLE_ADD/DELETE requests carry this value in the
 * iptable type field and set the legacy interface count to zero.
 */
#define FSC_IPTABLE_TYPE UINT32_MAX

/* ADD/DELETE extension: request ID (u64), NLRI length (u16), extended community
 * length (u16), interface count (u16), redirect VRF table (u32), NLRI,
 * extended communities and
 * fixed-width, NUL-terminated interface names. Zero interfaces means any.
 * DELETE sets the redirect table to zero and omits communities and interface names.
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

/* Use the same identifier in BGP, Zebra and the Netfilter rule comment. */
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
