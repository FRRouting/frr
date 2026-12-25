// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IPv6 prefix checks: a PrefixLength over 128 bits asks for more bytes than
 * an IPv6 address holds, and the address an LSA carries is read into one.
 * ospf6_lsa_examin() leaves the body of an LSA whose type it does not know
 * unchecked, while ospf6_get_lsa_handler() masks the type down to its
 * function code, so such a PrefixLength does reach the prefix readers.
 *
 * The destination is followed in memory by bytes the test controls, so
 * writing past the address changes the result instead of depending on what
 * follows an allocation.
 */

#include <zebra.h>

#include "memory.h"
#include "prefix.h"
#include "privs.h"
#include "frrevent.h"
#include "libospf.h"
#include "vty.h"
#include "json.h"

#include "ospf6d/ospf6_proto.h"
#include "ospf6d/ospf6_lsa.h"
#include "ospf6d/ospf6_abr.h"
#include "ospf6d/ospf6d.h"

#define TEST_VALID	"lsa-prefix: the address of a 128 bit prefix is read whole"
#define TEST_SHORT	"lsa-prefix: a shorter prefix leaves the rest of the address zero"
#define TEST_TOO_LONG	"lsa-prefix: a PrefixLength over 128 bits stays inside the address"
#define TEST_SHOW_INTER "lsa-prefix: show an Inter-Area-Prefix-LSA of an unknown type"

/* Room for the longest address a PrefixLength of 255 bits asks for. */
#define BODY_MAX 64

/* The destination, with bytes after it that no prefix may reach. */
struct guarded_addr {
	struct in6_addr in6;
	uint8_t guard[sizeof(struct in6_addr)];
};

struct event_loop *master;
struct zebra_privs_t ospf6d_privs;

static void failed(const char *test, const char *why)
{
	printf("%s\n%s\nfailed!\n", test, why);
	exit(1);
}

/* A prefix of the given PrefixLength in buf, its address bytes all set. */
static struct ospf6_prefix *prefix_of_length(uint8_t *buf, uint8_t prefix_length)
{
	struct ospf6_prefix *op = (struct ospf6_prefix *)buf;

	memset(buf, 0xdd, OSPF6_PREFIX_MIN_SIZE + BODY_MAX);
	op->prefix_length = prefix_length;
	op->prefix_options = 0;
	op->prefix_metric = 0;

	return op;
}

/*
 * Read the address of a prefix of the given PrefixLength, and report
 * whether the bytes after the address were left alone.
 */
static bool prefix_in6_addr_contained(uint8_t prefix_length, struct in6_addr *in6)
{
	uint8_t buf[OSPF6_PREFIX_MIN_SIZE + BODY_MAX];
	struct guarded_addr dst;
	struct ospf6_prefix *op = prefix_of_length(buf, prefix_length);

	memset(dst.guard, 0x5a, sizeof(dst.guard));
	ospf6_prefix_in6_addr(&dst.in6, op, op);
	*in6 = dst.in6;

	for (size_t i = 0; i < sizeof(dst.guard); i++)
		if (dst.guard[i] != 0x5a)
			return false;

	return true;
}

/*
 * The prefix "show ipv6 ospf6 database ... json" prints for an
 * Inter-Area-Prefix-LSA carrying the given PrefixLength. The LSA is given
 * the U (unknown) bit, which ospf6_lsa_examin() accepts without looking at
 * the body, as a router that does not know a type still floods the LSA.
 */
static void inter_prefix_lsa_show(uint8_t prefix_length, char *prefix, size_t prefix_size)
{
	uint8_t buf[OSPF6_LSA_HEADER_SIZE + OSPF6_INTER_PREFIX_LSA_MIN_SIZE
		    + OSPF6_PREFIX_MIN_SIZE + BODY_MAX];
	struct ospf6_lsa_header *lsah = (struct ospf6_lsa_header *)buf;
	struct ospf6_inter_prefix_lsa *prefix_lsa =
		(struct ospf6_inter_prefix_lsa *)(buf + OSPF6_LSA_HEADER_SIZE);
	struct ospf6_lsa lsa;
	struct vty *vty = vty_new();
	json_object *json = json_object_new_array();
	json_object *jprefix;

	memset(buf, 0xdd, sizeof(buf));
	memset(lsah, 0, OSPF6_LSA_HEADER_SIZE);
	lsah->type = htons(OSPF6_LSTYPE_UBIT_MASK | OSPF6_LSTYPE_INTER_PREFIX);
	lsah->adv_router = htonl(0x02020202);
	lsah->seqnum = htonl(OSPF_INITIAL_SEQUENCE_NUMBER);
	lsah->length = htons(sizeof(buf));
	prefix_lsa->metric = 0;
	prefix_lsa->prefix.prefix_length = prefix_length;
	prefix_lsa->prefix.prefix_options = 0;
	prefix_lsa->prefix.prefix_metric = 0;

	memset(&lsa, 0, sizeof(lsa));
	lsa.header = lsah;

	vty->type = VTY_TERM;
	ospf6_lsa_show(vty, &lsa, json, true);

	prefix[0] = '\0';
	if (json_object_object_get_ex(json_object_array_get_idx(json, 0), "prefix", &jprefix))
		strlcpy(prefix, json_object_get_string(jprefix), prefix_size);

	json_object_free(json);
	vty_close(vty);
}

static void test_valid(void)
{
	struct in6_addr in6;

	if (!prefix_in6_addr_contained(IPV6_MAX_BITLEN, &in6))
		failed(TEST_VALID, "wrote past the address");
	for (size_t i = 0; i < sizeof(in6); i++)
		if (in6.s6_addr[i] != 0xdd)
			failed(TEST_VALID, "address not read whole");
	printf("%s\nOK\n", TEST_VALID);
}

static void test_short(void)
{
	struct in6_addr in6;

	/* 64 bits of prefix are 8 bytes of address, the rest is zero. */
	if (!prefix_in6_addr_contained(64, &in6))
		failed(TEST_SHORT, "wrote past the address");
	for (size_t i = 0; i < 8; i++)
		if (in6.s6_addr[i] != 0xdd)
			failed(TEST_SHORT, "prefix not read");
	for (size_t i = 8; i < sizeof(in6); i++)
		if (in6.s6_addr[i] != 0)
			failed(TEST_SHORT, "address not zeroed after the prefix");
	printf("%s\nOK\n", TEST_SHORT);
}

static void test_too_long(void)
{
	struct in6_addr in6;

	/*
	 * 129 bits already ask for 20 bytes and 255 bits for 32, so every
	 * byte over 128 bits has to be dropped rather than written after
	 * the address.
	 */
	for (unsigned int prefix_length = IPV6_MAX_BITLEN + 1; prefix_length <= UINT8_MAX;
	     prefix_length++)
		if (!prefix_in6_addr_contained(prefix_length, &in6))
			failed(TEST_TOO_LONG, "wrote past the address");
	printf("%s\nOK\n", TEST_TOO_LONG);
}

static void test_show_inter(void)
{
	char prefix[128];

	inter_prefix_lsa_show(IPV6_MAX_BITLEN, prefix, sizeof(prefix));
	if (strcmp(prefix, "dddd:dddd:dddd:dddd:dddd:dddd:dddd:dddd/128"))
		failed(TEST_SHOW_INTER, "a 128 bit prefix is not shown whole");

	/* The address the show code reads is the first 16 bytes, no more. */
	inter_prefix_lsa_show(UINT8_MAX, prefix, sizeof(prefix));
	if (strcmp(prefix, "dddd:dddd:dddd:dddd:dddd:dddd:dddd:dddd/255"))
		failed(TEST_SHOW_INTER, "a PrefixLength over 128 bits is not shown clamped");
	printf("%s\nOK\n", TEST_SHOW_INTER);
}

int main(void)
{
	master = event_master_create(NULL);
	ospf6_abr_init();

	test_valid();
	test_short();
	test_too_long();
	test_show_inter();

	event_master_free(master);
	return 0;
}
