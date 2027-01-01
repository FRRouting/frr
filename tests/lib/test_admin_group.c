// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Administrative-group library tests.
 */

#include <zebra.h>

#include "admin_group.h"

static void test_admin_group_get_shift_across_words(void)
{
	struct admin_group ag = { 0 };
	char buf[ADMIN_GROUP_PRINT_MAX_SIZE];
	const char *out;
	int got;

	admin_group_init(&ag);

	/* Empty group control */
	assert(admin_group_size(&ag) == 0);
	got = admin_group_get(&ag, 0);
	assert(got == 0);
	got = admin_group_get(&ag, 32);
	assert(got == 0);
	out = admin_group_print(buf, 0, &ag);
	assert(strcmp(out, "not-set") == 0);

	/* Single-word control: bits 2, 5, 6 in word 0, word 1 zero */
	admin_group_bulk_set(&ag, 0x00000064U, 0);
	admin_group_bulk_set(&ag, 0x00000000U, 1);
	assert(admin_group_size(&ag) == 1);
	got = admin_group_get(&ag, 2);
	assert(got == 1);
	got = admin_group_get(&ag, 5);
	assert(got == 1);
	got = admin_group_get(&ag, 6);
	assert(got == 1);
	got = admin_group_get(&ag, 31);
	assert(got == 0);
	got = admin_group_get(&ag, 32);
	assert(got == 0);
	out = admin_group_print(buf, 0, &ag);
	assert(strcmp(out, "2, 5, 6") == 0);

	/* Multi-word group: word 0 = 0x64 (2,5,6), word 1 = 0x70 (36,37,38) */
	admin_group_bulk_set(&ag, 0x00000070U, 1);
	assert(admin_group_size(&ag) == 2);
	for (size_t pos = 0; pos < 96; pos++) {
		int want = (pos == 2 || pos == 5 || pos == 6 ||
			    pos == 36 || pos == 37 || pos == 38);

		got = admin_group_get(&ag, pos);
		assert(got == want);
	}
	out = admin_group_print(buf, 0, &ag);
	assert(strcmp(out, "2, 5, 6, 36, 37, 38") == 0);

	/* Boundary bits across three words: 0, 31, 32, 63, 64, 95 */
	admin_group_clear(&ag);
	admin_group_bulk_set(&ag, 0x80000001U, 0);
	admin_group_bulk_set(&ag, 0x80000001U, 1);
	admin_group_bulk_set(&ag, 0x80000001U, 2);
	assert(admin_group_size(&ag) == 3);
	for (size_t pos = 0; pos < 128; pos++) {
		int want = (pos == 0 || pos == 31 || pos == 32 ||
			    pos == 63 || pos == 64 || pos == 95);

		got = admin_group_get(&ag, pos);
		assert(got == want);
	}
	got = admin_group_get(&ag, 1024);
	assert(got == 0);
	out = admin_group_print(buf, 0, &ag);
	assert(strcmp(out, "0, 31, 32, 63, 64, 95") == 0);

	admin_group_term(&ag);
}

static void test_admin_group_set_high_bit_in_word(void)
{
	struct admin_group ag = { 0 };
	static const size_t positions[] = { 0, 31, 32, 63, 95 };
	int got;

	admin_group_init(&ag);

	for (size_t i = 0; i < array_size(positions); i++)
		admin_group_set(&ag, positions[i]);

	assert(admin_group_size(&ag) == 3);
	assert(admin_group_get_offset(&ag, 0) == 0x80000001U);
	assert(admin_group_get_offset(&ag, 1) == 0x80000001U);
	assert(admin_group_get_offset(&ag, 2) == 0x80000000U);

	for (size_t pos = 0; pos < 96; pos++) {
		int want = (pos == 0 || pos == 31 || pos == 32 ||
			    pos == 63 || pos == 95);

		got = admin_group_get(&ag, pos);
		assert(got == want);
	}

	admin_group_unset(&ag, 31);
	admin_group_unset(&ag, 95);
	admin_group_unset(&ag, 9999);
	assert(admin_group_size(&ag) == 2);
	assert(admin_group_get_offset(&ag, 0) == 0x00000001U);
	assert(admin_group_get_offset(&ag, 1) == 0x80000001U);
	assert(admin_group_get_offset(&ag, 2) == 0x00000000U);
	got = admin_group_get(&ag, 31);
	assert(got == 0);
	got = admin_group_get(&ag, 63);
	assert(got == 1);
	got = admin_group_get(&ag, 95);
	assert(got == 0);

	admin_group_term(&ag);
}

static void test_admin_group_get_offset_bounds(void)
{
	struct admin_group ag = { 0 };
	size_t alloc_words;
	uint32_t word;

	admin_group_init(&ag);
	alloc_words = ag.bitmap.m;
	assert(alloc_words >= 2);

	admin_group_bulk_set(&ag, 0x11223344U, 0);
	admin_group_bulk_set(&ag, 0x55667788U, alloc_words - 1);
	word = admin_group_get_offset(&ag, 0);
	assert(word == 0x11223344U);
	word = admin_group_get_offset(&ag, alloc_words - 1);
	assert(word == 0x55667788U);

	/* Exact boundary oct_offset == m and beyond must return 0 */
	word = admin_group_get_offset(&ag, alloc_words);
	assert(word == 0);
	word = admin_group_get_offset(&ag, alloc_words + 1);
	assert(word == 0);

	/* Extend and re-verify new exact boundary */
	admin_group_set(&ag, alloc_words * WORD_SIZE);
	assert(ag.bitmap.m == alloc_words + 1);
	word = admin_group_get_offset(&ag, alloc_words);
	assert(word == 0x00000001U);
	word = admin_group_get_offset(&ag, ag.bitmap.m);
	assert(word == 0);

	admin_group_term(&ag);
}

static void test_admin_group_unset_zero_allocated(void)
{
	struct admin_group ag = { 0 };
	int got;

	/* Zero-allocated bitmap (m == 0) must not underflow m - 1 */
	admin_group_unset(&ag, 0);
	admin_group_unset(&ag, 32);
	assert(ag.bitmap.m == 0);
	assert(ag.bitmap.n == 0);
	assert(ag.bitmap.data == NULL);
	assert(admin_group_size(&ag) == 0);
	got = admin_group_get(&ag, 0);
	assert(got == 0);
}

int main(void)
{
	test_admin_group_get_shift_across_words();
	test_admin_group_set_high_bit_in_word();
	test_admin_group_get_offset_bounds();
	test_admin_group_unset_zero_allocated();
	printf("Admin group tests passed.\n");
	return 0;
}
