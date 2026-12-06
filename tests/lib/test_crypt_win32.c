// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * crypt() of lib/win32/crypt.c, against hashes of glibc and macOS
 *
 * Copyright (C) 2026 Vincent Jardin <vjardin@free.fr>
 */
#include <zebra.h>

static const struct {
	const char *key;
	const char *salt;
	const char *hash;
} tests[] = {
	{ "password", "ab", "abJnggxhB/yWI" },
	{ "", "..", "..X8NBuQ4l6uQ" },
	{ "a", "zz", "zzJZ5PtvFqi9o" },
	{ "zebra", "8f", "8fp1vP08wdy32" },
	{ "FRRouting", "9Z", "9ZVc0BXPRQ6VU" },
	/* eight characters count, seven bits of each */
	{ "12345678", "./", "./qw5JW./79Vg" },
	{ "123456789", "./", "./qw5JW./79Vg" },
	{ "\xe9t\xe9", "Fr", "FrqZSRnd0bkj." },
	/* a hash as salt, to check a password */
	{ "password", "abJnggxhB/yWI", "abJnggxhB/yWI" },
	/* no DES salt */
	{ "password", "$6$salt$", "*0" },
	{ "password", "a", "*0" },
	{ "password", "*0", "*1" },
};

int main(void)
{
	unsigned int i, fail = 0;
	const char *hash;

	for (i = 0; i < array_size(tests); i++) {
		hash = crypt(tests[i].key, tests[i].salt);
		if (strcmp(hash, tests[i].hash)) {
			printf("crypt(\"%s\", \"%s\"): %s, expected %s\n", tests[i].key,
			       tests[i].salt, hash, tests[i].hash);
			fail++;
		}
	}
	printf("%u of %u failed\n", fail, (unsigned int)array_size(tests));
	return fail ? 1 : 0;
}
