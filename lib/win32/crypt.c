// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * crypt() for Windows
 * XXX: this file is LLM generated, should we a library
 * for Windows, let's use it to avoid the burden of the maintenance.
 *
 * Copyright (C) 2026 Vincent Jardin <vjardin@free.fr>
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

char *crypt(const char *key, const char *salt);

/* 2 digits of salt, 11 of hash, NUL */
#define CRYPT_OUT_LEN 14

/* The 64 digits of a hash, in increasing value */
static const char crypt_b64[] =
	"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/* clang-format off */

static const uint8_t des_pc1[56] = {
	57, 49, 41, 33, 25, 17,  9,  1, 58, 50, 42, 34, 26, 18,
	10,  2, 59, 51, 43, 35, 27, 19, 11,  3, 60, 52, 44, 36,
	63, 55, 47, 39, 31, 23, 15,  7, 62, 54, 46, 38, 30, 22,
	14,  6, 61, 53, 45, 37, 29, 21, 13,  5, 28, 20, 12,  4,
};

static const uint8_t des_pc2[48] = {
	14, 17, 11, 24,  1,  5,  3, 28, 15,  6, 21, 10,
	23, 19, 12,  4, 26,  8, 16,  7, 27, 20, 13,  2,
	41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
	44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
};

static const uint8_t des_shifts[16] = {
	1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1,
};

static const uint8_t des_e[48] = {
	32,  1,  2,  3,  4,  5,  4,  5,  6,  7,  8,  9,
	 8,  9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
	16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
	24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32,  1,
};

static const uint8_t des_sbox[8][64] = {
	{ 14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7,
	   0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8,
	   4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0,
	  15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13 },
	{ 15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10,
	   3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5,
	   0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15,
	  13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9 },
	{ 10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8,
	  13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1,
	  13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7,
	   1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12 },
	{  7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15,
	  13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9,
	  10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4,
	   3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14 },
	{  2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9,
	  14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6,
	   4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14,
	  11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3 },
	{ 12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11,
	  10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8,
	   9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6,
	   4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13 },
	{  4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1,
	  13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6,
	   1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2,
	   6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12 },
	{ 13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7,
	   1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2,
	   7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8,
	   2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11 },
};

static const uint8_t des_p[32] = {
	16,  7, 20, 21, 29, 12, 28, 17,  1, 15, 23, 26,  5, 18, 31, 10,
	 2,  8, 24, 14, 32, 27,  3,  9, 19, 13, 30,  6, 22, 11,  4, 25,
};

static const uint8_t des_fp[64] = {
	40,  8, 48, 16, 56, 24, 64, 32, 39,  7, 47, 15, 55, 23, 63, 31,
	38,  6, 46, 14, 54, 22, 62, 30, 37,  5, 45, 13, 53, 21, 61, 29,
	36,  4, 44, 12, 52, 20, 60, 28, 35,  3, 43, 11, 51, 19, 59, 27,
	34,  2, 42, 10, 50, 18, 58, 26, 33,  1, 41,  9, 49, 17, 57, 25,
};

/* clang-format on */

/* Bit i of the n_out bit result is bit tab[i] of the n_in bit input. */
static uint64_t des_permute(uint64_t in, const uint8_t *tab,
			    unsigned int n_out, unsigned int n_in)
{
	uint64_t out = 0;
	unsigned int i;

	for (i = 0; i < n_out; i++)
		out = (out << 1) | ((in >> (n_in - tab[i])) & 1);
	return out;
}

static inline uint32_t rol28(uint32_t v, unsigned int n)
{
	return ((v << n) | (v >> (28 - n))) & 0xfffffff;
}

/* The round function of DES, with the salt applied to the E expansion. */
static uint32_t des_f(uint32_t r, uint64_t subkey, uint32_t salt_mask)
{
	uint64_t e = des_permute(r, des_e, 48, 32);
	uint32_t swap = (uint32_t)(e ^ (e >> 24)) & salt_mask, out = 0;
	unsigned int i, six;

	e ^= ((uint64_t)swap << 24) | swap;
	e ^= subkey;
	for (i = 0; i < 8; i++) {
		six = (unsigned int)(e >> (42 - 6 * i)) & 0x3f;
		/* outer two bits: row of the S-box, inner four: column */
		out = (out << 4) | des_sbox[i][(six & 0x20) | ((six & 1) << 4) |
					       ((six >> 1) & 0xf)];
	}
	return (uint32_t)des_permute(out, des_p, 32, 32);
}

/* Returns false if the setting does not start with two salt characters. */
static bool des_crypt(const char *key, const char *setting, char *out)
{
	uint32_t salt = 0, salt_mask = 0, c, d, l = 0, r = 0, t;
	uint64_t subkey[16], k = 0, block;
	const char *digit;
	unsigned int i, j;

	/* Two salt characters of six bits each, least significant first. */
	for (i = 0; i < 2; i++) {
		digit = setting[i] ? strchr(crypt_b64, setting[i]) : NULL;
		if (!digit)
			return false;
		salt |= (uint32_t)(digit - crypt_b64) << (6 * i);
	}
	/*
	 * Salt bit i swaps bits i and i + 24 of the 48 bit E expansion,
	 * counted from the most significant end.  This mask selects them in
	 * the low half.
	 */
	for (i = 0; i < 12; i++)
		salt_mask |= ((salt >> i) & 1) << (23 - i);

	/* The key is seven bits of each of the first eight characters. */
	for (i = 0; i < 8; i++) {
		k = (k << 8) | (uint8_t)((unsigned char)*key << 1);
		if (*key)
			key++;
	}
	k = des_permute(k, des_pc1, 56, 64);
	c = (uint32_t)(k >> 28);
	d = (uint32_t)k & 0xfffffff;
	for (i = 0; i < 16; i++) {
		c = rol28(c, des_shifts[i]);
		d = rol28(d, des_shifts[i]);
		subkey[i] = des_permute(((uint64_t)c << 28) | d, des_pc2, 48,
					56);
	}

	for (i = 0; i < 25; i++) {
		for (j = 0; j < 16; j++) {
			t = r;
			r = l ^ des_f(r, subkey[j], salt_mask);
			l = t;
		}
		/* DES ends a pass by swapping the two halves. */
		t = l;
		l = r;
		r = t;
	}
	block = des_permute(((uint64_t)l << 32) | r, des_fp, 64, 64);

	out[0] = setting[0];
	out[1] = setting[1];
	/* Six bits per digit from the top; the last one only has four. */
	for (i = 2; i < 13; i++) {
		out[i] = crypt_b64[block >> 58];
		block <<= 6;
	}
	out[13] = '\0';
	return true;
}

/*
 * As crypt(3), with the traditional DES hashes only: the hash of key in a
 * static buffer, made with the salt that starts salt, which may be a whole
 * hash to check key against. A failure gives, as libxcrypt does, a string
 * that is no hash and differs from salt.
 */
char *crypt(const char *key, const char *salt)
{
	static char result[CRYPT_OUT_LEN];
	char out[CRYPT_OUT_LEN];

	if (!key || !salt || !des_crypt(key, salt, out)) {
		errno = EINVAL;
		memcpy(out, salt && !strncmp(salt, "*0", 2) ? "*1" : "*0", 3);
	}

	memcpy(result, out, strlen(out) + 1);
	return result;
}
