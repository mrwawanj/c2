/* gcm.c — AES-256 (FIPS 197) + GCM (SP 800-38D), auth-only AEAD.
 *
 * Self-contained: the target host needs no OpenSSL. Only encryption of the
 * data channel is required, so this implements exactly the forward direction
 * plus tag verification; both encrypt and decrypt use the same CTR keystream.
 */
#include "crypto.h"
#include <string.h>

/* ------------------------------------------------------------------------- */
/* AES-256 core                                                              */
/* ------------------------------------------------------------------------- */

static const uint8_t sbox[256] = {
	0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
	0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
	0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
	0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
	0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
	0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
	0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
	0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
	0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
	0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
	0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
	0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
	0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
	0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
	0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
	0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static uint8_t xtime(uint8_t x)
{
	return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
}

static void aes256_expand(const uint8_t key[32], uint8_t rk[240])
{
	static const uint8_t rcon[10] = {
		0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
	};
	uint8_t t[4];
	int i, j, k;

	memcpy(rk, key, 32);
	for (i = 8; i < 60; i++) {
		memcpy(t, rk + (i - 1) * 4, 4);
		if (i % 8 == 0) {
			uint8_t tmp = t[0];

			t[0] = sbox[t[1]] ^ rcon[i / 8 - 1];
			t[1] = sbox[t[2]];
			t[2] = sbox[t[3]];
			t[3] = sbox[tmp];
		} else if (i % 8 == 4) {
			for (k = 0; k < 4; k++)
				t[k] = sbox[t[k]];
		}
		for (j = 0; j < 4; j++)
			rk[i * 4 + j] = rk[(i - 8) * 4 + j] ^ t[j];
	}
}

static void aes256_encrypt_block(const uint8_t rk[240], const uint8_t in[16],
				 uint8_t out[16])
{
	uint8_t s[16], tmp[16];
	int round, i;

	memcpy(s, in, 16);
	for (i = 0; i < 16; i++)
		s[i] ^= rk[i];

	for (round = 1; round <= 14; round++) {
		/* SubBytes + ShiftRows */
		tmp[0]  = sbox[s[0]];
		tmp[1]  = sbox[s[5]];
		tmp[2]  = sbox[s[10]];
		tmp[3]  = sbox[s[15]];
		tmp[4]  = sbox[s[4]];
		tmp[5]  = sbox[s[9]];
		tmp[6]  = sbox[s[14]];
		tmp[7]  = sbox[s[3]];
		tmp[8]  = sbox[s[8]];
		tmp[9]  = sbox[s[13]];
		tmp[10] = sbox[s[2]];
		tmp[11] = sbox[s[7]];
		tmp[12] = sbox[s[12]];
		tmp[13] = sbox[s[1]];
		tmp[14] = sbox[s[6]];
		tmp[15] = sbox[s[11]];

		if (round != 14) {
			/* MixColumns */
			for (i = 0; i < 16; i += 4) {
				uint8_t a0 = tmp[i], a1 = tmp[i + 1];
				uint8_t a2 = tmp[i + 2], a3 = tmp[i + 3];
				uint8_t t0 = xtime(a0), t1 = xtime(a1);
				uint8_t t2 = xtime(a2), t3 = xtime(a3);

				s[i]     = (uint8_t)(t0 ^ t1 ^ a1 ^ a2 ^ a3);
				s[i + 1] = (uint8_t)(a0 ^ t1 ^ t2 ^ a2 ^ a3);
				s[i + 2] = (uint8_t)(a0 ^ a1 ^ t2 ^ t3 ^ a3);
				s[i + 3] = (uint8_t)(t0 ^ a0 ^ a1 ^ a2 ^ t3);
			}
		} else {
			memcpy(s, tmp, 16);
		}

		for (i = 0; i < 16; i++)
			s[i] ^= rk[round * 16 + i];
	}
	memcpy(out, s, 16);
}

/* ------------------------------------------------------------------------- */
/* GHASH                                                                     */
/* ------------------------------------------------------------------------- */

static void gf_mul(uint8_t x[16], const uint8_t h[16])
{
	uint8_t z[16], v[16];
	int i, j;
	uint8_t lsb;

	memset(z, 0, 16);
	memcpy(v, h, 16);

	for (i = 0; i < 128; i++) {
		if (x[i >> 3] & (0x80 >> (i & 7))) {
			for (j = 0; j < 16; j++)
				z[j] ^= v[j];
		}
		lsb = v[15] & 1;
		for (j = 15; j > 0; j--)
			v[j] = (uint8_t)((v[j] >> 1) | ((v[j - 1] & 1) << 7));
		v[0] >>= 1;
		if (lsb)
			v[0] ^= 0xe1;
	}
	memcpy(x, z, 16);
}

static void ghash(const uint8_t h[16], const uint8_t *a, size_t alen,
		  const uint8_t *c, size_t clen, uint8_t out[16])
{
	uint8_t block[16];
	size_t i;

	memset(out, 0, 16);

	for (i = 0; i < alen; i += 16) {
		size_t n = (alen - i < 16) ? alen - i : 16;

		memset(block, 0, 16);
		memcpy(block, a + i, n);
		for (n = 0; n < 16; n++)
			out[n] ^= block[n];
		gf_mul(out, h);
	}
	for (i = 0; i < clen; i += 16) {
		size_t n = (clen - i < 16) ? clen - i : 16;

		memset(block, 0, 16);
		memcpy(block, c + i, n);
		for (n = 0; n < 16; n++)
			out[n] ^= block[n];
		gf_mul(out, h);
	}
	/* length block: bit lengths of A and C, big endian */
	{
		uint64_t abits = (uint64_t)alen * 8, cbits = (uint64_t)clen * 8;
		int k;

		memset(block, 0, 16);
		for (k = 0; k < 8; k++) {
			block[7 - k]  = (uint8_t)(abits >> (k * 8));
			block[15 - k] = (uint8_t)(cbits >> (k * 8));
		}
		for (k = 0; k < 16; k++)
			out[k] ^= block[k];
		gf_mul(out, h);
	}
}

static void ctr32(uint8_t *ctr)
{
	int i;

	for (i = 15; i >= 12; i--) {
		if (++ctr[i])
			break;
	}
}

/* ------------------------------------------------------------------------- */
/* public                                                                    */
/* ------------------------------------------------------------------------- */

void ph_derive(const void *key, size_t klen, const char *label,
	       uint8_t out[32])
{
	ph_sha256 c;

	ph_sha256_init(&c);
	ph_sha256_update(&c, key, klen);
	ph_sha256_update(&c, "|phkdf|", 7);
	ph_sha256_update(&c, label, strlen(label));
	ph_sha256_final(&c, out);
}

static void gcm_setup(const uint8_t key[32], const uint8_t *nonce, size_t nlen,
		      uint8_t rk[240], uint8_t h[16], uint8_t j0[16])
{
	uint8_t zero[16];

	memset(zero, 0, sizeof(zero));
	aes256_expand(key, rk);
	aes256_encrypt_block(rk, zero, h);

	if (nlen == 12) {
		memcpy(j0, nonce, 12);
		j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
	} else {
		/* general case: J0 = GHASH(H, nonce || len) */
		uint8_t g[16], lenblk[16];
		uint64_t bits = (uint64_t)nlen * 8;
		int k;

		memset(lenblk, 0, 16);
		for (k = 0; k < 8; k++)
			lenblk[15 - k] = (uint8_t)(bits >> (k * 8));
		ghash(h, NULL, 0, nonce, nlen, g);
		for (k = 0; k < 16; k++)
			g[k] ^= lenblk[k];
		gf_mul(g, h);
		memcpy(j0, g, 16);
	}
}

int ph_gcm_encrypt(const uint8_t key[32], const uint8_t *nonce, size_t nlen,
		   const void *aad, size_t alen,
		   const void *plain, size_t len, void *out)
{
	uint8_t rk[240], h[16], j0[16], ctr[16], ks[16], tag[16];
	const uint8_t *pt = (const uint8_t *)plain;
	uint8_t *ct = (uint8_t *)out;
	size_t i, off;

	gcm_setup(key, nonce, nlen, rk, h, j0);

	memcpy(ctr, j0, 16);
	for (i = 0; i < len; i += 16) {
		size_t n = (len - i < 16) ? len - i : 16;

		ctr32(ctr);
		aes256_encrypt_block(rk, ctr, ks);
		for (off = 0; off < n; off++)
			ct[i + off] = pt[i + off] ^ ks[off];
	}

	ghash(h, (const uint8_t *)aad, alen, ct, len, tag);
	aes256_encrypt_block(rk, j0, ks);
	for (i = 0; i < 16; i++)
		tag[i] ^= ks[i];
	memcpy(ct + len, tag, 16);
	return (int)(len + 16);
}

int ph_gcm_decrypt(const uint8_t key[32], const uint8_t *nonce, size_t nlen,
		   const void *aad, size_t alen,
		   const void *sealed, size_t len, void *out)
{
	uint8_t rk[240], h[16], j0[16], ctr[16], ks[16], tag[16];
	const uint8_t *in = (const uint8_t *)sealed;
	uint8_t *pt = (uint8_t *)out;
	size_t clen, i, off;

	if (len < 16)
		return -1;
	clen = len - 16;

	gcm_setup(key, nonce, nlen, rk, h, j0);

	ghash(h, (const uint8_t *)aad, alen, in, clen, tag);
	aes256_encrypt_block(rk, j0, ks);
	for (i = 0; i < 16; i++)
		tag[i] ^= ks[i];
	if (!ph_ct_eq(tag, in + clen, 16))
		return -1;              /* forged or corrupted: touch nothing */

	memcpy(ctr, j0, 16);
	for (i = 0; i < clen; i += 16) {
		size_t n = (clen - i < 16) ? clen - i : 16;

		ctr32(ctr);
		aes256_encrypt_block(rk, ctr, ks);
		for (off = 0; off < n; off++)
			pt[i + off] = in[i + off] ^ ks[off];
	}
	return (int)clen;
}
