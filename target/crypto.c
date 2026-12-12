/* crypto.c — SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104).
 * Self-contained so the implant needs no OpenSSL on the target.
 */
#include "crypto.h"
#include <string.h>

static const uint32_t K[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void ph_block(ph_sha256 *c, const uint8_t *p)
{
	uint32_t w[64], a, b, d, e, f, g, h, t1, t2;
	uint32_t cc;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = ((uint32_t)p[i * 4] << 24) |
		       ((uint32_t)p[i * 4 + 1] << 16) |
		       ((uint32_t)p[i * 4 + 2] << 8) |
		       ((uint32_t)p[i * 4 + 3]);
	for (i = 16; i < 64; i++) {
		uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
	e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];

	for (i = 0; i < 64; i++) {
		uint32_t S1 = ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t S0 = ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22);
		uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);

		t1 = h + S1 + ch + K[i] + w[i];
		t2 = S0 + mj;
		h = g; g = f; f = e; e = d + t1;
		d = cc; cc = b; b = a; a = t1 + t2;
	}

	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
	c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

void ph_sha256_init(ph_sha256 *c)
{
	c->h[0] = 0x6a09e667; c->h[1] = 0xbb67ae85;
	c->h[2] = 0x3c6ef372; c->h[3] = 0xa54ff53a;
	c->h[4] = 0x510e527f; c->h[5] = 0x9b05688c;
	c->h[6] = 0x1f83d9ab; c->h[7] = 0x5be0cd19;
	c->len = 0;
	c->n = 0;
}

void ph_sha256_update(ph_sha256 *c, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;

	c->len += len;
	while (len) {
		size_t take = 64 - c->n;

		if (take > len)
			take = len;
		memcpy(c->buf + c->n, p, take);
		c->n += take;
		p += take;
		len -= take;
		if (c->n == 64) {
			ph_block(c, c->buf);
			c->n = 0;
		}
	}
}

void ph_sha256_final(ph_sha256 *c, uint8_t out[32])
{
	uint64_t bits = c->len * 8;
	uint8_t pad[72];
	size_t padlen;
	int i;

	pad[0] = 0x80;
	padlen = (c->n < 56) ? (56 - c->n) : (120 - c->n);
	memset(pad + 1, 0, padlen - 1);
	ph_sha256_update(c, pad, padlen);

	for (i = 0; i < 8; i++)
		pad[i] = (uint8_t)(bits >> (56 - i * 8));
	ph_sha256_update(c, pad, 8);

	for (i = 0; i < 8; i++) {
		out[i * 4]     = (uint8_t)(c->h[i] >> 24);
		out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
		out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
		out[i * 4 + 3] = (uint8_t)(c->h[i]);
	}
}

void ph_hmac_sha256(const void *key, size_t klen,
		    const void *msg, size_t mlen,
		    uint8_t out[32])
{
	uint8_t k[64], ipad[64], opad[64], inner[32];
	ph_sha256 c;
	int i;

	memset(k, 0, sizeof(k));
	if (klen > 64) {
		ph_sha256_init(&c);
		ph_sha256_update(&c, key, klen);
		ph_sha256_final(&c, k);
	} else {
		memcpy(k, key, klen);
	}

	for (i = 0; i < 64; i++) {
		ipad[i] = k[i] ^ 0x36;
		opad[i] = k[i] ^ 0x5c;
	}

	ph_sha256_init(&c);
	ph_sha256_update(&c, ipad, 64);
	ph_sha256_update(&c, msg, mlen);
	ph_sha256_final(&c, inner);

	ph_sha256_init(&c);
	ph_sha256_update(&c, opad, 64);
	ph_sha256_update(&c, inner, 32);
	ph_sha256_final(&c, out);
}

int ph_ct_eq(const void *a, const void *b, size_t n)
{
	const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
	uint8_t d = 0;
	size_t i;

	for (i = 0; i < n; i++)
		d |= (uint8_t)(x[i] ^ y[i]);
	return d == 0;
}

void ph_hex(const uint8_t *in, size_t n, char *out)
{
	static const char h[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < n; i++) {
		out[i * 2]     = h[in[i] >> 4];
		out[i * 2 + 1] = h[in[i] & 0xf];
	}
	out[n * 2] = '\0';
}

static int hexval(char ch)
{
	if (ch >= '0' && ch <= '9') return ch - '0';
	if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
	if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
	return -1;
}

int ph_unhex(const char *in, uint8_t *out, size_t outcap)
{
	size_t i, n;

	if (!in)
		return -1;
	n = strlen(in);
	if (n % 2 || n / 2 > outcap)
		return -1;
	for (i = 0; i < n / 2; i++) {
		int hi = hexval(in[i * 2]), lo = hexval(in[i * 2 + 1]);

		if (hi < 0 || lo < 0)
			return -1;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return (int)(n / 2);
}
