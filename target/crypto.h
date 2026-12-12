/* crypto.h — minimal SHA-256, HMAC-SHA256 and AES-256-GCM for the implant.
 *
 * Handshake needs HMAC; the data channel needs AEAD. Both derive from the
 * single per-target key, so there is still exactly one secret per target.
 * AES-256-GCM is implemented here to avoid an OpenSSL dependency on the
 * target host.
 */
#ifndef PH_CRYPTO_H
#define PH_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
	uint32_t h[8];
	uint64_t len;
	uint8_t  buf[64];
	size_t   n;
} ph_sha256;

void ph_sha256_init(ph_sha256 *c);
void ph_sha256_update(ph_sha256 *c, const void *data, size_t len);
void ph_sha256_final(ph_sha256 *c, uint8_t out[32]);

/* HMAC-SHA256(key, msg) -> out[32] */
void ph_hmac_sha256(const void *key, size_t klen,
		    const void *msg, size_t mlen,
		    uint8_t out[32]);

/* Derive a 32-byte subkey: HKDF-ish, SHA256(key || label). */
void ph_derive(const void *key, size_t klen, const char *label,
	       uint8_t out[32]);

/* AES-256-GCM with optional AAD. out must hold len + 16 bytes. */
int ph_gcm_encrypt(const uint8_t key[32], const uint8_t *nonce, size_t nlen,
		   const void *aad, size_t alen,
		   const void *plain, size_t len, void *out);
/* returns plaintext length, or -1 when the tag does not verify */
int ph_gcm_decrypt(const uint8_t key[32], const uint8_t *nonce, size_t nlen,
		   const void *aad, size_t alen,
		   const void *sealed, size_t len, void *out);

/* Constant-time compare; returns 1 when equal. */
int ph_ct_eq(const void *a, const void *b, size_t n);

/* hex helpers: out must hold 2*n+1 bytes */
void ph_hex(const uint8_t *in, size_t n, char *out);
/* returns number of bytes decoded, or -1 on malformed input */
int  ph_unhex(const char *in, uint8_t *out, size_t outcap);

#endif /* PH_CRYPTO_H */
