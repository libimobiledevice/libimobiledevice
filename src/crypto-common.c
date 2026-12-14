/*
 * crypto-common.c
 * Shared cryptographic helpers
 *
 * Copyright (c) 2021-2026 Nikias Bassen, All Rights Reserved.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "common/debug.h"
#include "crypto-common.h"

#if defined(HAVE_OPENSSL)
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#if defined(LIBRESSL_VERSION_NUMBER) && (LIBRESSL_VERSION_NUMBER < 0x2030200fL)
#include <openssl/chacha.h>
#include <openssl/poly1305.h>
#endif
#elif defined(HAVE_GCRYPT)
#include <gcrypt.h>
#elif defined(HAVE_MBEDTLS)
#include <mbedtls/md.h>
#include <mbedtls/chachapoly.h>
#endif

/* {{{ HKDF */
#if defined(HAVE_OPENSSL)
#define MD_ALGO_SHA512 EVP_sha512()
typedef const EVP_MD* MD_ALGO_TYPE_T;
#define MD_ALGO_DIGEST_SIZE EVP_MD_size
#define MD_MAX_DIGEST_SIZE EVP_MAX_MD_SIZE

static void crypto_hmac(MD_ALGO_TYPE_T md, unsigned char *key, unsigned int key_len,
	unsigned char *data, unsigned int data_len, unsigned char *out, unsigned int *out_len)
{
	*out_len = 0;
	HMAC(md, key, (int)key_len, data, data_len, out, out_len);
}

#elif defined(HAVE_GCRYPT)
#define MD_ALGO_SHA512 GCRY_MD_SHA512
typedef int MD_ALGO_TYPE_T;
#define MD_ALGO_DIGEST_SIZE gcry_md_get_algo_dlen
#define MD_MAX_DIGEST_SIZE 64

static void crypto_hmac(MD_ALGO_TYPE_T md, unsigned char* key, unsigned int key_len, unsigned char* data, unsigned int data_len, unsigned char* out, unsigned int* out_len)
{
	gcry_md_hd_t hd;
	*out_len = 0;
	if (gcry_md_open(&hd, md, GCRY_MD_FLAG_HMAC)) {
		debug_info("gcry_md_open() failed");
		return;
	}
	if (gcry_md_setkey(hd, key, key_len)) {
		gcry_md_close (hd);
		debug_info("gcry_md_setkey() failed");
		return;
	}
	gcry_md_write(hd, data, data_len);

	unsigned char* digest = gcry_md_read(hd, md);
	if (!digest) {
		gcry_md_close(hd);
		debug_info("gcry_md_read() failed");
		return;
	}

	*out_len = gcry_md_get_algo_dlen(md);
	memcpy(out, digest, *out_len);
	gcry_md_close(hd);
}
#elif defined(HAVE_MBEDTLS)
#define MD_ALGO_SHA512 MBEDTLS_MD_SHA512
typedef mbedtls_md_type_t MD_ALGO_TYPE_T;
#define MD_ALGO_DIGEST_SIZE(x) mbedtls_md_get_size(mbedtls_md_info_from_type(x))
#define MD_MAX_DIGEST_SIZE MBEDTLS_MD_MAX_SIZE

static void crypto_hmac(MD_ALGO_TYPE_T md, unsigned char* key, unsigned int key_len, unsigned char* data, unsigned int data_len, unsigned char* out, unsigned int* out_len)
{
	mbedtls_md_context_t mdctx;
	*out_len = 0;
	mbedtls_md_init(&mdctx);
	int mr = mbedtls_md_setup(&mdctx, mbedtls_md_info_from_type(md), 1);
	if (mr != 0) {
		debug_info("mbedtls_md_setup() failed: %d", mr);
		return;
	}

	mr = mbedtls_md_hmac_starts(&mdctx, key, key_len);
	if (mr != 0) {
		mbedtls_md_free(&mdctx);
		debug_info("mbedtls_md_hmac_starts() failed: %d", mr);
		return;
	}

	mbedtls_md_hmac_update(&mdctx, data, data_len);

	mr = mbedtls_md_hmac_finish(&mdctx, out);
	if (mr == 0) {
		*out_len = mbedtls_md_get_size(mbedtls_md_info_from_type(md));
	} else {
		debug_info("mbedtls_md_hmac_finish() failed: %d", mr);
	}
	mbedtls_md_free(&mdctx);
}
#endif

static void hkdf_md_extract(MD_ALGO_TYPE_T md, unsigned char* salt, unsigned int salt_len, unsigned char* input_key_material, unsigned int input_key_material_len, unsigned char* out, unsigned int* out_len)
{
	unsigned char empty_salt[MD_MAX_DIGEST_SIZE] = {0};
	if (!md || !out || !out_len || !*out_len) return;
	if (salt_len == 0) {
		salt_len = MD_ALGO_DIGEST_SIZE(md);
		salt = (unsigned char*)empty_salt;
	}
	crypto_hmac(md, salt, salt_len, input_key_material, input_key_material_len, out, out_len);
}

static void hkdf_md_expand(MD_ALGO_TYPE_T md, unsigned char* prk, unsigned int prk_len, unsigned char* info, unsigned int info_len, unsigned char* out, unsigned int* out_len)
{
	if (!md || !out || !out_len || !*out_len) return;
	unsigned int md_size = MD_ALGO_DIGEST_SIZE(md);
	if (*out_len > 255 * md_size) {
		*out_len = 0;
		return;
	}
	int blocks_needed = (*out_len) / md_size;
	if (((*out_len) % md_size) != 0) blocks_needed++;
	unsigned int okm_len = 0;
	unsigned char okm_block[MD_MAX_DIGEST_SIZE];
	unsigned int okm_block_len = 0;
	int i;
	for (i = 0; i < blocks_needed; i++) {
		unsigned int output_block_len = okm_block_len + info_len + 1;
		unsigned char* output_block = malloc(output_block_len);
		if (!output_block) {
			*out_len = 0;
			break;
		}
		if (okm_block_len > 0) {
			memcpy(output_block, okm_block, okm_block_len);
		}
		if (info_len) memcpy(output_block + okm_block_len, info, info_len);
		output_block[okm_block_len + info_len] = (uint8_t)(i+1);

		crypto_hmac(md, prk, prk_len, output_block, output_block_len, okm_block, &okm_block_len);
		if (okm_block_len != md_size) {
			*out_len = 0;
			free(output_block);
			break;
		}
		if (okm_len < *out_len) {
			memcpy(out + okm_len, okm_block, (okm_len + okm_block_len > *out_len) ? *out_len - okm_len : okm_block_len);
		}
		okm_len += okm_block_len;
		free(output_block);
	}
	volatile unsigned char *wipe = okm_block;
	for (size_t index = 0; index < sizeof(okm_block); index++) wipe[index] = 0;
}

static void hkdf_md(MD_ALGO_TYPE_T md, unsigned char* salt, unsigned int salt_len, unsigned char* info, unsigned int info_len, unsigned char* initial_key_material, unsigned int initial_key_material_size, unsigned char* out, unsigned int *out_len)
{
	if (!md || !initial_key_material || !out || !out_len || !*out_len) return;

	unsigned char prk[MD_MAX_DIGEST_SIZE];
	unsigned int prk_len = MD_ALGO_DIGEST_SIZE(md);

	hkdf_md_extract(md, salt, salt_len, initial_key_material, initial_key_material_size, prk, &prk_len);
	if (prk_len == (unsigned int)MD_ALGO_DIGEST_SIZE(md)) {
		hkdf_md_expand(md, prk, prk_len, info, info_len, out, out_len);
	} else {
		*out_len = 0;
	}
	volatile unsigned char *wipe = prk;
	for (size_t index = 0; index < sizeof(prk); index++) wipe[index] = 0;
}
/* }}} */
int crypto_hkdf_sha512(const uint8_t *key, size_t key_len, const uint8_t *salt, size_t salt_len,
	const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len)
{
	if (!key || !key_len || (salt_len && !salt) || (info_len && !info) || !out ||
		!out_len || out_len > 255 * 64 || key_len > INT_MAX || salt_len > INT_MAX ||
		info_len > UINT_MAX - MD_MAX_DIGEST_SIZE - 1) return -1;
	unsigned int length = (unsigned int)out_len;
	hkdf_md(MD_ALGO_SHA512, (unsigned char *)salt, (unsigned int)salt_len,
		(unsigned char *)info, (unsigned int)info_len, (unsigned char *)key,
		(unsigned int)key_len, out, &length);
	return length == out_len ? 0 : -1;
}

/* {{{ chacha20 poly1305 encryption/decryption */
#if defined(HAVE_OPENSSL) && defined(LIBRESSL_VERSION_NUMBER) && (LIBRESSL_VERSION_NUMBER < 0x2030200fL)
/* {{{ From: OpenBSD's e_chacha20poly1305.c */
/*
 * Copyright (c) 2015 Reyk Floter <reyk@openbsd.org>
 * Copyright (c) 2014, Google Inc.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
 * OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
 * CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
static void
poly1305_update_with_length(poly1305_state *poly1305,
    const unsigned char *data, size_t data_len)
{
	size_t j = data_len;
	unsigned char length_bytes[8];
	unsigned i;

	for (i = 0; i < sizeof(length_bytes); i++) {
		length_bytes[i] = j;
		j >>= 8;
	}

	if (data != NULL)
		CRYPTO_poly1305_update(poly1305, data, data_len);
	CRYPTO_poly1305_update(poly1305, length_bytes, sizeof(length_bytes));
}

static void
poly1305_update_with_pad16(poly1305_state *poly1305,
    const unsigned char *data, size_t data_len)
{
	static const unsigned char zero_pad16[16];
	size_t pad_len;

	CRYPTO_poly1305_update(poly1305, data, data_len);

	/* pad16() is defined in RFC 7539 2.8.1. */
	if ((pad_len = data_len % 16) == 0)
		return;

	CRYPTO_poly1305_update(poly1305, zero_pad16, 16 - pad_len);
}
/* }}} */
#endif

int crypto_chacha20_poly1305_encrypt_96(const uint8_t key[32], const uint8_t nonce[12],
	const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t in_len,
	uint8_t *out, size_t out_capacity, size_t *out_len)
{
	if (out_len) *out_len = 0;
	if (!key || !nonce || !out || !out_len || (ad_len && !ad) || (in_len && !in) ||
		in_len > SIZE_MAX - 16 || out_capacity < in_len + 16) return -1;
#if defined(HAVE_OPENSSL)
#if defined(LIBRESSL_VERSION_NUMBER) && (LIBRESSL_VERSION_NUMBER < 0x3060000fL)
#if (LIBRESSL_VERSION_NUMBER >= 0x2040000fL)
	const EVP_AEAD *aead = EVP_aead_chacha20_poly1305();
#if (LIBRESSL_VERSION_NUMBER >= 0x3050000fL)
	EVP_AEAD_CTX *ctx = EVP_AEAD_CTX_new();
	if (!ctx) return -1;
#else
	EVP_AEAD_CTX storage;
	EVP_AEAD_CTX *ctx = &storage;
#endif
	int result = -1;
	if (EVP_AEAD_CTX_init(ctx, aead, key, EVP_AEAD_key_length(aead), EVP_AEAD_DEFAULT_TAG_LENGTH, NULL)) {
		result = EVP_AEAD_CTX_seal(ctx, out, out_len, out_capacity, nonce, 12, in, in_len, ad, ad_len) ? 0 : -1;
		EVP_AEAD_CTX_cleanup(ctx);
	}
#if (LIBRESSL_VERSION_NUMBER >= 0x3050000fL)
	EVP_AEAD_CTX_free(ctx);
#endif
	return result;
#else
	unsigned char poly1305_key[32];
	poly1305_state poly1305;
	uint64_t ctr = (uint64_t)(nonce[0] | nonce[1] << 8 | nonce[2] << 16 | nonce[3] << 24) << 32;
	const unsigned char* iv = nonce + 4;

	memset(poly1305_key, 0, sizeof(poly1305_key));
	CRYPTO_chacha_20(poly1305_key, poly1305_key, sizeof(poly1305_key), key, iv, ctr);

	CRYPTO_poly1305_init(&poly1305, poly1305_key);
	poly1305_update_with_pad16(&poly1305, ad, ad_len);
	if (in_len) CRYPTO_chacha_20(out, in, in_len, key, iv, ctr + 1);
	poly1305_update_with_pad16(&poly1305, out, in_len);
	poly1305_update_with_length(&poly1305, NULL, ad_len);
	poly1305_update_with_length(&poly1305, NULL, in_len);

	CRYPTO_poly1305_finish(&poly1305, out + in_len);

	*out_len = in_len + 16;
	return 0;
#endif
#elif defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x10100000L)
	if (ad_len > INT_MAX || in_len > INT_MAX - 16) return -1;
	EVP_CIPHER_CTX *cipher = EVP_CIPHER_CTX_new();
	int ad_size = 0, size = 0, final = 0;
	int result = -1;
	if (cipher && EVP_EncryptInit_ex(cipher, EVP_chacha20_poly1305(), NULL, key, nonce) > 0 &&
		(!ad_len || EVP_EncryptUpdate(cipher, NULL, &ad_size, ad, (int)ad_len) > 0) &&
		(!in_len || EVP_EncryptUpdate(cipher, out, &size, in, (int)in_len) > 0) &&
		EVP_EncryptFinal_ex(cipher, out + size, &final) > 0 &&
		EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_AEAD_GET_TAG, 16, out + size + final) > 0) {
		*out_len = (size_t)(size + final) + 16;
		result = 0;
	}
	EVP_CIPHER_CTX_free(cipher);
	return result;
#else
#error Please use a newer version of OpenSSL (>= 1.1.0)
#endif
#elif defined(HAVE_GCRYPT)
#if defined(GCRYPT_VERSION_NUMBER) && (GCRYPT_VERSION_NUMBER >= 0x010700)
	gcry_cipher_hd_t hd;
	if (gcry_cipher_open(&hd, GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_POLY1305, 0)) {
		debug_info("gcry_cipher_open() failed");
		return -1;
	}
	int result = -1;
	if (!gcry_cipher_setkey(hd, key, 32) && !gcry_cipher_setiv(hd, nonce, 12) &&
		(!ad_len || !gcry_cipher_authenticate(hd, ad, ad_len)) &&
		!gcry_cipher_encrypt(hd, out, in_len, in, in_len) &&
		!gcry_cipher_gettag(hd, out + in_len, 16)) {
		*out_len = in_len + 16;
		result = 0;
	}
	gcry_cipher_close(hd);
	return result;
#else
#error Please use a newer version of libgcrypt (>= 1.7.0)
#endif
#elif defined (HAVE_MBEDTLS)
	mbedtls_chachapoly_context ctx;
	mbedtls_chachapoly_init(&ctx);
	int result = mbedtls_chachapoly_setkey(&ctx, key) ||
		mbedtls_chachapoly_encrypt_and_tag(&ctx, in_len, nonce, ad, ad_len, in, out, out + in_len) ? -1 : 0;
	if (!result) *out_len = in_len + 16;
	mbedtls_chachapoly_free(&ctx);
	return result;
#else
#error chacha20_poly1305_encrypt_96 is not implemented
#endif
}

int crypto_chacha20_poly1305_encrypt_64(const uint8_t key[32], const uint8_t nonce[8],
	const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t in_len,
	uint8_t *out, size_t out_capacity, size_t *out_len)
{
	if (!nonce) {
		if (out_len) *out_len = 0;
		return -1;
	}
	uint8_t full_nonce[12] = {0};
	memcpy(full_nonce + 4, nonce, 8);
	return crypto_chacha20_poly1305_encrypt_96(key, full_nonce, ad, ad_len, in, in_len,
		out, out_capacity, out_len);
}

int crypto_chacha20_poly1305_decrypt_96(const uint8_t key[32], const uint8_t nonce[12],
	const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t in_len,
	uint8_t *out, size_t out_capacity, size_t *out_len)
{
	if (out_len) *out_len = 0;
	if (!key || !nonce || !in || !out || !out_len || (ad_len && !ad) ||
		in_len < 16 || out_capacity < in_len - 16) return -1;
	int result = -1;
#if defined(HAVE_OPENSSL)
#if defined(LIBRESSL_VERSION_NUMBER) && (LIBRESSL_VERSION_NUMBER < 0x3060000fL)
#if (LIBRESSL_VERSION_NUMBER >= 0x2040000fL)
	const EVP_AEAD *aead = EVP_aead_chacha20_poly1305();
#if (LIBRESSL_VERSION_NUMBER >= 0x3050000fL)
	EVP_AEAD_CTX *ctx = EVP_AEAD_CTX_new();
	if (!ctx) return -1;
#else
	EVP_AEAD_CTX storage;
	EVP_AEAD_CTX *ctx = &storage;
#endif
	if (EVP_AEAD_CTX_init(ctx, aead, key, EVP_AEAD_key_length(aead), EVP_AEAD_DEFAULT_TAG_LENGTH, NULL)) {
		result = EVP_AEAD_CTX_open(ctx, out, out_len, out_capacity, nonce, 12, in, in_len, ad, ad_len) ? 0 : -1;
		EVP_AEAD_CTX_cleanup(ctx);
	}
#if (LIBRESSL_VERSION_NUMBER >= 0x3050000fL)
	EVP_AEAD_CTX_free(ctx);
#endif
#else
	unsigned char mac[16];
	unsigned char poly1305_key[32];
	poly1305_state poly1305;
	size_t plaintext_len = in_len - 16;
	uint64_t ctr = (uint64_t)(nonce[0] | nonce[1] << 8 | nonce[2] << 16 | nonce[3] << 24) << 32;
	const unsigned char *iv = nonce + 4;

	memset(poly1305_key, 0, sizeof(poly1305_key));
	CRYPTO_chacha_20(poly1305_key, poly1305_key, sizeof(poly1305_key), key, iv, ctr);

	CRYPTO_poly1305_init(&poly1305, poly1305_key);
	poly1305_update_with_pad16(&poly1305, ad, ad_len);
	poly1305_update_with_pad16(&poly1305, in, plaintext_len);
	poly1305_update_with_length(&poly1305, NULL, ad_len);
	poly1305_update_with_length(&poly1305, NULL, plaintext_len);

	CRYPTO_poly1305_finish(&poly1305, mac);

	unsigned char difference = 0;
	for (size_t index = 0; index < sizeof(mac); index++) difference |= mac[index] ^ in[plaintext_len + index];
	if (!difference) {
		if (plaintext_len) CRYPTO_chacha_20(out, in, plaintext_len, key, iv, ctr + 1);
		*out_len = plaintext_len;
		result = 0;
	}
#endif
#elif defined(OPENSSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER >= 0x10100000L)
	if (ad_len > INT_MAX || in_len > INT_MAX) return -1;
	EVP_CIPHER_CTX *cipher = EVP_CIPHER_CTX_new();
	int ad_size = 0, size = 0, final = 0;
	if (cipher && EVP_DecryptInit_ex(cipher, EVP_chacha20_poly1305(), NULL, key, nonce) > 0 &&
		(!ad_len || EVP_DecryptUpdate(cipher, NULL, &ad_size, ad, (int)ad_len) > 0) &&
		(in_len == 16 || EVP_DecryptUpdate(cipher, out, &size, in, (int)in_len - 16) > 0) &&
		EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_AEAD_SET_TAG, 16, (void *)(in + in_len - 16)) > 0 &&
		EVP_DecryptFinal_ex(cipher, out + size, &final) > 0) {
		*out_len = (size_t)(size + final);
		result = 0;
	}
	EVP_CIPHER_CTX_free(cipher);
#else
#error Please use a newer version of OpenSSL (>= 1.1.0)
#endif
#elif defined(HAVE_GCRYPT)
#if defined(GCRYPT_VERSION_NUMBER) && (GCRYPT_VERSION_NUMBER >= 0x010700)
	gcry_cipher_hd_t hd;
	if (gcry_cipher_open(&hd, GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_POLY1305, 0)) {
		debug_info("gcry_cipher_open() failed");
		return -1;
	}
	size_t plaintext_len = in_len - 16;
	if (!gcry_cipher_setkey(hd, key, 32) && !gcry_cipher_setiv(hd, nonce, 12) &&
		(!ad_len || !gcry_cipher_authenticate(hd, ad, ad_len)) &&
		!gcry_cipher_decrypt(hd, out, plaintext_len, in, plaintext_len) &&
		!gcry_cipher_checktag(hd, in + plaintext_len, 16)) {
		*out_len = plaintext_len;
		result = 0;
	}
	gcry_cipher_close(hd);
#else
#error Please use a newer version of libgcrypt (>= 1.7.0)
#endif
#elif defined(HAVE_MBEDTLS)
	mbedtls_chachapoly_context ctx;
	mbedtls_chachapoly_init(&ctx);
	size_t plaintext_len = in_len - 16;
	if (!mbedtls_chachapoly_setkey(&ctx, key) &&
		!mbedtls_chachapoly_auth_decrypt(&ctx, plaintext_len, nonce, ad, ad_len,
		in + plaintext_len, in, out)) {
		*out_len = plaintext_len;
		result = 0;
	}
	mbedtls_chachapoly_free(&ctx);
#else
#error chacha20_poly1305_decrypt_96 is not implemented
#endif
	if (result) {
		volatile uint8_t *cursor = out;
		for (size_t index = 0; index < in_len - 16; index++) cursor[index] = 0;
	}
	return result;
}

int crypto_chacha20_poly1305_decrypt_64(const uint8_t key[32], const uint8_t nonce[8],
	const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t in_len,
	uint8_t *out, size_t out_capacity, size_t *out_len)
{
	if (!nonce) {
		if (out_len) *out_len = 0;
		return -1;
	}
	uint8_t full_nonce[12] = {0};
	memcpy(full_nonce + 4, nonce, 8);
	return crypto_chacha20_poly1305_decrypt_96(key, full_nonce, ad, ad_len, in, in_len,
		out, out_capacity, out_len);
}
/* }}} */
