/*
 * crypto-common.h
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

#ifndef __CRYPTO_COMMON_H
#define __CRYPTO_COMMON_H

#include <stddef.h>
#include <stdint.h>

int crypto_hkdf_sha512(const uint8_t *key, size_t key_len, const uint8_t *salt, size_t salt_len,
	const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len);

int crypto_chacha20_poly1305_encrypt_96(const uint8_t key[32], const uint8_t nonce[12],
	const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t in_len,
	uint8_t *out, size_t out_capacity, size_t *out_len);
int crypto_chacha20_poly1305_decrypt_96(const uint8_t key[32], const uint8_t nonce[12],
	const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t in_len,
	uint8_t *out, size_t out_capacity, size_t *out_len);
int crypto_chacha20_poly1305_encrypt_64(const uint8_t key[32], const uint8_t nonce[8],
	const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t in_len,
	uint8_t *out, size_t out_capacity, size_t *out_len);
int crypto_chacha20_poly1305_decrypt_64(const uint8_t key[32], const uint8_t nonce[8],
	const uint8_t *ad, size_t ad_len, const uint8_t *in, size_t in_len,
	uint8_t *out, size_t out_capacity, size_t *out_len);

#endif
