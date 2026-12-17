/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Runetale Inc.
 *
 * wg_mlkem768_ops_t for the tests: libsodium's ML-KEM-768 where it has one
 * (1.0.22 and later). Elsewhere a stand-in with the same sizes, in which
 * both sides get the same secret. The stand-in hides nothing; it only lets
 * the handshake around it be tested.
 */

#ifndef TEST_MLKEM768_H
#define TEST_MLKEM768_H

#include "wg_types.h"

#include <sodium.h>
#include <string.h>

#if defined(crypto_kem_mlkem768_PUBLICKEYBYTES)
#define TEST_MLKEM768_IS_REAL 1

static int test_mlkem_public_key(void *ctx, uint8_t pk[WG_MLKEM768_PUBLIC_KEY_LEN],
                                 const uint8_t seed[WG_MLKEM768_KEY_SEED_LEN])
{
    (void)ctx;
    uint8_t sk[crypto_kem_mlkem768_SECRETKEYBYTES];
    return crypto_kem_mlkem768_seed_keypair(pk, sk, seed);
}

static int test_mlkem_encapsulate(void *ctx, uint8_t ct[WG_MLKEM768_CIPHERTEXT_LEN],
                                  uint8_t shared[WG_MLKEM768_SHARED_LEN],
                                  const uint8_t pk[WG_MLKEM768_PUBLIC_KEY_LEN],
                                  const uint8_t seed[WG_MLKEM768_ENCAPS_SEED_LEN])
{
    (void)ctx;
    return crypto_kem_mlkem768_enc_deterministic(ct, shared, pk, seed);
}

static int test_mlkem_decapsulate(void *ctx, uint8_t shared[WG_MLKEM768_SHARED_LEN],
                                  const uint8_t ct[WG_MLKEM768_CIPHERTEXT_LEN],
                                  const uint8_t seed[WG_MLKEM768_KEY_SEED_LEN])
{
    (void)ctx;
    uint8_t pk[WG_MLKEM768_PUBLIC_KEY_LEN];
    uint8_t sk[crypto_kem_mlkem768_SECRETKEYBYTES];
    if (crypto_kem_mlkem768_seed_keypair(pk, sk, seed) != 0)
        return -1;
    return crypto_kem_mlkem768_dec(shared, ct, sk);
}

#else
#define TEST_MLKEM768_IS_REAL 0

/* shared = BLAKE2b(key seed || message), with both in the open. */
static void test_mlkem_hash(uint8_t shared[WG_MLKEM768_SHARED_LEN],
                            const uint8_t seed[WG_MLKEM768_KEY_SEED_LEN],
                            const uint8_t ct[WG_MLKEM768_CIPHERTEXT_LEN])
{
    crypto_generichash(shared, WG_MLKEM768_SHARED_LEN, ct, WG_MLKEM768_CIPHERTEXT_LEN,
                       seed, WG_MLKEM768_KEY_SEED_LEN);
}

static int test_mlkem_public_key(void *ctx, uint8_t pk[WG_MLKEM768_PUBLIC_KEY_LEN],
                                 const uint8_t seed[WG_MLKEM768_KEY_SEED_LEN])
{
    (void)ctx;
    memset(pk, 0x5a, WG_MLKEM768_PUBLIC_KEY_LEN);
    memcpy(pk, seed, WG_MLKEM768_KEY_SEED_LEN);
    return 0;
}

static int test_mlkem_encapsulate(void *ctx, uint8_t ct[WG_MLKEM768_CIPHERTEXT_LEN],
                                  uint8_t shared[WG_MLKEM768_SHARED_LEN],
                                  const uint8_t pk[WG_MLKEM768_PUBLIC_KEY_LEN],
                                  const uint8_t seed[WG_MLKEM768_ENCAPS_SEED_LEN])
{
    (void)ctx;
    /* Stands for the modulus check: all ones is not a valid key. */
    if (pk[0] == 0xff && sodium_memcmp(pk, pk + 1, WG_MLKEM768_PUBLIC_KEY_LEN - 1) == 0)
        return -1;
    memset(ct, 0xa5, WG_MLKEM768_CIPHERTEXT_LEN);
    memcpy(ct, seed, WG_MLKEM768_ENCAPS_SEED_LEN);
    test_mlkem_hash(shared, pk, ct);
    return 0;
}

static int test_mlkem_decapsulate(void *ctx, uint8_t shared[WG_MLKEM768_SHARED_LEN],
                                  const uint8_t ct[WG_MLKEM768_CIPHERTEXT_LEN],
                                  const uint8_t seed[WG_MLKEM768_KEY_SEED_LEN])
{
    (void)ctx;
    test_mlkem_hash(shared, seed, ct);
    return 0;
}
#endif

static const wg_mlkem768_ops_t test_mlkem768 = {
    .public_key = test_mlkem_public_key,
    .encapsulate = test_mlkem_encapsulate,
    .decapsulate = test_mlkem_decapsulate,
    .ctx = NULL,
};

#endif /* TEST_MLKEM768_H */
