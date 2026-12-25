/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Runetale Inc.
 *
 * The hybrid handshake against vectors from a separate implementation
 * (tests/vectors/gen/hybrid_vectors.py). Like test_noise_vectors.c, this
 * compiles src/noise/wg_noise.c itself with WG_NOISE_FIXED_INPUTS. ML-KEM
 * here only knows the vector's inputs and outputs, so the test needs no
 * ML-KEM, and fails if the handshake passes it anything else.
 */

#include "../src/crypto/wg_crypto.h"
#include "../src/noise/wg_noise.h"
#include "test_mlkem768.h"
#include "vectors/wg_hybrid_vectors.h"

#include <assert.h>
#include <sodium.h>
#include <stdio.h>
#include <string.h>

static const wg_hybrid_vector_t *vec;
static int ephemerals_used;

wg_error_t wg_noise_fixed_ephemeral(uint8_t private_key[WG_KEY_LEN]);
void wg_noise_fixed_timestamp(uint8_t out[WG_TIMESTAMP_LEN]);
void wg_noise_fixed_random(void *out, size_t len);

wg_error_t wg_noise_fixed_ephemeral(uint8_t private_key[WG_KEY_LEN])
{
    memcpy(private_key,
           ephemerals_used++ == 0 ? vec->initiator_ephemeral_private
                                  : vec->responder_ephemeral_private,
           WG_KEY_LEN);
    return WG_OK;
}

void wg_noise_fixed_timestamp(uint8_t out[WG_TIMESTAMP_LEN])
{
    memcpy(out, vec->timestamp, WG_TIMESTAMP_LEN);
}

/* The two seeds have different lengths, which says which is wanted. */
void wg_noise_fixed_random(void *out, size_t len)
{
    if (len == sizeof(vec->kem_key_seed)) {
        memcpy(out, vec->kem_key_seed, len);
    } else {
        assert(len == sizeof(vec->kem_encaps_seed));
        memcpy(out, vec->kem_encaps_seed, len);
    }
}

static int recorded_public_key(void *ctx, uint8_t pk[WG_MLKEM768_PUBLIC_KEY_LEN],
                               const uint8_t seed[WG_MLKEM768_KEY_SEED_LEN])
{
    (void)ctx;
    assert(memcmp(seed, vec->kem_key_seed, WG_MLKEM768_KEY_SEED_LEN) == 0);
    memcpy(pk, vec->kem_public, WG_MLKEM768_PUBLIC_KEY_LEN);
    return 0;
}

static int recorded_encapsulate(void *ctx, uint8_t ct[WG_MLKEM768_CIPHERTEXT_LEN],
                                uint8_t shared[WG_MLKEM768_SHARED_LEN],
                                const uint8_t pk[WG_MLKEM768_PUBLIC_KEY_LEN],
                                const uint8_t seed[WG_MLKEM768_ENCAPS_SEED_LEN])
{
    (void)ctx;
    assert(memcmp(pk, vec->kem_public, WG_MLKEM768_PUBLIC_KEY_LEN) == 0);
    assert(memcmp(seed, vec->kem_encaps_seed, WG_MLKEM768_ENCAPS_SEED_LEN) == 0);
    memcpy(ct, vec->kem_ciphertext, WG_MLKEM768_CIPHERTEXT_LEN);
    memcpy(shared, vec->kem_shared, WG_MLKEM768_SHARED_LEN);
    return 0;
}

static int recorded_decapsulate(void *ctx, uint8_t shared[WG_MLKEM768_SHARED_LEN],
                                const uint8_t ct[WG_MLKEM768_CIPHERTEXT_LEN],
                                const uint8_t seed[WG_MLKEM768_KEY_SEED_LEN])
{
    (void)ctx;
    assert(memcmp(ct, vec->kem_ciphertext, WG_MLKEM768_CIPHERTEXT_LEN) == 0);
    assert(memcmp(seed, vec->kem_key_seed, WG_MLKEM768_KEY_SEED_LEN) == 0);
    memcpy(shared, vec->kem_shared, WG_MLKEM768_SHARED_LEN);
    return 0;
}

static const wg_mlkem768_ops_t recorded_mlkem = {
    .public_key = recorded_public_key,
    .encapsulate = recorded_encapsulate,
    .decapsulate = recorded_decapsulate,
};

#define EXPECT(what, got, want) expect_equal(what, got, want, sizeof(want))

static void expect_equal(const char *what, const void *got, const void *want, size_t len)
{
    if (memcmp(got, want, len) == 0)
        return;
    fprintf(stderr, "FAIL: %s: %s differs\n", vec->name, what);
    assert(0);
}

static void run_vector(void)
{
    wg_noise_static_identity_t si_i, si_r;
    wg_noise_handshake_t hs_i, hs_r;
    ephemerals_used = 0;

    wg_noise_static_identity_init(&si_i);
    wg_noise_static_identity_init(&si_r);
    si_i.mlkem = si_r.mlkem = recorded_mlkem;
    si_i.has_mlkem = si_r.has_mlkem = true;
    wg_noise_static_identity_set_private_key(&si_i, vec->initiator_static_private);
    wg_noise_static_identity_set_private_key(&si_r, vec->responder_static_private);
    wg_noise_handshake_init(&hs_i, &si_i, si_r.static_public, vec->preshared_key);
    wg_noise_handshake_init(&hs_r, &si_r, si_i.static_public, vec->preshared_key);

    wg_message_hybrid_initiation_t init;
    hs_i.local_index = vec->initiator_index;
    assert(wg_noise_handshake_create_hybrid_initiation(&init, &hs_i) == WG_OK);
    static_assert(sizeof(init) - sizeof(init.macs) == sizeof(vec->initiation), "");
    EXPECT("initiation", &init, vec->initiation);
    EXPECT("initiator hash after initiation", hs_i.pending.hash, vec->initiation_hash);
    EXPECT("initiator chaining key after initiation", hs_i.pending.chaining_key,
           vec->initiation_chaining_key);

    wg_initiation_half_t half;
    assert(wg_noise_consume_hybrid_initiation_decrypt_static(&si_r, &init, &half) ==
           WG_OK);
    assert(half.hybrid && half.sender_index == vec->initiator_index);
    expect_equal("initiator static", half.decrypted_static, si_i.static_public,
                 WG_KEY_LEN);
    EXPECT("ML-KEM key", half.remote_kem_public, vec->kem_public);
    assert(wg_noise_consume_hybrid_initiation_commit(&hs_r, &init, &half) == WG_OK);
    EXPECT("responder hash after initiation", hs_r.pending.hash, vec->initiation_hash);
    EXPECT("timestamp", hs_r.latest_timestamp, vec->timestamp);

    wg_message_hybrid_response_t resp;
    hs_r.local_index = vec->responder_index;
    assert(wg_noise_handshake_create_hybrid_response(&resp, &hs_r,
                                                     half.remote_kem_public) == WG_OK);
    static_assert(sizeof(resp) - sizeof(resp.macs) == sizeof(vec->response), "");
    EXPECT("response", &resp, vec->response);
    EXPECT("responder hash after response", hs_r.pending.hash, vec->response_hash);

    assert(wg_noise_handshake_consume_hybrid_response(&hs_i, &resp) == WG_OK);
    assert(hs_i.pending.remote_index == vec->responder_index);
    EXPECT("initiator hash after response", hs_i.pending.hash, vec->response_hash);
    EXPECT("initiator chaining key after response", hs_i.pending.chaining_key,
           vec->response_chaining_key);
    EXPECT("responder chaining key after response", hs_r.pending.chaining_key,
           vec->response_chaining_key);

    wg_noise_keypair_t kp;
    memset(&kp, 0, sizeof(kp));
    wg_noise_keypair_derive(&kp, hs_i.pending.chaining_key, true);
    EXPECT("sending key", kp.sending_key, vec->initiator_send_key);
    EXPECT("receiving key", kp.receiving_key, vec->initiator_recv_key);

    /* And the ML-KEM the other tests use, against the recorded one. */
    if (TEST_MLKEM768_IS_REAL) {
        uint8_t pk[WG_MLKEM768_PUBLIC_KEY_LEN], ct[WG_MLKEM768_CIPHERTEXT_LEN];
        uint8_t shared[WG_MLKEM768_SHARED_LEN];
        assert(test_mlkem768.public_key(NULL, pk, vec->kem_key_seed) == 0);
        EXPECT("real ML-KEM key", pk, vec->kem_public);
        assert(test_mlkem768.encapsulate(NULL, ct, shared, pk, vec->kem_encaps_seed) ==
               0);
        EXPECT("real ciphertext", ct, vec->kem_ciphertext);
        EXPECT("real shared secret", shared, vec->kem_shared);
        memset(shared, 0, sizeof(shared));
        assert(test_mlkem768.decapsulate(NULL, shared, ct, vec->kem_key_seed) == 0);
        EXPECT("real decapsulated secret", shared, vec->kem_shared);
    }

    pthread_rwlock_destroy(&hs_i.lock);
    pthread_rwlock_destroy(&hs_r.lock);
    pthread_rwlock_destroy(&si_i.lock);
    pthread_rwlock_destroy(&si_r.lock);
    printf("  PASS: %s\n", vec->name);
}

int main(void)
{
    assert(sodium_init() >= 0);
    wg_noise_module_init();
    printf("test_hybrid_vectors (libsodium ML-KEM: %s):\n",
           TEST_MLKEM768_IS_REAL ? "checked" : "not in this libsodium");
    for (size_t i = 0; i < sizeof(wg_hybrid_vectors) / sizeof(wg_hybrid_vectors[0]);
         i++) {
        vec = &wg_hybrid_vectors[i];
        run_vector();
    }
    return 0;
}
