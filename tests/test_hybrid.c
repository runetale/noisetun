/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Runetale Inc.
 *
 * The hybrid handshake messages and the sessions they make: what is
 * accepted, what is refused, and that a refusal changes nothing.
 */

#include "../src/noise/wg_noise.h"
#include "../src/session/wg_session.h"
#include "test_mlkem768.h"

#include "platform/wg_platform.h"
#include <assert.h>
#include <sodium.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#define PASS(name) printf("  PASS: %s\n", name)

typedef struct {
    wg_noise_static_identity_t si_i, si_r;
    wg_noise_handshake_t hs_i, hs_r;
} pair_t;

static void setup(pair_t *p)
{
    uint8_t sk[WG_KEY_LEN];
    wg_noise_static_identity_init(&p->si_i);
    wg_noise_static_identity_init(&p->si_r);
    p->si_i.mlkem = p->si_r.mlkem = test_mlkem768;
    p->si_i.has_mlkem = p->si_r.has_mlkem = true;
    assert(wg_x25519_generate_private(sk) == WG_OK);
    wg_noise_static_identity_set_private_key(&p->si_i, sk);
    assert(wg_x25519_generate_private(sk) == WG_OK);
    wg_noise_static_identity_set_private_key(&p->si_r, sk);
    wg_noise_handshake_init(&p->hs_i, &p->si_i, p->si_r.static_public, NULL);
    wg_noise_handshake_init(&p->hs_r, &p->si_r, p->si_i.static_public, NULL);
}

static void teardown(pair_t *p)
{
    pthread_rwlock_destroy(&p->hs_i.lock);
    pthread_rwlock_destroy(&p->hs_r.lock);
    pthread_rwlock_destroy(&p->si_i.lock);
    pthread_rwlock_destroy(&p->si_r.lock);
}

static wg_error_t consume_hybrid(pair_t *p, const wg_message_hybrid_initiation_t *msg,
                                 wg_initiation_half_t *half)
{
    wg_error_t err =
        wg_noise_consume_hybrid_initiation_decrypt_static(&p->si_r, msg, half);
    if (err != WG_OK)
        return err;
    return wg_noise_consume_hybrid_initiation_commit(&p->hs_r, msg, half);
}

static void test_no_mlkem(void)
{
    pair_t p;
    setup(&p);
    wg_message_hybrid_initiation_t init;
    wg_initiation_half_t half;

    p.si_i.has_mlkem = false;
    assert(wg_noise_handshake_create_hybrid_initiation(&init, &p.hs_i) == WG_ERR_KEM);
    p.si_i.has_mlkem = true;
    assert(wg_noise_handshake_create_hybrid_initiation(&init, &p.hs_i) == WG_OK);
    p.si_r.has_mlkem = false;
    assert(consume_hybrid(&p, &init, &half) == WG_ERR_KEM);
    assert(p.hs_r.pending.state == WG_HANDSHAKE_ZEROED);
    teardown(&p);
    PASS("no ML-KEM, no hybrid handshake");
}

/* Flip one bit in every byte that the handshake authenticates. (The MACs
 * are checked elsewhere; sender indices are not authenticated, only used.) */
static void test_tampering(void)
{
    pair_t p;
    setup(&p);
    wg_message_hybrid_initiation_t init, bad_init;
    wg_message_hybrid_response_t resp, bad_resp;
    wg_initiation_half_t half;

    assert(wg_noise_handshake_create_hybrid_initiation(&init, &p.hs_i) == WG_OK);
    for (size_t i = offsetof(wg_message_hybrid_initiation_t, unencrypted_ephemeral);
         i < offsetof(wg_message_hybrid_initiation_t, macs); i++) {
        bad_init = init;
        ((uint8_t *)&bad_init)[i] ^= 1;
        assert(consume_hybrid(&p, &bad_init, &half) != WG_OK);
        assert(p.hs_r.pending.state == WG_HANDSHAKE_ZEROED);
    }
    assert(consume_hybrid(&p, &init, &half) == WG_OK);
    wg_initiation_half_t replay;
    assert(consume_hybrid(&p, &init, &replay) == WG_ERR_TIMESTAMP);

    assert(wg_noise_handshake_create_hybrid_response(&resp, &p.hs_r,
                                                     half.remote_kem_public) == WG_OK);
    for (size_t i = offsetof(wg_message_hybrid_response_t, unencrypted_ephemeral);
         i < offsetof(wg_message_hybrid_response_t, macs); i++) {
        bad_resp = resp;
        ((uint8_t *)&bad_resp)[i] ^= 1;
        assert(wg_noise_handshake_consume_hybrid_response(&p.hs_i, &bad_resp) != WG_OK);
        assert(p.hs_i.pending.state == WG_HANDSHAKE_CREATED_INITIATION);
    }
    assert(wg_noise_handshake_consume_hybrid_response(&p.hs_i, &resp) == WG_OK);
    assert(memcmp(p.hs_i.pending.chaining_key, p.hs_r.pending.chaining_key,
                  WG_NOISE_HASH_LEN) == 0);
    teardown(&p);
    PASS("a changed byte anywhere is refused, and the real message still works");
}

/* The ML-KEM secret goes into the keys: with everything else equal, a
 * different one gives no handshake. */
static int wrong_decapsulate(void *ctx, uint8_t shared[WG_MLKEM768_SHARED_LEN],
                             const uint8_t ct[WG_MLKEM768_CIPHERTEXT_LEN],
                             const uint8_t seed[WG_MLKEM768_KEY_SEED_LEN])
{
    int rc = test_mlkem768.decapsulate(ctx, shared, ct, seed);
    shared[0] ^= 1;
    return rc;
}

static int failing_decapsulate(void *ctx, uint8_t shared[WG_MLKEM768_SHARED_LEN],
                               const uint8_t ct[WG_MLKEM768_CIPHERTEXT_LEN],
                               const uint8_t seed[WG_MLKEM768_KEY_SEED_LEN])
{
    (void)ctx, (void)shared, (void)ct, (void)seed;
    return -1;
}

static void test_kem_secret_matters(void)
{
    pair_t p;
    setup(&p);
    wg_message_hybrid_initiation_t init;
    wg_message_hybrid_response_t resp;
    wg_initiation_half_t half;
    assert(wg_noise_handshake_create_hybrid_initiation(&init, &p.hs_i) == WG_OK);
    assert(consume_hybrid(&p, &init, &half) == WG_OK);

    /* An encapsulation key that fails the modulus check. */
    uint8_t bad_key[WG_MLKEM768_PUBLIC_KEY_LEN];
    memset(bad_key, 0xff, sizeof(bad_key));
    assert(wg_noise_handshake_create_hybrid_response(&resp, &p.hs_r, bad_key) ==
           WG_ERR_KEM);

    assert(wg_noise_handshake_create_hybrid_response(&resp, &p.hs_r,
                                                     half.remote_kem_public) == WG_OK);
    p.si_i.mlkem.decapsulate = wrong_decapsulate;
    assert(wg_noise_handshake_consume_hybrid_response(&p.hs_i, &resp) ==
           WG_ERR_HANDSHAKE_DECRYPT);
    p.si_i.mlkem.decapsulate = failing_decapsulate;
    assert(wg_noise_handshake_consume_hybrid_response(&p.hs_i, &resp) == WG_ERR_KEM);
    p.si_i.mlkem = test_mlkem768;
    assert(wg_noise_handshake_consume_hybrid_response(&p.hs_i, &resp) == WG_OK);
    teardown(&p);
    PASS("the ML-KEM secret goes into the keys");
}

static void test_forms_do_not_mix(void)
{
    pair_t p;
    setup(&p);
    wg_message_initiation_t init;
    wg_message_hybrid_initiation_t hybrid_init;
    wg_message_response_t resp;
    wg_message_hybrid_response_t hybrid_resp;
    wg_initiation_half_t half;
    uint8_t who[WG_KEY_LEN];

    /* A hybrid initiation is not answered with a classical response. */
    assert(wg_noise_handshake_create_hybrid_initiation(&hybrid_init, &p.hs_i) == WG_OK);
    assert(consume_hybrid(&p, &hybrid_init, &half) == WG_OK);
    assert(wg_noise_handshake_create_response(&resp, &p.hs_r) == WG_ERR_HANDSHAKE_STATE);

    /* Nor does one that arrives anyway complete it. */
    memset(&resp, 0, sizeof(resp));
    assert(wg_noise_handshake_consume_response(&p.hs_i, &resp) == WG_ERR_HANDSHAKE_STATE);
    assert(p.hs_i.pending.state == WG_HANDSHAKE_CREATED_INITIATION);
    teardown(&p);

    setup(&p);
    assert(wg_noise_handshake_create_initiation(&init, &p.hs_i) == WG_OK);
    assert(wg_noise_handshake_consume_initiation(&p.hs_r, &init, who) == WG_OK);
    assert(wg_noise_handshake_create_hybrid_response(&hybrid_resp, &p.hs_r,
                                                     half.remote_kem_public) != WG_OK);
    memset(&hybrid_resp, 0, sizeof(hybrid_resp));
    assert(wg_noise_handshake_consume_hybrid_response(&p.hs_i, &hybrid_resp) ==
           WG_ERR_HANDSHAKE_STATE);
    teardown(&p);
    PASS("classical and hybrid messages do not mix");
}

static void test_required_refuses_classical(void)
{
    pair_t p;
    setup(&p);
    wg_message_initiation_t init;
    wg_initiation_half_t half;
    static const uint8_t zero[WG_TIMESTAMP_LEN];

    p.hs_r.mode = WG_HANDSHAKE_MODE_HYBRID_REQUIRED;
    assert(wg_noise_handshake_create_initiation(&init, &p.hs_i) == WG_OK);
    assert(wg_noise_consume_initiation_decrypt_static(&p.si_r, &init, &half) == WG_OK);
    assert(wg_noise_consume_initiation_commit(&p.hs_r, &init, &half) ==
           WG_ERR_HYBRID_REQUIRED);
    assert(p.hs_r.pending.state == WG_HANDSHAKE_ZEROED);
    assert(memcmp(p.hs_r.latest_timestamp, zero, sizeof(zero)) == 0);

    wg_message_hybrid_initiation_t hybrid_init;
    assert(wg_noise_handshake_create_hybrid_initiation(&hybrid_init, &p.hs_i) == WG_OK);
    assert(consume_hybrid(&p, &hybrid_init, &half) == WG_OK);

    /* HYBRID is a preference: it still answers a classical one. */
    teardown(&p);
    setup(&p);
    p.hs_r.mode = WG_HANDSHAKE_MODE_HYBRID;
    assert(wg_noise_handshake_create_initiation(&init, &p.hs_i) == WG_OK);
    assert(wg_noise_consume_initiation_decrypt_static(&p.si_r, &init, &half) == WG_OK);
    assert(wg_noise_consume_initiation_commit(&p.hs_r, &init, &half) == WG_OK);
    teardown(&p);
    PASS("HYBRID_REQUIRED refuses a classical initiation");
}

/* The mode may change after the messages are exchanged and before the keys
 * go in. */
static void test_required_refuses_classical_keys(void)
{
    for (int responder = 0; responder < 2; responder++) {
        pair_t p;
        setup(&p);
        wg_message_initiation_t init;
        wg_message_response_t resp;
        uint8_t who[WG_KEY_LEN];
        wg_index_table_t table;
        wg_noise_keypairs_t kps;
        assert(wg_index_table_init(&table) == WG_OK);
        wg_noise_keypairs_init(&kps);
        wg_noise_handshake_t *hs = responder ? &p.hs_r : &p.hs_i;

        assert(wg_index_table_new_index(&table, &p, &p.hs_i, &p.hs_i.local_index) ==
               WG_OK);
        assert(wg_index_table_new_index(&table, &p, &p.hs_r, &p.hs_r.local_index) ==
               WG_OK);
        uint32_t index = hs->local_index;
        assert(wg_noise_handshake_create_initiation(&init, &p.hs_i) == WG_OK);
        assert(wg_noise_handshake_consume_initiation(&p.hs_r, &init, who) == WG_OK);
        assert(wg_noise_handshake_create_response(&resp, &p.hs_r) == WG_OK);
        assert(wg_noise_handshake_consume_response(&p.hs_i, &resp) == WG_OK);

        hs->mode = WG_HANDSHAKE_MODE_HYBRID_REQUIRED;
        assert(wg_begin_symmetric_session(hs, &kps, &table) == WG_ERR_HYBRID_REQUIRED);
        assert(!atomic_load(&kps.current) && !atomic_load(&kps.next) &&
               !atomic_load(&kps.previous));
        wg_index_entry_t entry;
        assert(!wg_index_table_lookup_copy(&table, index, &entry));

        wg_noise_keypairs_clear(&kps);
        wg_index_table_destroy(&table);
        teardown(&p);
    }
    PASS("HYBRID_REQUIRED keeps no classical keys");
}

/* Nor does a response count that comes after the mode changed. */
static void test_required_refuses_classical_response(void)
{
    pair_t p;
    wg_message_initiation_t init;
    wg_message_response_t resp;
    uint8_t who[WG_KEY_LEN];
    setup(&p);
    assert(wg_noise_handshake_create_initiation(&init, &p.hs_i) == WG_OK);
    assert(wg_noise_handshake_consume_initiation(&p.hs_r, &init, who) == WG_OK);
    assert(wg_noise_handshake_create_response(&resp, &p.hs_r) == WG_OK);
    p.hs_i.mode = WG_HANDSHAKE_MODE_HYBRID_REQUIRED;
    assert(wg_noise_handshake_consume_response(&p.hs_i, &resp) == WG_ERR_HYBRID_REQUIRED);
    assert(p.hs_i.pending.state == WG_HANDSHAKE_CREATED_INITIATION);
    teardown(&p);
    PASS("HYBRID_REQUIRED refuses a classical response");
}

/* Nor is it there for a moment: another thread could send under it. */
typedef struct {
    wg_noise_keypairs_t *kps;
    atomic_bool stop;
    int seen;
} watch_t;

static void *watch_current(void *arg)
{
    watch_t *w = arg;
    while (!atomic_load(&w->stop)) {
        wg_noise_keypair_t *kp = wg_noise_keypairs_get_current(w->kps);
        w->seen += kp != NULL;
        wg_noise_keypair_put(kp);
    }
    return NULL;
}

static void test_refused_keys_are_never_current(void)
{
    pair_t p;
    wg_index_table_t table;
    wg_noise_keypairs_t kps;
    watch_t w = {.kps = &kps};
    pthread_t thread;
    setup(&p);
    assert(wg_index_table_init(&table) == WG_OK);
    wg_noise_keypairs_init(&kps);
    assert(pthread_create(&thread, NULL, watch_current, &w) == 0);
    for (int i = 0; i < 2000; i++) {
        wg_message_initiation_t init;
        wg_message_response_t resp;
        uint8_t who[WG_KEY_LEN];
        p.hs_i.mode = WG_HANDSHAKE_MODE_CLASSICAL;
        assert(wg_index_table_new_index(&table, &p, &p.hs_i, &p.hs_i.local_index) ==
               WG_OK);
        assert(wg_noise_handshake_create_initiation(&init, &p.hs_i) == WG_OK);
        assert(wg_noise_handshake_consume_initiation(&p.hs_r, &init, who) == WG_OK);
        assert(wg_noise_handshake_create_response(&resp, &p.hs_r) == WG_OK);
        assert(wg_noise_handshake_consume_response(&p.hs_i, &resp) == WG_OK);
        p.hs_i.mode = WG_HANDSHAKE_MODE_HYBRID_REQUIRED;
        assert(wg_begin_symmetric_session(&p.hs_i, &kps, &table) ==
               WG_ERR_HYBRID_REQUIRED);
        assert(p.hs_i.pending.state == WG_HANDSHAKE_ZEROED);
    }
    atomic_store(&w.stop, true);
    pthread_join(thread, NULL);
    assert(w.seen == 0);
    wg_noise_keypairs_clear(&kps);
    wg_index_table_destroy(&table);
    teardown(&p);
    PASS("refused keys are never current");
}

/* The caller chose the form before the mode changed. */
static void test_mode_refuses_classical_initiation(void)
{
    for (int mode = WG_HANDSHAKE_MODE_HYBRID; mode <= WG_HANDSHAKE_MODE_HYBRID_REQUIRED;
         mode++) {
        pair_t p;
        wg_message_initiation_t init;
        wg_message_hybrid_initiation_t hybrid_init;
        wg_noise_pending_t before;
        setup(&p);
        p.hs_i.mode = (wg_handshake_mode_t)mode;
        assert(wg_noise_handshake_create_hybrid_initiation(&hybrid_init, &p.hs_i) ==
               WG_OK);
        before = p.hs_i.pending;
        assert(wg_noise_handshake_create_initiation(&init, &p.hs_i) ==
               WG_ERR_HYBRID_REQUIRED);
        assert(memcmp(&before, &p.hs_i.pending, sizeof(before)) == 0);
        teardown(&p);
    }
    PASS("no classical initiation once the mode is hybrid");
}

/* Initiations made back to back, well within the clock's resolution. */
static void test_timestamps_increase(void)
{
    pair_t p;
    setup(&p);
    wg_message_initiation_t init;
    wg_message_hybrid_initiation_t hybrid_init;
    wg_initiation_half_t half;
    uint8_t who[WG_KEY_LEN];
    for (int i = 0; i < 300; i++) {
        assert(wg_noise_handshake_create_initiation(&init, &p.hs_i) == WG_OK);
        assert(wg_noise_handshake_consume_initiation(&p.hs_r, &init, who) == WG_OK);
        assert(wg_noise_handshake_create_hybrid_initiation(&hybrid_init, &p.hs_i) ==
               WG_OK);
        assert(consume_hybrid(&p, &hybrid_init, &half) == WG_OK);
    }
    teardown(&p);
    PASS("every initiation is newer than the one before");
}

/* Nothing secret is left behind once the session exists. */
static void test_seed_is_wiped(void)
{
    pair_t p;
    setup(&p);
    wg_message_hybrid_initiation_t init;
    wg_message_hybrid_response_t resp;
    wg_initiation_half_t half;
    wg_index_table_t table;
    wg_noise_keypairs_t kps;
    assert(wg_index_table_init(&table) == WG_OK);
    wg_noise_keypairs_init(&kps);

    assert(wg_noise_handshake_create_hybrid_initiation(&init, &p.hs_i) == WG_OK);
    assert(!wg_is_zero(p.hs_i.pending.kem_seed, WG_MLKEM768_KEY_SEED_LEN));
    assert(consume_hybrid(&p, &init, &half) == WG_OK);
    assert(wg_noise_handshake_create_hybrid_response(&resp, &p.hs_r,
                                                     half.remote_kem_public) == WG_OK);
    assert(wg_noise_handshake_consume_hybrid_response(&p.hs_i, &resp) == WG_OK);
    assert(wg_begin_symmetric_session(&p.hs_i, &kps, &table) == WG_OK);
    assert(wg_is_zero((const uint8_t *)&p.hs_i.pending, sizeof(p.hs_i.pending)));
    assert(atomic_load(&kps.current)->hybrid);

    wg_noise_keypairs_clear(&kps);
    wg_index_table_destroy(&table);
    teardown(&p);
    PASS("the ML-KEM seed is wiped with the handshake");
}

int main(void)
{
    assert(sodium_init() >= 0);
    wg_noise_module_init();
    printf("test_hybrid (ML-KEM: %s):\n",
           TEST_MLKEM768_IS_REAL ? "libsodium" : "stand-in");
    test_no_mlkem();
    test_tampering();
    test_kem_secret_matters();
    test_forms_do_not_mix();
    test_required_refuses_classical();
    test_required_refuses_classical_keys();
    test_required_refuses_classical_response();
    test_refused_keys_are_never_current();
    test_mode_refuses_classical_initiation();
    test_timestamps_increase();
    test_seed_is_wiped();
    return 0;
}
