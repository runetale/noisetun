/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * The WireGuard handshake, Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s:
 *
 *   <- s
 *   ...
 *   -> e, es, s, ss, {t}
 *   <- e, ee, se, psk, {}
 *
 * and its post-quantum hybrid form, which is not part of WireGuard,
 * Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s:
 *
 *   -> e, es, e1, s, ss, {t}
 *   <- e, ee, ekem1, se, psk, {}
 *
 * Written against the protocol documents:
 *   - The Noise Protocol Framework, revision 34: section 5.2 (SymmetricState),
 *     section 7 (the IK pattern) and section 9 (psk modifiers).
 *   - WireGuard: Next Generation Kernel Network Tunnel, section 5.4, whose
 *     formulas are quoted beside the code.
 *   - Noise Extension: Hybrid Forward Secrecy, for the e1 and ekem1 tokens.
 *
 * Each message is written out token by token on top of a SymmetricState, the
 * layout BoringTun's handshake.rs uses (see NOTICE).
 */

#include "wg_noise.h"

#include <sodium.h>
#include <string.h>
#include <time.h>

uint8_t wg_noise_handshake_init_hash[WG_NOISE_HASH_LEN];
uint8_t wg_noise_handshake_init_chaining_key[WG_NOISE_HASH_LEN];
static uint8_t hybrid_init_hash[WG_NOISE_HASH_LEN];
static uint8_t hybrid_init_chaining_key[WG_NOISE_HASH_LEN];

/*
 * The handshake's only inputs besides the keys: fresh ephemeral keys, the
 * time and, for ML-KEM, random bytes. tests/test_noise_vectors.c compiles this file with
 * WG_NOISE_FIXED_INPUTS and supplies them, to reproduce recorded
 * handshakes byte for byte. The library is never built that way.
 */
#ifdef WG_NOISE_FIXED_INPUTS
wg_error_t wg_noise_fixed_ephemeral(uint8_t private_key[WG_KEY_LEN]);
void wg_noise_fixed_timestamp(uint8_t out[WG_TIMESTAMP_LEN]);
void wg_noise_fixed_random(void *out, size_t len);
#define new_ephemeral     wg_noise_fixed_ephemeral
#define fill_random       wg_noise_fixed_random
#define current_timestamp wg_noise_fixed_timestamp
#else
#define new_ephemeral     wg_x25519_generate_private
#define fill_random       randombytes_buf
#define current_timestamp wg_tai64n_now
#endif

/* InitializeSymmetric(protocol_name): both names are longer than HASHLEN,
 * so h = ck = HASH(protocol_name). WireGuard then mixes its identifier in
 * as the prologue. */
static void initialize_symmetric(uint8_t ck[WG_NOISE_HASH_LEN],
                                 uint8_t h[WG_NOISE_HASH_LEN], const char *name)
{
    wg_blake2s(ck, WG_NOISE_HASH_LEN, (const uint8_t *)name, strlen(name), NULL, 0);
    memcpy(h, ck, WG_NOISE_HASH_LEN);
    wg_mix_hash(h, (const uint8_t *)WG_NOISE_IDENTIFIER, sizeof(WG_NOISE_IDENTIFIER) - 1);
}

void wg_noise_module_init(void)
{
    initialize_symmetric(wg_noise_handshake_init_chaining_key,
                         wg_noise_handshake_init_hash, WG_NOISE_CONSTRUCTION);
    initialize_symmetric(hybrid_init_chaining_key, hybrid_init_hash,
                         WG_NOISE_HYBRID_CONSTRUCTION);
}

uint64_t wg_mono_ns(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

/* ════════════════════════════════════════
 * SymmetricState (Noise section 5.2)
 *
 * k and n are the CipherState. In WireGuard's handshake n is always 0:
 * every key encrypts one message before the next MixKey replaces it. In
 * the hybrid one the key from es encrypts both e1 and s.
 * ════════════════════════════════════════ */

typedef struct {
    uint8_t ck[WG_NOISE_HASH_LEN];
    uint8_t h[WG_NOISE_HASH_LEN];
    uint8_t k[WG_NOISE_SYMMETRIC_KEY_LEN];
    uint64_t n;
} symmetric_state_t;

/* Start a handshake whose responder has the static key rs: the protocol
 * name and prologue (precomputed), then the pre-message "<- s". */
static void ss_start(symmetric_state_t *ss, bool hybrid, const uint8_t rs[WG_KEY_LEN])
{
    memset(ss, 0, sizeof(*ss));
    memcpy(ss->ck,
           hybrid ? hybrid_init_chaining_key : wg_noise_handshake_init_chaining_key,
           WG_NOISE_HASH_LEN);
    memcpy(ss->h, hybrid ? hybrid_init_hash : wg_noise_handshake_init_hash,
           WG_NOISE_HASH_LEN);
    wg_mix_hash(ss->h, rs, WG_KEY_LEN);
}

/* Continue from the ck and h of an earlier message. */
static void ss_resume(symmetric_state_t *ss, const uint8_t ck[WG_NOISE_HASH_LEN],
                      const uint8_t h[WG_NOISE_HASH_LEN])
{
    memset(ss, 0, sizeof(*ss));
    memcpy(ss->ck, ck, WG_NOISE_HASH_LEN);
    memcpy(ss->h, h, WG_NOISE_HASH_LEN);
}

/* MixKey: ck, k = HKDF(ck, ikm, 2); n = 0 */
static void ss_mix_key(symmetric_state_t *ss, const uint8_t *ikm, size_t ikm_len)
{
    wg_kdf2(ss->ck, ss->k, ss->ck, WG_NOISE_HASH_LEN, ikm, ikm_len);
    ss->n = 0;
}

/*
 * MixKey without deriving k: ck = HKDF(ck, ikm, 1). HKDF's first output
 * does not depend on how many follow, so ck comes out as MixKey's. Used
 * where the next MixKey or MixKeyAndHash replaces k before anything is
 * encrypted with it, which saves one HMAC.
 */
static void ss_mix_chaining_key(symmetric_state_t *ss, const uint8_t *ikm, size_t ikm_len)
{
    wg_kdf1(ss->ck, ss->ck, WG_NOISE_HASH_LEN, ikm, ikm_len);
}

/* MixKey(DH(priv, pub)), or only ck when need_key is false (see
 * ss_mix_chaining_key). Fails on a low-order public key, whose shared
 * secret is all zero. */
static bool ss_mix_dh(symmetric_state_t *ss, const uint8_t priv[WG_KEY_LEN],
                      const uint8_t pub[WG_KEY_LEN], bool need_key)
{
    uint8_t shared[WG_KEY_LEN];
    bool ok = wg_x25519(shared, priv, pub) == WG_OK;
    if (ok && need_key)
        ss_mix_key(ss, shared, sizeof(shared));
    else if (ok)
        ss_mix_chaining_key(ss, shared, sizeof(shared));
    wg_secure_zero(shared, sizeof(shared));
    return ok;
}

/* The ss token with DH(s, rs) computed in advance. All zero means there
 * was no local key, or rs was a low-order point. */
static bool ss_mix_static_static(symmetric_state_t *ss, const uint8_t shared[WG_KEY_LEN])
{
    if (wg_is_zero(shared, WG_KEY_LEN))
        return false;
    ss_mix_key(ss, shared, WG_KEY_LEN);
    return true;
}

/* MixKeyAndHash, for the psk token: ck, t, k = HKDF(ck, psk, 3); MixHash(t).
 * A peer without a preshared key uses 32 zero bytes. */
static void ss_mix_key_and_hash(symmetric_state_t *ss,
                                const uint8_t psk[WG_NOISE_SYMMETRIC_KEY_LEN])
{
    uint8_t t[WG_NOISE_HASH_LEN];
    wg_kdf3(ss->ck, t, ss->k, ss->ck, WG_NOISE_HASH_LEN, psk, WG_NOISE_SYMMETRIC_KEY_LEN);
    ss->n = 0;
    wg_mix_hash(ss->h, t, sizeof(t));
    wg_secure_zero(t, sizeof(t));
}

/* The e token in a psk handshake (Noise section 9.2): MixHash(e), and
 * MixKey(e) as well. In both messages a DH token follows and replaces k,
 * so only ck is mixed. */
static void ss_mix_ephemeral(symmetric_state_t *ss, const uint8_t e[WG_KEY_LEN])
{
    wg_mix_hash(ss->h, e, WG_KEY_LEN);
    ss_mix_chaining_key(ss, e, WG_KEY_LEN);
}

/* EncryptAndHash: c = AEAD(k, n++, plaintext, h); MixHash(c). The output is
 * len + WG_AEAD_TAG_SIZE bytes. */
static wg_error_t ss_encrypt_and_hash(symmetric_state_t *ss, uint8_t *out,
                                      const uint8_t *plaintext, size_t len)
{
    size_t out_len;
    wg_error_t err = wg_aead_encrypt(out, &out_len, plaintext, len, ss->h,
                                     WG_NOISE_HASH_LEN, ss->n++, ss->k);
    if (err == WG_OK)
        wg_mix_hash(ss->h, out, out_len);
    return err;
}

/* DecryptAndHash: the reverse, hashing the ciphertext it was given. */
static wg_error_t ss_decrypt_and_hash(symmetric_state_t *ss, uint8_t *out,
                                      const uint8_t *ciphertext, size_t len)
{
    size_t out_len;
    if (wg_aead_decrypt(out, &out_len, ciphertext, len, ss->h, WG_NOISE_HASH_LEN, ss->n++,
                        ss->k) != WG_OK)
        return WG_ERR_HANDSHAKE_DECRYPT;
    wg_mix_hash(ss->h, ciphertext, len);
    return WG_OK;
}

static void ss_wipe(symmetric_state_t *ss)
{
    wg_secure_zero(ss, sizeof(*ss));
}

/* ════════════════════════════════════════
 * Keys
 * ════════════════════════════════════════ */

void wg_noise_static_identity_init(wg_noise_static_identity_t *si)
{
    memset(si, 0, sizeof(*si));
    pthread_rwlock_init(&si->lock, NULL);
}

void wg_noise_static_identity_set_private_key(wg_noise_static_identity_t *si,
                                              const uint8_t private_key[WG_KEY_LEN])
{
    pthread_rwlock_wrlock(&si->lock);
    memcpy(si->static_private, private_key, WG_KEY_LEN);
    wg_x25519_clamp(si->static_private);
    wg_x25519_public_key(si->static_public, si->static_private);
    si->has_identity = true;
    pthread_rwlock_unlock(&si->lock);
}

/*
 * Copy the device key pair out, so that no handshake step runs with the
 * identity lock held; the lock order elsewhere is identity before
 * handshake. Either output may be NULL. Returns false while there is no
 * private key.
 */
static bool identity_copy(wg_noise_static_identity_t *si, uint8_t pub[WG_KEY_LEN],
                          uint8_t priv[WG_KEY_LEN])
{
    pthread_rwlock_rdlock(&si->lock);
    bool have = si->has_identity;
    if (have && pub)
        memcpy(pub, si->static_public, WG_KEY_LEN);
    if (have && priv)
        memcpy(priv, si->static_private, WG_KEY_LEN);
    pthread_rwlock_unlock(&si->lock);
    return have;
}

void wg_noise_precompute_static_static(wg_noise_handshake_t *hs)
{
    pthread_rwlock_wrlock(&hs->lock);
    bool ok = hs->static_identity->has_identity &&
              wg_x25519(hs->precomputed_static_static,
                        hs->static_identity->static_private, hs->remote_static) == WG_OK;
    if (!ok)
        wg_secure_zero(hs->precomputed_static_static, WG_KEY_LEN);
    pthread_rwlock_unlock(&hs->lock);
}

/* ════════════════════════════════════════
 * Per-peer handshake state
 * ════════════════════════════════════════ */

void wg_noise_handshake_init(wg_noise_handshake_t *hs, wg_noise_static_identity_t *si,
                             const uint8_t peer_public_key[WG_KEY_LEN],
                             const uint8_t *peer_preshared_key)
{
    memset(hs, 0, sizeof(*hs));
    pthread_rwlock_init(&hs->lock, NULL);
    hs->static_identity = si;
    hs->pending.state = WG_HANDSHAKE_ZEROED;
    memcpy(hs->remote_static, peer_public_key, WG_KEY_LEN);
    hs->mode = WG_HANDSHAKE_MODE_CLASSICAL;
    if (peer_preshared_key)
        memcpy(hs->preshared_key, peer_preshared_key, WG_NOISE_SYMMETRIC_KEY_LEN);
    wg_noise_precompute_static_static(hs);
}

/* Drop the state of the handshake in progress. The peer's keys and the
 * last accepted timestamp stay. */
static void forget_handshake(wg_noise_handshake_t *hs)
{
    wg_secure_zero(&hs->pending, sizeof(hs->pending));
}

void wg_noise_handshake_clear_locked(wg_noise_handshake_t *hs)
{
    forget_handshake(hs);
}

void wg_noise_handshake_clear(wg_noise_handshake_t *hs)
{
    pthread_rwlock_wrlock(&hs->lock);
    forget_handshake(hs);
    pthread_rwlock_unlock(&hs->lock);
}

static void save_state(wg_noise_handshake_t *hs, const symmetric_state_t *ss)
{
    memcpy(hs->pending.chaining_key, ss->ck, WG_NOISE_HASH_LEN);
    memcpy(hs->pending.hash, ss->h, WG_NOISE_HASH_LEN);
}

/* ════════════════════════════════════════
 * First message: -> e, es, [e1,] s, ss, {t}
 * ════════════════════════════════════════ */

/*
 * A timestamp later than the last one sent to this peer, which drops an
 * initiation whose timestamp is not. The clock alone does not ensure that:
 * wg_tai64n_now() rounds down to about 17 ms, and a change of handshake
 * mode starts a second handshake without waiting for the rate limit.
 */
static void next_timestamp(wg_noise_handshake_t *hs, uint8_t out[WG_TIMESTAMP_LEN])
{
    current_timestamp(out);
    if (!wg_tai64n_after(out, hs->last_sent_timestamp)) {
        memcpy(out, hs->last_sent_timestamp, WG_TIMESTAMP_LEN);
        for (size_t i = WG_TIMESTAMP_LEN; i-- > 0 && ++out[i] == 0;)
            ;
    }
    memcpy(hs->last_sent_timestamp, out, WG_TIMESTAMP_LEN);
}

/* Where the fields of an initiation are, in either form: e1 is NULL in the
 * classical one. */
typedef struct {
    uint8_t *e;
    uint8_t *e1;
    uint8_t *s;
    uint8_t *t;
} initiation_out_t;

typedef struct {
    uint32_t sender_index;
    const uint8_t *e;
    const uint8_t *e1;
    const uint8_t *s;
    const uint8_t *t;
} initiation_in_t;

static initiation_in_t read_classical_initiation(const wg_message_initiation_t *src)
{
    return (initiation_in_t){
        .sender_index = wg_le32toh(src->sender_index),
        .e = src->unencrypted_ephemeral,
        .e1 = NULL,
        .s = src->encrypted_static,
        .t = src->encrypted_timestamp,
    };
}

static initiation_in_t read_hybrid_initiation(const wg_message_hybrid_initiation_t *src)
{
    return (initiation_in_t){
        .sender_index = wg_le32toh(src->sender_index),
        .e = src->unencrypted_ephemeral,
        .e1 = src->encrypted_kem_public,
        .s = src->encrypted_static,
        .t = src->encrypted_timestamp,
    };
}

/* Write the Noise part of an initiation, and the sender index for its
 * header. */
static wg_error_t create_initiation(const initiation_out_t *dst, uint32_t *sender_index,
                                    wg_noise_handshake_t *hs)
{
    const bool hybrid = dst->e1 != NULL;
    const wg_mlkem768_ops_t *kem = &hs->static_identity->mlkem;
    uint8_t kem_seed[WG_MLKEM768_KEY_SEED_LEN];
    uint8_t kem_pub[WG_MLKEM768_PUBLIC_KEY_LEN];
    symmetric_state_t ss;
    uint8_t s_pub[WG_KEY_LEN];
    uint8_t e_pub[WG_KEY_LEN];
    uint8_t timestamp[WG_TIMESTAMP_LEN];
    wg_error_t err;

    if (!identity_copy(hs->static_identity, s_pub, NULL))
        return WG_ERR_INVALID_KEY;

    /* The ML-KEM key pair, before taking the lock. */
    if (hybrid) {
        if (!hs->static_identity->has_mlkem)
            return WG_ERR_KEM;
        fill_random(kem_seed, sizeof(kem_seed));
        if (kem->public_key(kem->ctx, kem_pub, kem_seed) != 0) {
            wg_secure_zero(kem_seed, sizeof(kem_seed));
            return WG_ERR_KEM;
        }
    }

    pthread_rwlock_wrlock(&hs->lock);

    /* The mode may have changed since the caller chose the form. Nothing is
     * forgotten: what is pending may be the hybrid handshake. */
    if (!hybrid && hs->mode != WG_HANDSHAKE_MODE_CLASSICAL) {
        pthread_rwlock_unlock(&hs->lock);
        return WG_ERR_HYBRID_REQUIRED;
    }

    /* initiator.chaining_key = HASH(CONSTRUCTION)
     * initiator.hash = HASH(HASH(initiator.chaining_key || IDENTIFIER) ||
     *                       responder.static_public) */
    ss_start(&ss, hybrid, hs->remote_static);

    /* e: initiator.ephemeral_private = DH_GENERATE()
     *    msg.unencrypted_ephemeral = DH_PUBKEY(initiator.ephemeral_private)
     *    initiator.hash = HASH(initiator.hash || msg.unencrypted_ephemeral)
     *    initiator.chaining_key = KDF1(initiator.chaining_key,
     *                                  msg.unencrypted_ephemeral) */
    err = new_ephemeral(hs->pending.ephemeral_private);
    if (err != WG_OK)
        goto fail;
    wg_x25519_public_key(e_pub, hs->pending.ephemeral_private);
    memcpy(dst->e, e_pub, WG_KEY_LEN);
    ss_mix_ephemeral(&ss, e_pub);

    /* es: (initiator.chaining_key, key) = KDF2(initiator.chaining_key,
     *         DH(initiator.ephemeral_private, responder.static_public)) */
    err = WG_ERR_DH_FAILED;
    if (!ss_mix_dh(&ss, hs->pending.ephemeral_private, hs->remote_static, true))
        goto fail;

    /* e1: EncryptAndHash(e1.public_key) */
    if (hybrid) {
        err = ss_encrypt_and_hash(&ss, dst->e1, kem_pub, sizeof(kem_pub));
        if (err != WG_OK)
            goto fail;
    }

    /* s: msg.encrypted_static = AEAD(key, 0, initiator.static_public,
     *                                initiator.hash)
     *    initiator.hash = HASH(initiator.hash || msg.encrypted_static) */
    err = ss_encrypt_and_hash(&ss, dst->s, s_pub, WG_KEY_LEN);
    if (err != WG_OK)
        goto fail;

    /* ss: (initiator.chaining_key, key) = KDF2(initiator.chaining_key,
     *         DH(initiator.static_private, responder.static_public)) */
    err = WG_ERR_DH_FAILED;
    if (!ss_mix_static_static(&ss, hs->precomputed_static_static))
        goto fail;

    /* {t}: msg.encrypted_timestamp = AEAD(key, 0, TAI64N(), initiator.hash)
     *      initiator.hash = HASH(initiator.hash || msg.encrypted_timestamp) */
    next_timestamp(hs, timestamp);
    err = ss_encrypt_and_hash(&ss, dst->t, timestamp, WG_TIMESTAMP_LEN);
    if (err != WG_OK)
        goto fail;

    *sender_index = wg_htole32(hs->local_index);
    save_state(hs, &ss);
    hs->pending.hybrid = hybrid;
    if (hybrid)
        memcpy(hs->pending.kem_seed, kem_seed, sizeof(kem_seed));
    else
        wg_secure_zero(hs->pending.kem_seed, sizeof(hs->pending.kem_seed));
    hs->pending.state = WG_HANDSHAKE_CREATED_INITIATION;
    goto done;

fail:
    forget_handshake(hs);
done:
    pthread_rwlock_unlock(&hs->lock);
    ss_wipe(&ss);
    wg_secure_zero(s_pub, sizeof(s_pub));
    wg_secure_zero(e_pub, sizeof(e_pub));
    wg_secure_zero(timestamp, sizeof(timestamp));
    if (hybrid)
        wg_secure_zero(kem_seed, sizeof(kem_seed));
    return err;
}

wg_error_t wg_noise_handshake_create_initiation(wg_message_initiation_t *dst,
                                                wg_noise_handshake_t *hs)
{
    const initiation_out_t out = {
        .e = dst->unencrypted_ephemeral,
        .e1 = NULL,
        .s = dst->encrypted_static,
        .t = dst->encrypted_timestamp,
    };
    uint32_t sender_index;
    wg_error_t err = create_initiation(&out, &sender_index, hs);
    if (err != WG_OK)
        return err;
    dst->header.type = wg_htole32(WG_MESSAGE_INITIATION);
    dst->sender_index = sender_index;
    return WG_OK;
}

wg_error_t
wg_noise_handshake_create_hybrid_initiation(wg_message_hybrid_initiation_t *dst,
                                            wg_noise_handshake_t *hs)
{
    const initiation_out_t out = {
        .e = dst->unencrypted_ephemeral,
        .e1 = dst->encrypted_kem_public,
        .s = dst->encrypted_static,
        .t = dst->encrypted_timestamp,
    };
    uint32_t sender_index;
    wg_error_t err = create_initiation(&out, &sender_index, hs);
    if (err != WG_OK)
        return err;
    dst->header.type = wg_htole32(WG_MESSAGE_HYBRID_INITIATION);
    dst->sender_index = sender_index;
    return WG_OK;
}

/*
 * The responder's side up to s, which needs only the device keys: after
 * it, the initiator's static key says which peer sent the message.
 */
static wg_error_t read_initiation_static(const uint8_t s_pub[WG_KEY_LEN],
                                         const uint8_t s_priv[WG_KEY_LEN],
                                         const initiation_in_t *src,
                                         wg_initiation_half_t *half)
{
    symmetric_state_t ss;
    wg_error_t err;

    half->hybrid = src->e1 != NULL;
    ss_start(&ss, half->hybrid, s_pub);

    /* e */
    memcpy(half->remote_ephemeral, src->e, WG_KEY_LEN);
    ss_mix_ephemeral(&ss, half->remote_ephemeral);

    /* es, from this side: DH(responder.static_private,
     *                        msg.unencrypted_ephemeral) */
    err = WG_ERR_DH_FAILED;
    if (!ss_mix_dh(&ss, s_priv, half->remote_ephemeral, true))
        goto out;

    /* e1 */
    if (half->hybrid) {
        err = ss_decrypt_and_hash(&ss, half->remote_kem_public, src->e1,
                                  WG_MLKEM768_PUBLIC_KEY_LEN + WG_AEAD_TAG_SIZE);
        if (err != WG_OK)
            goto out;
    }

    /* s */
    err = ss_decrypt_and_hash(&ss, half->decrypted_static, src->s,
                              WG_KEY_LEN + WG_AEAD_TAG_SIZE);
    if (err != WG_OK)
        goto out;

    half->sender_index = src->sender_index;
    memcpy(half->chaining_key, ss.ck, WG_NOISE_HASH_LEN);
    memcpy(half->hash, ss.h, WG_NOISE_HASH_LEN);
out:
    ss_wipe(&ss);
    return err;
}

/*
 * The rest of the first message, once the peer is known: ss and {t}.
 * The peer's handshake is only written if the timestamp is newer than
 * the last one accepted from it; an older or equal one is a replay.
 * Nor is it written by a classical message when the mode is
 * HYBRID_REQUIRED.
 * keep_shared stores ss_shared as the peer's precomputed DH(s, rs).
 */
static wg_error_t finish_initiation(wg_noise_handshake_t *hs, const initiation_in_t *src,
                                    const wg_initiation_half_t *half,
                                    const uint8_t ss_shared[WG_KEY_LEN], bool keep_shared)
{
    symmetric_state_t ss;
    uint8_t timestamp[WG_TIMESTAMP_LEN];
    wg_error_t err;

    ss_resume(&ss, half->chaining_key, half->hash);

    /* ss */
    err = WG_ERR_DH_FAILED;
    if (!ss_mix_static_static(&ss, ss_shared))
        goto out;

    /* {t} */
    err =
        ss_decrypt_and_hash(&ss, timestamp, src->t, WG_TIMESTAMP_LEN + WG_AEAD_TAG_SIZE);
    if (err != WG_OK)
        goto out;

    pthread_rwlock_wrlock(&hs->lock);
    bool seen = !wg_is_zero(hs->latest_timestamp, WG_TIMESTAMP_LEN);
    if (hs->mode == WG_HANDSHAKE_MODE_HYBRID_REQUIRED && !half->hybrid) {
        err = WG_ERR_HYBRID_REQUIRED;
    } else if (seen && !wg_tai64n_after(timestamp, hs->latest_timestamp)) {
        err = WG_ERR_TIMESTAMP;
    } else {
        memcpy(hs->latest_timestamp, timestamp, WG_TIMESTAMP_LEN);
        memcpy(hs->pending.remote_ephemeral, half->remote_ephemeral, WG_KEY_LEN);
        if (keep_shared)
            memcpy(hs->precomputed_static_static, ss_shared, WG_KEY_LEN);
        save_state(hs, &ss);
        hs->pending.hybrid = half->hybrid;
        wg_secure_zero(hs->pending.kem_seed, sizeof(hs->pending.kem_seed));
        hs->pending.remote_index = half->sender_index;
        hs->pending.state = WG_HANDSHAKE_CONSUMED_INITIATION;
    }
    pthread_rwlock_unlock(&hs->lock);
out:
    ss_wipe(&ss);
    wg_secure_zero(timestamp, sizeof(timestamp));
    return err;
}

static wg_error_t decrypt_static(wg_noise_static_identity_t *identity,
                                 const initiation_in_t *src, wg_initiation_half_t *half)
{
    uint8_t s_pub[WG_KEY_LEN];
    uint8_t s_priv[WG_KEY_LEN];

    if (!identity_copy(identity, s_pub, s_priv))
        return WG_ERR_INVALID_KEY;
    wg_error_t err = read_initiation_static(s_pub, s_priv, src, half);
    wg_secure_zero(s_pub, sizeof(s_pub));
    wg_secure_zero(s_priv, sizeof(s_priv));
    return err;
}

wg_error_t
wg_noise_consume_initiation_decrypt_static(wg_noise_static_identity_t *identity,
                                           const wg_message_initiation_t *src,
                                           wg_initiation_half_t *half)
{
    const initiation_in_t in = read_classical_initiation(src);
    return decrypt_static(identity, &in, half);
}

wg_error_t wg_noise_consume_hybrid_initiation_decrypt_static(
    wg_noise_static_identity_t *identity, const wg_message_hybrid_initiation_t *src,
    wg_initiation_half_t *half)
{
    if (!identity->has_mlkem)
        return WG_ERR_KEM;
    const initiation_in_t in = read_hybrid_initiation(src);
    return decrypt_static(identity, &in, half);
}

static wg_error_t commit_initiation(wg_noise_handshake_t *hs, const initiation_in_t *src,
                                    const wg_initiation_half_t *half)
{
    uint8_t shared[WG_KEY_LEN];

    pthread_rwlock_rdlock(&hs->lock);
    memcpy(shared, hs->precomputed_static_static, WG_KEY_LEN);
    pthread_rwlock_unlock(&hs->lock);

    wg_error_t err = finish_initiation(hs, src, half, shared, false);
    wg_secure_zero(shared, sizeof(shared));
    return err;
}

wg_error_t wg_noise_consume_initiation_commit(wg_noise_handshake_t *hs,
                                              const wg_message_initiation_t *src,
                                              wg_initiation_half_t *half)
{
    const initiation_in_t in = read_classical_initiation(src);
    return commit_initiation(hs, &in, half);
}

wg_error_t
wg_noise_consume_hybrid_initiation_commit(wg_noise_handshake_t *hs,
                                          const wg_message_hybrid_initiation_t *src,
                                          wg_initiation_half_t *half)
{
    const initiation_in_t in = read_hybrid_initiation(src);
    return commit_initiation(hs, &in, half);
}

wg_error_t wg_noise_handshake_consume_initiation(wg_noise_handshake_t *hs,
                                                 const wg_message_initiation_t *src,
                                                 uint8_t decrypted_static_out[WG_KEY_LEN])
{
    wg_initiation_half_t half;
    uint8_t s_pub[WG_KEY_LEN];
    uint8_t s_priv[WG_KEY_LEN];
    uint8_t shared[WG_KEY_LEN];
    wg_error_t err;

    if (!identity_copy(hs->static_identity, s_pub, s_priv))
        return WG_ERR_INVALID_KEY;

    const initiation_in_t in = read_classical_initiation(src);
    err = read_initiation_static(s_pub, s_priv, &in, &half);
    if (err != WG_OK)
        goto out;

    /* The sender's static key was just learned, so DH(s, rs) is computed
     * here rather than taken from hs. */
    err = WG_ERR_DH_FAILED;
    if (wg_x25519(shared, s_priv, half.decrypted_static) != WG_OK)
        goto out;

    err = finish_initiation(hs, &in, &half, shared, true);
    if (err == WG_OK)
        memcpy(decrypted_static_out, half.decrypted_static, WG_KEY_LEN);
out:
    wg_secure_zero(&half, sizeof(half));
    wg_secure_zero(s_pub, sizeof(s_pub));
    wg_secure_zero(s_priv, sizeof(s_priv));
    wg_secure_zero(shared, sizeof(shared));
    return err;
}

/* ════════════════════════════════════════
 * Second message: <- e, ee, [ekem1,] se, psk, {}
 * ════════════════════════════════════════ */

/* Where the fields of a response are, in either form: ekem1 is NULL in the
 * classical one. */
typedef struct {
    uint8_t *e;
    uint8_t *ekem1;
    uint8_t *nothing;
} response_out_t;

typedef struct {
    uint32_t sender_index;
    const uint8_t *e;
    const uint8_t *ekem1;
    const uint8_t *nothing;
} response_in_t;

/* Write the Noise part of a response, and the indices for its header.
 * remote_kem_public is the e1 of the initiation; only read if hybrid. */
static wg_error_t create_response(const response_out_t *dst, uint32_t *sender_index,
                                  uint32_t *receiver_index, wg_noise_handshake_t *hs,
                                  const uint8_t *remote_kem_public)
{
    const bool hybrid = dst->ekem1 != NULL;
    uint8_t kem_ct[WG_MLKEM768_CIPHERTEXT_LEN];
    uint8_t kem_shared[WG_MLKEM768_SHARED_LEN];
    symmetric_state_t ss;
    uint8_t e_pub[WG_KEY_LEN];
    wg_error_t err;

    /* Encapsulate to the initiator's ML-KEM key, before taking the lock. */
    if (hybrid) {
        const wg_mlkem768_ops_t *kem = &hs->static_identity->mlkem;
        uint8_t seed[WG_MLKEM768_ENCAPS_SEED_LEN];
        if (!hs->static_identity->has_mlkem)
            return WG_ERR_KEM;
        fill_random(seed, sizeof(seed));
        int rc = kem->encapsulate(kem->ctx, kem_ct, kem_shared, remote_kem_public, seed);
        wg_secure_zero(seed, sizeof(seed));
        if (rc != 0) {
            wg_secure_zero(kem_shared, sizeof(kem_shared));
            return WG_ERR_KEM;
        }
    }

    pthread_rwlock_wrlock(&hs->lock);
    ss_resume(&ss, hs->pending.chaining_key, hs->pending.hash);

    err = WG_ERR_HANDSHAKE_STATE;
    if (hs->pending.state != WG_HANDSHAKE_CONSUMED_INITIATION ||
        hs->pending.hybrid != hybrid)
        goto fail;

    /* e: responder.ephemeral_private = DH_GENERATE()
     *    msg.unencrypted_ephemeral = DH_PUBKEY(responder.ephemeral_private)
     *    responder.hash = HASH(responder.hash || msg.unencrypted_ephemeral)
     *    responder.chaining_key = KDF1(responder.chaining_key,
     *                                  msg.unencrypted_ephemeral) */
    err = new_ephemeral(hs->pending.ephemeral_private);
    if (err != WG_OK)
        goto fail;
    wg_x25519_public_key(e_pub, hs->pending.ephemeral_private);
    memcpy(dst->e, e_pub, WG_KEY_LEN);
    ss_mix_ephemeral(&ss, e_pub);

    /* ee: responder.chaining_key = KDF1(responder.chaining_key,
     *         DH(responder.ephemeral_private, initiator.ephemeral_public))
     * se: responder.chaining_key = KDF1(responder.chaining_key,
     *         DH(responder.ephemeral_private, initiator.static_public))
     * The key MixKey would derive is replaced by psk, so only ck is mixed.
     * In the hybrid form ekem1 comes between the two, encrypted under the
     * key from ee: EncryptAndHash(ciphertext), MixKey(shared secret). */
    err = WG_ERR_DH_FAILED;
    if (!ss_mix_dh(&ss, hs->pending.ephemeral_private, hs->pending.remote_ephemeral,
                   hybrid))
        goto fail;
    if (hybrid) {
        err = ss_encrypt_and_hash(&ss, dst->ekem1, kem_ct, sizeof(kem_ct));
        if (err != WG_OK)
            goto fail;
        ss_mix_chaining_key(&ss, kem_shared, sizeof(kem_shared));
        err = WG_ERR_DH_FAILED;
    }
    if (!ss_mix_dh(&ss, hs->pending.ephemeral_private, hs->remote_static, false))
        goto fail;

    /* psk: (responder.chaining_key, temp, key) = KDF3(responder.chaining_key,
     *                                                  preshared_key)
     *      responder.hash = HASH(responder.hash || temp) */
    ss_mix_key_and_hash(&ss, hs->preshared_key);

    /* {}: msg.encrypted_nothing = AEAD(key, 0, [empty], responder.hash)
     *     responder.hash = HASH(responder.hash || msg.encrypted_nothing) */
    err = ss_encrypt_and_hash(&ss, dst->nothing, NULL, 0);
    if (err != WG_OK)
        goto fail;

    *sender_index = wg_htole32(hs->local_index);
    *receiver_index = wg_htole32(hs->pending.remote_index);
    save_state(hs, &ss);
    hs->pending.state = WG_HANDSHAKE_CREATED_RESPONSE;
    goto done;

fail:
    forget_handshake(hs);
done:
    pthread_rwlock_unlock(&hs->lock);
    ss_wipe(&ss);
    wg_secure_zero(e_pub, sizeof(e_pub));
    if (hybrid)
        wg_secure_zero(kem_shared, sizeof(kem_shared));
    return err;
}

wg_error_t wg_noise_handshake_create_response(wg_message_response_t *dst,
                                              wg_noise_handshake_t *hs)
{
    const response_out_t out = {
        .e = dst->unencrypted_ephemeral,
        .ekem1 = NULL,
        .nothing = dst->encrypted_nothing,
    };
    uint32_t sender_index, receiver_index;
    wg_error_t err = create_response(&out, &sender_index, &receiver_index, hs, NULL);
    if (err != WG_OK)
        return err;
    dst->header.type = wg_htole32(WG_MESSAGE_RESPONSE);
    dst->sender_index = sender_index;
    dst->receiver_index = receiver_index;
    return WG_OK;
}

wg_error_t wg_noise_handshake_create_hybrid_response(
    wg_message_hybrid_response_t *dst, wg_noise_handshake_t *hs,
    const uint8_t remote_kem_public[WG_MLKEM768_PUBLIC_KEY_LEN])
{
    const response_out_t out = {
        .e = dst->unencrypted_ephemeral,
        .ekem1 = dst->encrypted_kem_ciphertext,
        .nothing = dst->encrypted_nothing,
    };
    uint32_t sender_index, receiver_index;
    wg_error_t err =
        create_response(&out, &sender_index, &receiver_index, hs, remote_kem_public);
    if (err != WG_OK)
        return err;
    dst->header.type = wg_htole32(WG_MESSAGE_HYBRID_RESPONSE);
    dst->sender_index = sender_index;
    dst->receiver_index = receiver_index;
    return WG_OK;
}

/*
 * The initiator's side of the second message. The inputs are copied out
 * of hs and hs is only written once the whole message verifies, so a
 * forged response leaves the pending initiation as it was. hs is also
 * left alone if, meanwhile, the response was consumed or a new
 * initiation replaced the one it answers (that one's hash differs).
 *
 * src->receiver_index is not compared with hs->local_index: the caller
 * found hs by that index.
 */
static wg_error_t consume_response(wg_noise_handshake_t *hs, const response_in_t *src)
{
    const bool hybrid = src->ekem1 != NULL;
    uint8_t kem_seed[WG_MLKEM768_KEY_SEED_LEN];
    uint8_t kem_ct[WG_MLKEM768_CIPHERTEXT_LEN];
    uint8_t kem_shared[WG_MLKEM768_SHARED_LEN];
    symmetric_state_t ss;
    uint8_t s_priv[WG_KEY_LEN];
    uint8_t e_priv[WG_KEY_LEN];
    uint8_t psk[WG_NOISE_SYMMETRIC_KEY_LEN];
    uint8_t re[WG_KEY_LEN];
    uint8_t pending_h[WG_NOISE_HASH_LEN];
    uint8_t nothing[1];
    wg_error_t err;

    if (!identity_copy(hs->static_identity, NULL, s_priv))
        return WG_ERR_INVALID_KEY;

    pthread_rwlock_rdlock(&hs->lock);
    /* A response in the other form does not answer this initiation. */
    bool pending = hs->pending.state == WG_HANDSHAKE_CREATED_INITIATION &&
                   hs->pending.hybrid == hybrid;
    ss_resume(&ss, hs->pending.chaining_key, hs->pending.hash);
    memcpy(pending_h, hs->pending.hash, WG_NOISE_HASH_LEN);
    memcpy(e_priv, hs->pending.ephemeral_private, WG_KEY_LEN);
    memcpy(psk, hs->preshared_key, WG_NOISE_SYMMETRIC_KEY_LEN);
    memcpy(kem_seed, hs->pending.kem_seed, sizeof(kem_seed));
    pthread_rwlock_unlock(&hs->lock);

    err = WG_ERR_HANDSHAKE_STATE;
    if (!pending)
        goto out;

    /* e */
    memcpy(re, src->e, WG_KEY_LEN);
    ss_mix_ephemeral(&ss, re);

    /* ee: DH(initiator.ephemeral_private, msg.unencrypted_ephemeral)
     * ekem1, in the hybrid form: DecryptAndHash(ciphertext),
     *     MixKey(ML-KEM.Decaps(initiator's ephemeral key, ciphertext))
     * se: DH(initiator.static_private, msg.unencrypted_ephemeral) */
    err = WG_ERR_DH_FAILED;
    if (!ss_mix_dh(&ss, e_priv, re, hybrid))
        goto out;
    if (hybrid) {
        const wg_mlkem768_ops_t *kem = &hs->static_identity->mlkem;
        err = ss_decrypt_and_hash(&ss, kem_ct, src->ekem1,
                                  WG_MLKEM768_CIPHERTEXT_LEN + WG_AEAD_TAG_SIZE);
        if (err != WG_OK)
            goto out;
        err = WG_ERR_KEM;
        if (kem->decapsulate(kem->ctx, kem_shared, kem_ct, kem_seed) != 0)
            goto out;
        ss_mix_chaining_key(&ss, kem_shared, sizeof(kem_shared));
        err = WG_ERR_DH_FAILED;
    }
    if (!ss_mix_dh(&ss, s_priv, re, false))
        goto out;

    /* psk */
    ss_mix_key_and_hash(&ss, psk);

    /* {} */
    err = ss_decrypt_and_hash(&ss, nothing, src->nothing, WG_AEAD_TAG_SIZE);
    if (err != WG_OK)
        goto out;

    pthread_rwlock_wrlock(&hs->lock);
    if (hs->pending.state == WG_HANDSHAKE_CREATED_INITIATION &&
        sodium_memcmp(hs->pending.hash, pending_h, WG_NOISE_HASH_LEN) == 0) {
        if (hs->mode == WG_HANDSHAKE_MODE_HYBRID_REQUIRED && !hybrid) {
            pthread_rwlock_unlock(&hs->lock);
            err = WG_ERR_HYBRID_REQUIRED;
            goto out;
        }
        save_state(hs, &ss);
        hs->pending.remote_index = src->sender_index;
        hs->pending.state = WG_HANDSHAKE_CONSUMED_RESPONSE;
    } else {
        err = WG_ERR_HANDSHAKE_STATE;
    }
    pthread_rwlock_unlock(&hs->lock);
out:
    ss_wipe(&ss);
    wg_secure_zero(s_priv, sizeof(s_priv));
    wg_secure_zero(e_priv, sizeof(e_priv));
    wg_secure_zero(psk, sizeof(psk));
    wg_secure_zero(re, sizeof(re));
    wg_secure_zero(kem_seed, sizeof(kem_seed));
    wg_secure_zero(kem_shared, sizeof(kem_shared));
    return err;
}

wg_error_t wg_noise_handshake_consume_response(wg_noise_handshake_t *hs,
                                               const wg_message_response_t *src)
{
    const response_in_t in = {
        .sender_index = wg_le32toh(src->sender_index),
        .e = src->unencrypted_ephemeral,
        .ekem1 = NULL,
        .nothing = src->encrypted_nothing,
    };
    return consume_response(hs, &in);
}

wg_error_t
wg_noise_handshake_consume_hybrid_response(wg_noise_handshake_t *hs,
                                           const wg_message_hybrid_response_t *src)
{
    const response_in_t in = {
        .sender_index = wg_le32toh(src->sender_index),
        .e = src->unencrypted_ephemeral,
        .ekem1 = src->encrypted_kem_ciphertext,
        .nothing = src->encrypted_nothing,
    };
    return consume_response(hs, &in);
}
