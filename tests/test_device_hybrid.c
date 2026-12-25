/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Runetale Inc.
 *
 * Two devices and the hybrid handshake: which messages go over the wire,
 * which kind of session comes out, and whether packets get through, for
 * each combination of modes and for mode changes on a running tunnel.
 */

#include "../src/bind/wg_bind.h"
#include "../src/device/wg_device.h"
#include "../src/peer/wg_peer.h"
#include "../src/timers/wg_timers.h"
#include "../src/tun/wg_tun_channel.h"
#include "../src/workers/wg_workers.h"
#include "test_mlkem768.h"

#include <arpa/inet.h>
#include <assert.h>
#include <pthread.h>
#include <sodium.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define PASS(name) printf("  PASS: %s\n", name)

/* Shorter than the 5 s after which a handshake is retried: what these
 * tests expect to work must work without a retry. */
#define SOON_MS 4000
/* Long enough for a packet that could get through to have done so. */
#define NEVER_MS 700

typedef struct {
    wg_device_t *dev;
    wg_channel_tun_t *tun;
    wg_channel_bind_t *bind;
    wg_bind_ops_t real_bind;
    wg_key_t pub;
    atomic_int sent[7]; /* by message type */
    atomic_bool lose;   /* count what is sent, and lose it */
} side_t;

typedef struct {
    side_t side[2];
} pair_t;

/* MODE_NO_MLKEM is a device that never heard of any of this. */
enum { NO_MLKEM = -1 };

static int counting_send(void *ctx, uint8_t **bufs, int *sizes, int count,
                         const wg_endpoint_t *ep)
{
    side_t *s = ctx;
    for (int i = 0; i < count; i++) {
        uint32_t type = wg_message_type(bufs[i], (size_t)sizes[i]);
        assert(type >= 1 && type <= 6);
        size_t want = wg_handshake_message_size(type);
        assert(want == 0 || want == (size_t)sizes[i]);
        atomic_fetch_add(&s->sent[type], 1);
    }
    if (atomic_load(&s->lose))
        return count;
    return s->real_bind.send(s->real_bind.ctx, bufs, sizes, count, ep);
}

static int counting_open(void *ctx, uint16_t port)
{
    side_t *s = ctx;
    return s->real_bind.open(s->real_bind.ctx, port);
}

static void counting_close(void *ctx)
{
    side_t *s = ctx;
    s->real_bind.close(s->real_bind.ctx);
}

static int counting_recv(void *ctx, uint8_t **bufs, int *sizes, int count,
                         wg_endpoint_t *eps)
{
    side_t *s = ctx;
    return s->real_bind.recv(s->real_bind.ctx, bufs, sizes, count, eps);
}

static int counting_batch_size(void *ctx)
{
    side_t *s = ctx;
    return s->real_bind.batch_size ? s->real_bind.batch_size(s->real_bind.ctx) : 1;
}

static uint32_t side_ip(int i)
{
    return 0x0a000001 + (uint32_t)i;
}

static void setup_down(pair_t *p, int mode0, int mode1)
{
    const int modes[2] = {mode0, mode1};
    wg_key_t priv[2];
    memset(p, 0, sizeof(*p));
    for (int i = 0; i < 2; i++)
        crypto_box_keypair(p->side[i].pub.key, priv[i].key);
    assert(wg_channel_bind_pair(&p->side[0].bind, &p->side[1].bind) == WG_OK);

    for (int i = 0; i < 2; i++) {
        side_t *s = &p->side[i];
        assert(wg_channel_tun_create(&s->tun, WG_DEFAULT_MTU) == WG_OK);
        wg_tun_ops_t tun = wg_channel_tun_ops(s->tun);
        s->real_bind = wg_channel_bind_ops(s->bind);
        wg_bind_ops_t bind = {
            .open = counting_open,
            .close = counting_close,
            .send = counting_send,
            .recv = counting_recv,
            .batch_size = counting_batch_size,
            .ctx = s,
        };
        wg_logger_t logger = wg_logger_default(WG_LOG_ERROR);
        assert(wg_device_new(&s->dev, &tun, &bind, &logger) == WG_OK);
        assert(wg_device_set_private_key(s->dev, &priv[i]) == WG_OK);
        if (modes[i] != NO_MLKEM)
            assert(wg_device_set_mlkem768(s->dev, &test_mlkem768,
                                          (wg_handshake_mode_t)modes[i]) == WG_OK);
    }
    for (int i = 0; i < 2; i++) {
        int other = i ^ 1;
        wg_peer_t *peer;
        assert(wg_device_add_peer(p->side[i].dev, &p->side[other].pub, NULL, &peer) ==
               WG_OK);
        wg_endpoint_t ep;
        memset(&ep, 0, sizeof(ep));
        ep.addr.sa4.sin_family = AF_INET;
        ep.addr.sa4.sin_port = htons((uint16_t)(other + 1));
        ep.addr.sa4.sin_addr.s_addr = htonl(0x7f000001);
        assert(wg_peer_set_endpoint(peer, &ep) == WG_OK);
        uint32_t ip = htonl(side_ip(other));
        assert(wg_peer_add_allowed_ip(peer, &ip, 32, AF_INET) == WG_OK);
    }
}

static void setup(pair_t *p, int mode0, int mode1)
{
    setup_down(p, mode0, mode1);
    for (int i = 0; i < 2; i++)
        assert(wg_device_up(p->side[i].dev) == WG_OK);
}

static void teardown(pair_t *p)
{
    for (int i = 0; i < 2; i++)
        wg_device_close(p->side[i].dev);
    for (int i = 0; i < 2; i++) {
        wg_channel_tun_destroy(p->side[i].tun);
        wg_channel_bind_destroy(p->side[i].bind);
    }
}

#define PKT_LEN 28

static void send_packet(pair_t *p, int from, uint16_t id)
{
    uint8_t pkt[PKT_LEN] = {0x45, 0, 0, PKT_LEN, (uint8_t)(id >> 8), (uint8_t)id};
    uint32_t src = htonl(side_ip(from)), dst = htonl(side_ip(from ^ 1));
    pkt[8] = 64;
    pkt[9] = 17;
    memcpy(pkt + 12, &src, 4);
    memcpy(pkt + 16, &dst, 4);
    assert(wg_channel_tun_send(p->side[from].tun, pkt, sizeof(pkt)) == WG_OK);
}

/* The id of the next packet out of this side's TUN, or -1. */
static int recv_packet(pair_t *p, int at, int timeout_ms)
{
    uint8_t *data = NULL;
    size_t len = 0;
    if (wg_channel_tun_recv_timeout(p->side[at].tun, &data, &len, timeout_ms) != WG_OK)
        return -1;
    assert(len == PKT_LEN);
    int id = data[4] << 8 | data[5];
    free(data);
    return id;
}

static void expect_transit(pair_t *p, int from, uint16_t id)
{
    send_packet(p, from, id);
    int got = recv_packet(p, from ^ 1, SOON_MS);
    if (got != id) {
        fprintf(stderr, "FAIL: packet %d from side %d: got %d\n", id, from, got);
        assert(0);
    }
}

static wg_session_kind_t session(pair_t *p, int i)
{
    wg_session_kind_t kind;
    assert(wg_device_get_peer_session(p->side[i].dev, &p->side[i ^ 1].pub, &kind) ==
           WG_OK);
    return kind;
}

static void set_mode(pair_t *p, int i, wg_handshake_mode_t mode)
{
    assert(wg_device_set_peer_handshake(p->side[i].dev, &p->side[i ^ 1].pub, mode) ==
           WG_OK);
}

static void sleep_ms(long ms)
{
    struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = ms % 1000 * 1000000L};
    nanosleep(&ts, NULL);
}

static void wait_session(pair_t *p, int i, wg_session_kind_t want)
{
    for (int ms = 0; ms < SOON_MS; ms += 10) {
        if (session(p, i) == want)
            return;
        sleep_ms(10);
    }
    fprintf(stderr, "FAIL: side %d: session is %d, want %d\n", i, session(p, i), want);
    assert(0);
}

static int sent(pair_t *p, int i, int type)
{
    return atomic_load(&p->side[i].sent[type]);
}

/* ──────────────────────────────────────── */

static void test_modes(void)
{
    const int C = WG_HANDSHAKE_MODE_CLASSICAL, H = WG_HANDSHAKE_MODE_HYBRID,
              R = WG_HANDSHAKE_MODE_HYBRID_REQUIRED;
    /* Side 0 sends first, so its mode says which handshake is used. */
    const struct {
        const char *name;
        int mode[2];
        wg_session_kind_t want;
    } cases[] = {
        {"hybrid to hybrid", {H, H}, WG_SESSION_HYBRID},
        {"hybrid to classical: answered in kind", {H, C}, WG_SESSION_HYBRID},
        {"classical to hybrid: answered in kind", {C, H}, WG_SESSION_CLASSICAL},
        {"classical to classical", {C, C}, WG_SESSION_CLASSICAL},
        {"classical to a device without ML-KEM", {C, NO_MLKEM}, WG_SESSION_CLASSICAL},
        {"a device without ML-KEM to hybrid", {NO_MLKEM, H}, WG_SESSION_CLASSICAL},
        {"required to required", {R, R}, WG_SESSION_HYBRID},
        {"hybrid to required", {H, R}, WG_SESSION_HYBRID},
        {"required to hybrid", {R, H}, WG_SESSION_HYBRID},
        {"hybrid to a device without ML-KEM", {H, NO_MLKEM}, WG_SESSION_NONE},
        {"a device without ML-KEM to required", {NO_MLKEM, R}, WG_SESSION_NONE},
        {"classical to required", {C, R}, WG_SESSION_NONE},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        pair_t p;
        setup(&p, cases[i].mode[0], cases[i].mode[1]);
        assert(session(&p, 0) == WG_SESSION_NONE);
        if (cases[i].want == WG_SESSION_NONE) {
            send_packet(&p, 0, 1);
            assert(recv_packet(&p, 1, NEVER_MS) == -1);
        } else {
            expect_transit(&p, 0, 1);
            expect_transit(&p, 1, 2);
        }
        assert(session(&p, 0) == cases[i].want && session(&p, 1) == cases[i].want);

        bool hybrid = cases[i].mode[0] == H || cases[i].mode[0] == R;
        bool answered = cases[i].want != WG_SESSION_NONE;
        assert(sent(&p, 0, WG_MESSAGE_HYBRID_INITIATION) == (hybrid ? 1 : 0));
        assert(sent(&p, 0, WG_MESSAGE_INITIATION) == (hybrid ? 0 : 1));
        assert(sent(&p, 1, WG_MESSAGE_HYBRID_RESPONSE) == (hybrid && answered ? 1 : 0));
        assert(sent(&p, 1, WG_MESSAGE_RESPONSE) == (!hybrid && answered ? 1 : 0));
        teardown(&p);
        PASS(cases[i].name);
    }
}

/* The usual course: a tunnel comes up classical, then each side learns that
 * the other has ML-KEM. `first` is the side told first. */
static void test_upgrade(int first)
{
    pair_t p;
    setup(&p, WG_HANDSHAKE_MODE_CLASSICAL, WG_HANDSHAKE_MODE_CLASSICAL);
    expect_transit(&p, 0, 1);
    expect_transit(&p, 1, 2);

    set_mode(&p, first, WG_HANDSHAKE_MODE_HYBRID);
    set_mode(&p, first ^ 1, WG_HANDSHAKE_MODE_HYBRID);
    for (uint16_t id = 10; id < 40; id++)
        expect_transit(&p, id & 1, id);
    wait_session(&p, 0, WG_SESSION_HYBRID);
    expect_transit(&p, 0, 50);
    wait_session(&p, 1, WG_SESSION_HYBRID);
    expect_transit(&p, 1, 51);

    /* Only the side that started the first handshake started another, and
     * saying it again starts none. */
    for (int i = 0; i < 2; i++)
        set_mode(&p, i, WG_HANDSHAKE_MODE_HYBRID);
    sleep_ms(100);
    assert(sent(&p, 0, WG_MESSAGE_HYBRID_INITIATION) == 1);
    assert(sent(&p, 1, WG_MESSAGE_HYBRID_INITIATION) == 0);
    teardown(&p);
    PASS(first == 0 ? "a running session is replaced (initiator told first)"
                    : "a running session is replaced (responder told first)");
}

static void test_require_on_running_tunnel(void)
{
    pair_t p;
    setup(&p, WG_HANDSHAKE_MODE_CLASSICAL, WG_HANDSHAKE_MODE_CLASSICAL);
    expect_transit(&p, 0, 1);
    expect_transit(&p, 1, 2);

    /* Side 1 answered the first handshake; it must not keep the session. */
    set_mode(&p, 1, WG_HANDSHAKE_MODE_HYBRID_REQUIRED);
    wait_session(&p, 1, WG_SESSION_HYBRID);
    expect_transit(&p, 1, 3);
    expect_transit(&p, 0, 4);
    assert(session(&p, 0) == WG_SESSION_HYBRID);
    teardown(&p);

    setup(&p, WG_HANDSHAKE_MODE_CLASSICAL, NO_MLKEM);
    expect_transit(&p, 0, 1);
    expect_transit(&p, 1, 2);
    set_mode(&p, 0, WG_HANDSHAKE_MODE_HYBRID_REQUIRED);
    assert(session(&p, 0) == WG_SESSION_NONE);
    send_packet(&p, 1, 5);
    assert(recv_packet(&p, 0, NEVER_MS) == -1);
    send_packet(&p, 0, 6);
    assert(recv_packet(&p, 1, NEVER_MS) == -1);

    /* And back: the peer turned out to be an old one after all. */
    set_mode(&p, 0, WG_HANDSHAKE_MODE_CLASSICAL);
    teardown(&p);
    PASS("HYBRID_REQUIRED ends a classical session at once");
}

/* The mode changes while the first handshake is still unanswered. Without a
 * new initiation there and then, the packet would wait for the retry. */
static void test_change_during_handshake(wg_handshake_mode_t mode)
{
    pair_t p;
    setup(&p, WG_HANDSHAKE_MODE_CLASSICAL, WG_HANDSHAKE_MODE_CLASSICAL);
    atomic_store(&p.side[1].lose, true);
    send_packet(&p, 0, 1);
    for (int ms = 0; ms < SOON_MS && sent(&p, 1, WG_MESSAGE_RESPONSE) == 0; ms += 10)
        sleep_ms(10);
    assert(sent(&p, 1, WG_MESSAGE_RESPONSE) == 1);
    atomic_store(&p.side[1].lose, false);

    set_mode(&p, 0, mode);
    assert(recv_packet(&p, 1, SOON_MS) == 1);
    expect_transit(&p, 1, 2);
    assert(session(&p, 0) == WG_SESSION_HYBRID && session(&p, 1) == WG_SESSION_HYBRID);
    teardown(&p);
    PASS(mode == WG_HANDSHAKE_MODE_HYBRID
             ? "HYBRID replaces a handshake in progress"
             : "HYBRID_REQUIRED replaces a handshake in progress");
}

typedef struct {
    pair_t *p;
    int side;
    wg_handshake_mode_t mode;
} setter_t;

static void *run_set_mode(void *arg)
{
    setter_t *s = arg;
    set_mode(s->p, s->side, s->mode);
    return NULL;
}

/* Both ends at about the same time, as a control plane would. */
static void set_both(pair_t *p, wg_handshake_mode_t mode)
{
    pthread_t threads[2];
    setter_t args[2] = {{p, 0, mode}, {p, 1, mode}};
    for (int i = 0; i < 2; i++)
        assert(pthread_create(&threads[i], NULL, run_set_mode, &args[i]) == 0);
    for (int i = 0; i < 2; i++)
        pthread_join(threads[i], NULL);
}

static void test_require_on_both(wg_handshake_mode_t before)
{
    const bool hybrid = before == WG_HANDSHAKE_MODE_HYBRID;
    for (int round = 0; round < 5; round++) {
        pair_t p;
        setup(&p, (int)before, (int)before);
        expect_transit(&p, 0, 1);
        expect_transit(&p, 1, 2);
        set_both(&p, WG_HANDSHAKE_MODE_HYBRID_REQUIRED);
        if (hybrid) /* what is there already will do */
            assert(session(&p, 0) == WG_SESSION_HYBRID &&
                   session(&p, 1) == WG_SESSION_HYBRID);
        /* Both with something to send, so either would start a handshake.
         * Crossing ones leave both waiting for the 5 s retry. */
        send_packet(&p, 0, 3);
        send_packet(&p, 1, 4);
        assert(recv_packet(&p, 1, SOON_MS) == 3);
        assert(recv_packet(&p, 0, SOON_MS) == 4);
        assert(session(&p, 0) == WG_SESSION_HYBRID &&
               session(&p, 1) == WG_SESSION_HYBRID);
        assert(sent(&p, 0, WG_MESSAGE_HYBRID_INITIATION) == 1);
        assert(sent(&p, 1, WG_MESSAGE_HYBRID_INITIATION) == 0);
        teardown(&p);
    }
    PASS(hybrid ? "HYBRID_REQUIRED keeps a hybrid session"
                : "HYBRID_REQUIRED on both ends at once does not stall");
}

/* The mode changes after the sender read it and before it recorded the
 * handshake. Held at the device's key, which it copies in between. */
static void test_change_before_initiation(wg_handshake_mode_t mode)
{
    pair_t p;
    setup(&p, WG_HANDSHAKE_MODE_CLASSICAL, WG_HANDSHAKE_MODE_HYBRID);
    wg_device_t *dev = p.side[0].dev;
    struct wg_peer *peer = wg_device_lookup_peer(dev, p.side[1].pub.key);
    pthread_rwlock_wrlock(&dev->static_identity.lock);
    send_packet(&p, 0, 1);
    uint32_t index = 0;
    for (int ms = 0; ms < SOON_MS && !index; ms++) {
        sleep_ms(1);
        pthread_rwlock_rdlock(&peer->handshake.lock);
        index = peer->handshake.local_index;
        pthread_rwlock_unlock(&peer->handshake.lock);
    }
    assert(index);
    /* Not through the device: its state lock goes before the key's. */
    wg_peer_set_handshake_mode(peer, mode);
    pthread_rwlock_unlock(&dev->static_identity.lock);
    assert(recv_packet(&p, 1, SOON_MS) == 1);
    assert(session(&p, 0) == WG_SESSION_HYBRID);
    assert(sent(&p, 0, WG_MESSAGE_INITIATION) == 0);
    teardown(&p);
    PASS("a handshake being started follows the new mode");
}

/* The mode changes at any moment of the first handshake: between choosing
 * the message and recording it, or between the handshake and its keys. */
static void test_change_anywhere_in_handshake(void)
{
    for (int round = 0; round < 300; round++) {
        pair_t p;
        setup(&p, WG_HANDSHAKE_MODE_CLASSICAL, WG_HANDSHAKE_MODE_HYBRID);
        send_packet(&p, 0, 1);
        struct timespec ts = {.tv_nsec = round % 75 * 10000L};
        nanosleep(&ts, NULL);
        set_mode(&p, 0, WG_HANDSHAKE_MODE_HYBRID);
        wait_session(&p, 0, WG_SESSION_HYBRID);
        teardown(&p);
    }
    PASS("HYBRID set at any moment of a handshake gives a hybrid session");
}

/* The thread that completed a classical handshake stops the retry timer only
 * after the mode changed. The timer is the next handshake's by then. */
static void test_change_before_timer_stops(wg_handshake_mode_t mode)
{
    const int side = mode == WG_HANDSHAKE_MODE_HYBRID ? 0 : 1;
    pair_t p;
    setup(&p, WG_HANDSHAKE_MODE_CLASSICAL, WG_HANDSHAKE_MODE_CLASSICAL);
    expect_transit(&p, 0, 1);
    expect_transit(&p, 1, 2);
    struct wg_peer *peer =
        wg_device_lookup_peer(p.side[side].dev, p.side[side ^ 1].pub.key);

    /* HYBRID: side 0 starts one at once, and it is lost. HYBRID_REQUIRED:
     * side 1 gives side 0 a moment to, but it does not. */
    atomic_store(&p.side[0].lose, side == 0);
    set_mode(&p, side, mode);
    atomic_store(&p.side[0].lose, false);
    wg_timers_handshake_complete(peer);
    sleep_ms(side == 0 ? SOON_MS : 0);
    wait_session(&p, side, WG_SESSION_HYBRID);
    teardown(&p);
    PASS("a handshake that just completed does not stop the next one's timer");
}

static atomic_int keygen_failures;
static atomic_int keygen_logged;

static int flaky_public_key(void *ctx, uint8_t pk[WG_MLKEM768_PUBLIC_KEY_LEN],
                            const uint8_t seed[WG_MLKEM768_KEY_SEED_LEN])
{
    if (atomic_fetch_sub(&keygen_failures, 1) > 0)
        return -1;
    return test_mlkem768.public_key(ctx, pk, seed);
}

static void count_errors(void *ctx, wg_log_level_t level, const char *fmt, ...)
{
    (void)ctx, (void)fmt;
    if (level == WG_LOG_ERROR)
        atomic_fetch_add(&keygen_logged, 1);
}

/* One packet, and nothing else that would start a handshake again. */
static void test_keygen_failure_is_retried(void)
{
    pair_t p;
    wg_mlkem768_ops_t flaky = test_mlkem768;
    flaky.public_key = flaky_public_key;
    atomic_store(&keygen_failures, 1);
    setup_down(&p, NO_MLKEM, WG_HANDSHAKE_MODE_HYBRID);
    p.side[0].dev->logger = (wg_logger_t){.log = count_errors};
    assert(wg_device_set_mlkem768(p.side[0].dev, &flaky, WG_HANDSHAKE_MODE_HYBRID) ==
           WG_OK);
    set_mode(&p, 0, WG_HANDSHAKE_MODE_HYBRID);
    for (int i = 0; i < 2; i++)
        assert(wg_device_up(p.side[i].dev) == WG_OK);
    send_packet(&p, 0, 1);
    assert(recv_packet(&p, 1, 2 * SOON_MS) == 1);
    assert(atomic_load(&keygen_logged) == 1);
    teardown(&p);
    PASS("a failed ML-KEM key generation is logged and retried");
}

static void test_arguments(void)
{
    pair_t p;
    wg_session_kind_t kind;
    wg_key_t stranger = {{1}};
    wg_mlkem768_ops_t partial = test_mlkem768;
    partial.decapsulate = NULL;

    setup_down(&p, NO_MLKEM, WG_HANDSHAKE_MODE_HYBRID);
    wg_device_t *dev = p.side[0].dev;
    const wg_key_t *peer = &p.side[1].pub;
    assert(wg_device_set_peer_handshake(dev, peer, WG_HANDSHAKE_MODE_HYBRID) ==
           WG_ERR_KEM);
    assert(wg_device_set_peer_handshake(dev, peer, WG_HANDSHAKE_MODE_HYBRID_REQUIRED) ==
           WG_ERR_KEM);
    assert(wg_device_set_peer_handshake(dev, peer, WG_HANDSHAKE_MODE_CLASSICAL) == WG_OK);
    assert(wg_device_set_peer_handshake(dev, peer, (wg_handshake_mode_t)9) ==
           WG_ERR_INVALID_ARGUMENT);
    assert(wg_device_set_peer_handshake(dev, &stranger, WG_HANDSHAKE_MODE_CLASSICAL) ==
           WG_ERR_PEER_NOT_FOUND);
    assert(wg_device_get_peer_session(dev, &stranger, &kind) == WG_ERR_PEER_NOT_FOUND);

    assert(wg_device_set_mlkem768(dev, &partial, WG_HANDSHAKE_MODE_HYBRID) ==
           WG_ERR_INVALID_ARGUMENT);
    assert(wg_device_set_mlkem768(dev, &test_mlkem768, WG_HANDSHAKE_MODE_HYBRID) ==
           WG_OK);

    /* Once up, it is too late. */
    assert(wg_device_up(dev) == WG_OK);
    assert(wg_device_set_mlkem768(dev, &test_mlkem768, WG_HANDSHAKE_MODE_HYBRID) ==
           WG_ERR_INVALID_ARGUMENT);
    teardown(&p);
    PASS("arguments");
}

/* Mode changes and status reads against running traffic, for the
 * sanitizers; then the tunnel must still come up hybrid. */
typedef struct {
    pair_t *p;
    int side;
    atomic_bool stop;
} churn_t;

/* As a rekey would. A hybrid session would otherwise outlast every change. */
static void start_handshake(pair_t *p, int i)
{
    struct wg_peer *peer = wg_device_lookup_peer(p->side[i].dev, p->side[i ^ 1].pub.key);
    pthread_rwlock_wrlock(&peer->handshake.lock);
    peer->handshake.last_sent_handshake_ns = 0;
    pthread_rwlock_unlock(&peer->handshake.lock);
    wg_send_handshake_initiation(peer, false);
}

static void *churn_modes(void *arg)
{
    churn_t *c = arg;
    unsigned n = 0;
    while (!atomic_load(&c->stop)) {
        wg_handshake_mode_t mode = (wg_handshake_mode_t)(n++ % 3);
        set_mode(c->p, c->side, mode);
        if (mode == WG_HANDSHAKE_MODE_CLASSICAL)
            start_handshake(c->p, c->side);
        (void)session(c->p, c->side);
        sleep_ms(1);
    }
    set_mode(c->p, c->side, WG_HANDSHAKE_MODE_HYBRID);
    return NULL;
}

static void *churn_traffic(void *arg)
{
    churn_t *c = arg;
    while (!atomic_load(&c->stop)) {
        send_packet(c->p, c->side, 1);
        (void)recv_packet(c->p, c->side, 1);
    }
    return NULL;
}

static int handshakes_started(pair_t *p)
{
    int n = 0;
    for (int i = 0; i < 2; i++)
        n += sent(p, i, WG_MESSAGE_INITIATION) + sent(p, i, WG_MESSAGE_HYBRID_INITIATION);
    return n;
}

static void test_churn(void)
{
    pair_t p;
    pthread_t modes[2], traffic[2];
    churn_t m[2] = {{.p = &p, .side = 0}, {.p = &p, .side = 1}};
    churn_t t[2] = {{.p = &p, .side = 0}, {.p = &p, .side = 1}};
    setup(&p, WG_HANDSHAKE_MODE_HYBRID, WG_HANDSHAKE_MODE_HYBRID);

    /* From a working session, so that every change has one to act on. */
    expect_transit(&p, 0, 1);
    expect_transit(&p, 1, 2);
    for (int i = 0; i < 2; i++)
        assert(pthread_create(&traffic[i], NULL, churn_traffic, &t[i]) == 0);

    /* One side at a time: many handshakes, as none cross. */
    assert(pthread_create(&modes[0], NULL, churn_modes, &m[0]) == 0);
    for (int ms = 0; ms < 20000 && handshakes_started(&p) < 50; ms += 10)
        sleep_ms(10);
    atomic_store(&m[0].stop, true);
    pthread_join(modes[0], NULL);
    assert(handshakes_started(&p) >= 50); /* or this tested nothing */

    /* Then both at once, where they do cross. */
    atomic_store(&m[0].stop, false);
    for (int i = 0; i < 2; i++)
        assert(pthread_create(&modes[i], NULL, churn_modes, &m[i]) == 0);
    sleep_ms(500);
    for (int i = 0; i < 2; i++) {
        atomic_store(&m[i].stop, true);
        pthread_join(modes[i], NULL);
    }
    for (int i = 0; i < 2; i++) {
        atomic_store(&t[i].stop, true);
        pthread_join(traffic[i], NULL);
    }

    /* From any state: both required, then a packet in each direction. The
     * first may have to wait out a handshake that crossed another. */
    for (int i = 0; i < 2; i++) {
        set_mode(&p, i, WG_HANDSHAKE_MODE_HYBRID_REQUIRED);
    }
    for (int i = 0; i < 2; i++) {
        /* Sent again while waiting: the queue of packets waiting for a
         * session may be full of the threads' and drop this one. */
        int got = -1;
        for (int ms = 0; ms < 20000 && got != 999; ms += 100) {
            send_packet(&p, i, 999);
            do {
                got = recv_packet(&p, i ^ 1, 100);
            } while (got != 999 && got != -1);
        }
        assert(got == 999);
        assert(session(&p, i) == WG_SESSION_HYBRID);
    }
    teardown(&p);
    PASS("mode changes during traffic");
}

int main(void)
{
    assert(wg_init() == WG_OK);
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("test_device_hybrid (ML-KEM: %s):\n",
           TEST_MLKEM768_IS_REAL ? "libsodium" : "stand-in");
    test_modes();
    test_upgrade(0);
    test_upgrade(1);
    test_require_on_running_tunnel();
    test_change_during_handshake(WG_HANDSHAKE_MODE_HYBRID);
    test_change_during_handshake(WG_HANDSHAKE_MODE_HYBRID_REQUIRED);
    test_require_on_both(WG_HANDSHAKE_MODE_HYBRID);
    test_require_on_both(WG_HANDSHAKE_MODE_CLASSICAL);
    test_change_before_initiation(WG_HANDSHAKE_MODE_HYBRID);
    test_change_before_initiation(WG_HANDSHAKE_MODE_HYBRID_REQUIRED);
    test_change_anywhere_in_handshake();
    test_change_before_timer_stops(WG_HANDSHAKE_MODE_HYBRID);
    test_change_before_timer_stops(WG_HANDSHAKE_MODE_HYBRID_REQUIRED);
    test_keygen_failure_is_retried();
    test_arguments();
    test_churn();
    return 0;
}
