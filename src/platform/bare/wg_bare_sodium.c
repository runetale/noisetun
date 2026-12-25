/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE: what stands in for libsodium's sodium/core.c and
 * randombytes/, which a build with no C library leaves out.
 *
 * sodium/core.c readies every primitive libsodium has, so it would pull in
 * all of them; only those the library uses are built here
 * (scripts/build_bare.sh has the list). randombytes/ reads the operating
 * system's random source; here the bytes come from the host.
 */

#ifdef WG_PLATFORM_BARE

#include "wg_bare_internal.h"

#include <sodium.h>

/* From libsodium's private/implementations.h and runtime.h. Each picks the
 * fastest implementation that was compiled in and that the CPU can run. */
int _sodium_runtime_get_cpu_features(void);
int _crypto_onetimeauth_poly1305_pick_best_implementation(void);
int _crypto_scalarmult_curve25519_pick_best_implementation(void);
int _crypto_stream_chacha20_pick_best_implementation(void);

static int g_sodium_ready;

int wg_bare_sodium_init(void)
{
    if (!g_sodium_ready) {
        _sodium_runtime_get_cpu_features();
        _crypto_onetimeauth_poly1305_pick_best_implementation();
        _crypto_scalarmult_curve25519_pick_best_implementation();
        _crypto_stream_chacha20_pick_best_implementation();
        g_sodium_ready = 1;
    }
    return 0;
}

/* 0 the first time, 1 after, as libsodium's own. wg_bare_init() has
 * normally run it already. */
int sodium_init(void)
{
    int was_ready = g_sodium_ready;
    wg_bare_sodium_init();
    return was_ready;
}

void sodium_misuse(void)
{
    wg_bare_fatal("noisetun: libsodium misuse");
}

void randombytes_buf(void *const buf, const size_t size)
{
    wg_bare_random(buf, size);
}

/* A value below upper_bound, each equally likely: values under
 * 2^32 mod upper_bound are drawn again, as libsodium does. */
uint32_t randombytes_uniform(const uint32_t upper_bound)
{
    uint32_t min, r;

    if (upper_bound < 2)
        return 0;
    min = (1U + ~upper_bound) % upper_bound;
    do {
        wg_bare_random(&r, sizeof(r));
    } while (r < min);
    return r % upper_bound;
}

#else /* !WG_PLATFORM_BARE */

typedef int wg_bare_sodium_unused; /* ISO C forbids an empty translation unit */

#endif /* WG_PLATFORM_BARE */
