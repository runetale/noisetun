/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE: the library with no operating system and no C library
 * under it (a kernel, a UEFI image, firmware). It is WG_PLATFORM_COOP plus
 * the few C library functions the library calls, built on what the host
 * hands over here: one memory region, two clocks, random bytes, and where
 * log lines and fatal errors go.
 *
 * The host calls wg_bare_init() once, before any other library call, then
 * drives the library as any WG_PLATFORM_COOP host does: wg_coop_yield()
 * from its main loop. See docs/embedding.md.
 */

#ifndef WG_BARE_H
#define WG_BARE_H

#include <stddef.h>
#include <stdint.h>

typedef struct wg_bare_host {
    /* The heap: every allocation the library makes comes from here, and
     * nothing else does. The library never returns it. */
    void *heap;
    size_t heap_len;

    /* Nanoseconds from a clock that never goes back. Required. */
    uint64_t (*monotonic_ns)(void *ctx);

    /* Nanoseconds since the Unix epoch. Required. Two things read it:
     *
     * - Handshake initiations carry this time, and a peer rejects one that
     *   is not later than the last it accepted from the same key. Across a
     *   restart the value must therefore not fall behind what was sent
     *   before, or the host cannot handshake until the peer forgets it.
     * - Timed waits (a queue pop with a timeout, a condition wait) take
     *   their deadlines from it, so it must advance as finely as the
     *   monotonic clock does. A clock chip read on every call, which steps
     *   once a second, is not enough.
     *
     * Read the wall clock once at start (an RTC, UEFI GetTime) and return
     * that plus the monotonic time since. A host with no wall clock at all
     * may pass its monotonic clock here, and then owns the first point. */
    uint64_t (*realtime_ns)(void *ctx);

    /* Fills buf with len bytes fit for keys (RDRAND, a hardware RNG, a
     * seeded CSPRNG). Required: keys and nonces come from it. */
    void (*random)(void *ctx, void *buf, size_t len);

    /* One log line, not NUL-terminated and without a newline. NULL drops
     * the default logger's output. */
    void (*log)(void *ctx, const char *line, size_t len);

    /* Called for abort(), a failed assert and libsodium misuse; msg is
     * NUL-terminated. It must not return. NULL: the library stops in a
     * loop. */
    void (*fatal)(void *ctx, const char *msg);

    void *ctx;
} wg_bare_host_t;

/* Stores *host (the caller's copy can go) and readies the heap and
 * libsodium. Returns 0, or -1 if a required member is missing or the heap
 * is too small to use. */
int wg_bare_init(const wg_bare_host_t *host);

/* Bytes of the heap now in use, and the most that ever were. */
size_t wg_bare_heap_used(void);
size_t wg_bare_heap_peak(void);

/* Writes one line through the host's log hook. */
void wg_bare_log(const char *line, size_t len);

#endif /* WG_BARE_H */
