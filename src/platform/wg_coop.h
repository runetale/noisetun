/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * Cooperative threads: the pthread calls the library makes, on one OS
 * thread and without preemption.
 *
 * Built with WG_PLATFORM_COOP, every "thread" the library starts is a
 * fiber with its own stack. A fiber runs until it would block (a
 * contended lock, a condition wait, a join, sched_yield, a sleep), and
 * then the next one runs. Nothing runs in parallel and nothing is
 * interrupted, so this suits a host with one CPU and a polled main loop:
 * a kernel without a scheduler, or an event loop that must not block.
 *
 * The host's part:
 *   - Call wg_coop_yield() from its main loop. Each call lets every other
 *     fiber run once, up to the point where that fiber waits again.
 *   - In its own wg_tun_ops_t and wg_bind_ops_t, wait by calling
 *     wg_coop_yield() in a loop instead of blocking: a read or recv that
 *     blocks the OS thread stops every fiber.
 *
 * Included through platform/wg_platform.h, never directly.
 */

#ifndef WG_COOP_H
#define WG_COOP_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* On a hosted build the system's own declarations come first, so that a
 * later #include <pthread.h> in a source or a test is a no-op and cannot
 * collide with the names redirected below. */
#if defined(__has_include)
#if __has_include(<pthread.h>)
#include <pthread.h>
#endif
#if __has_include(<sched.h>)
#include <sched.h>
#endif
#if __has_include(<signal.h>)
#include <signal.h> /* declares pthread_kill with the system's pthread_t */
#endif
#if __has_include(<unistd.h>)
#include <unistd.h>
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct wg_coop_fiber wg_coop_fiber_t;
typedef wg_coop_fiber_t *wg_coop_thread_t;

typedef struct {
    int locked;
} wg_coop_mutex_t;

typedef struct {
    int readers;
    int writer;
} wg_coop_rwlock_t;

typedef struct {
    uint32_t seq; /* bumped by signal and broadcast */
    int clock;    /* clock that timedwait deadlines are read against */
} wg_coop_cond_t;

typedef int wg_coop_condattr_t; /* the clock id */
typedef int wg_coop_once_t;     /* 0 not run, 1 running, 2 done */

/* ── For the host ── */

/* Let every other fiber run once. Returns when control comes back round
 * to the caller. Safe to call from any fiber, and from host code that is
 * not a fiber (it is treated as the first one). */
void wg_coop_yield(void);

/* Stack size for fibers created after the call. The default is 256 KiB. */
void wg_coop_set_stack_size(size_t bytes);

/* Fibers that exist and have not been joined, not counting the host. */
int wg_coop_fiber_count(void);

/* ── The pthread subset, by its own names ── */

int wg_coop_thread_create(wg_coop_thread_t *out, const void *attr, void *(*start)(void *),
                          void *arg);
int wg_coop_thread_join(wg_coop_thread_t t, void **retval);

int wg_coop_mutex_init(wg_coop_mutex_t *m, const void *attr);
int wg_coop_mutex_destroy(wg_coop_mutex_t *m);
int wg_coop_mutex_lock(wg_coop_mutex_t *m);
int wg_coop_mutex_trylock(wg_coop_mutex_t *m);
int wg_coop_mutex_unlock(wg_coop_mutex_t *m);

int wg_coop_rwlock_init(wg_coop_rwlock_t *rw, const void *attr);
int wg_coop_rwlock_destroy(wg_coop_rwlock_t *rw);
int wg_coop_rwlock_rdlock(wg_coop_rwlock_t *rw);
int wg_coop_rwlock_wrlock(wg_coop_rwlock_t *rw);
int wg_coop_rwlock_tryrdlock(wg_coop_rwlock_t *rw);
int wg_coop_rwlock_trywrlock(wg_coop_rwlock_t *rw);
int wg_coop_rwlock_unlock(wg_coop_rwlock_t *rw);

int wg_coop_cond_init(wg_coop_cond_t *c, const wg_coop_condattr_t *attr);
int wg_coop_cond_destroy(wg_coop_cond_t *c);
int wg_coop_cond_signal(wg_coop_cond_t *c);
int wg_coop_cond_broadcast(wg_coop_cond_t *c);
int wg_coop_cond_wait(wg_coop_cond_t *c, wg_coop_mutex_t *m);
/* abstime is on the clock the condition was initialised with
 * (CLOCK_REALTIME unless wg_coop_condattr_setclock said otherwise). */
int wg_coop_cond_timedwait(wg_coop_cond_t *c, wg_coop_mutex_t *m,
                           const struct timespec *abstime);

int wg_coop_condattr_init(wg_coop_condattr_t *a);
int wg_coop_condattr_destroy(wg_coop_condattr_t *a);
int wg_coop_condattr_setclock(wg_coop_condattr_t *a, int clock_id);

int wg_coop_once(wg_coop_once_t *once, void (*fn)(void));

int wg_coop_sched_yield(void);
/* Yields until ns nanoseconds have passed on CLOCK_MONOTONIC. */
int wg_coop_sleep_ns(uint64_t ns);
int wg_coop_nanosleep(const struct timespec *req, struct timespec *rem);

#ifdef __cplusplus
}
#endif

/* ── Redirect the pthread names ──
 *
 * Object-like macros, so they also catch the names where they are used as
 * types or passed as function pointers. */

#define pthread_t          wg_coop_thread_t
#define pthread_mutex_t    wg_coop_mutex_t
#define pthread_rwlock_t   wg_coop_rwlock_t
#define pthread_cond_t     wg_coop_cond_t
#define pthread_condattr_t wg_coop_condattr_t
#define pthread_once_t     wg_coop_once_t

#undef PTHREAD_ONCE_INIT
#define PTHREAD_ONCE_INIT 0
#undef PTHREAD_MUTEX_INITIALIZER
#define PTHREAD_MUTEX_INITIALIZER {0}
#undef PTHREAD_RWLOCK_INITIALIZER
#define PTHREAD_RWLOCK_INITIALIZER {0, 0}
#undef PTHREAD_COND_INITIALIZER
#define PTHREAD_COND_INITIALIZER {0, CLOCK_REALTIME}

#define pthread_create wg_coop_thread_create
#define pthread_join   wg_coop_thread_join

#define pthread_mutex_init    wg_coop_mutex_init
#define pthread_mutex_destroy wg_coop_mutex_destroy
#define pthread_mutex_lock    wg_coop_mutex_lock
#define pthread_mutex_trylock wg_coop_mutex_trylock
#define pthread_mutex_unlock  wg_coop_mutex_unlock

#define pthread_rwlock_init      wg_coop_rwlock_init
#define pthread_rwlock_destroy   wg_coop_rwlock_destroy
#define pthread_rwlock_rdlock    wg_coop_rwlock_rdlock
#define pthread_rwlock_wrlock    wg_coop_rwlock_wrlock
#define pthread_rwlock_tryrdlock wg_coop_rwlock_tryrdlock
#define pthread_rwlock_trywrlock wg_coop_rwlock_trywrlock
#define pthread_rwlock_unlock    wg_coop_rwlock_unlock

#define pthread_cond_init      wg_coop_cond_init
#define pthread_cond_destroy   wg_coop_cond_destroy
#define pthread_cond_signal    wg_coop_cond_signal
#define pthread_cond_broadcast wg_coop_cond_broadcast
#define pthread_cond_wait      wg_coop_cond_wait
#define pthread_cond_timedwait wg_coop_cond_timedwait

#define pthread_condattr_init     wg_coop_condattr_init
#define pthread_condattr_destroy  wg_coop_condattr_destroy
#define pthread_condattr_setclock wg_coop_condattr_setclock

#define pthread_once wg_coop_once

#define sched_yield wg_coop_sched_yield

/* A real sleep would stop every fiber. */
#define usleep(us)          wg_coop_sleep_ns((uint64_t)(us) * 1000ULL)
#define sleep(s)            wg_coop_sleep_ns((uint64_t)(s) * 1000000000ULL)
#define nanosleep(req, rem) wg_coop_nanosleep((req), (rem))

#endif /* WG_COOP_H */
