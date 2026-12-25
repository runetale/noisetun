/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * Cooperative threads — implementation. See wg_coop.h.
 *
 * All state here is touched from one OS thread and never from an
 * interrupt, so none of it is atomic or locked.
 */

#ifdef WG_PLATFORM_COOP

#include "platform/wg_coop.h"

#include <stdlib.h>
#include <string.h>

/* ────────────────────────────────────────
 * Context switch
 *
 * wg_coop_switch(from, to) stores the callee-saved registers and the
 * stack pointer in *from, loads them from *to, and returns on the new
 * stack. Everything else is caller-saved, and the compiler has already
 * spilled it around the call.
 * ──────────────────────────────────────── */

#if defined(__APPLE__)
#define WG_COOP_SYM(name) "_" #name
#else
#define WG_COOP_SYM(name) #name
#endif

#if defined(__x86_64__) && !defined(_WIN32)

/* System V: rbx, rbp, r12-r15, rsp. The return address is on the stack. */
typedef struct {
    uint64_t rbx, rbp, r12, r13, r14, r15, rsp;
} wg_coop_ctx_t;

__asm__(".text\n"
        ".globl " WG_COOP_SYM(wg_coop_switch) "\n" WG_COOP_SYM(
            wg_coop_switch) ":\n"
                            "    movq %rbx, 0(%rdi)\n"
                            "    movq %rbp, 8(%rdi)\n"
                            "    movq %r12, 16(%rdi)\n"
                            "    movq %r13, 24(%rdi)\n"
                            "    movq %r14, 32(%rdi)\n"
                            "    movq %r15, 40(%rdi)\n"
                            "    movq %rsp, 48(%rdi)\n"
                            "    movq 0(%rsi), %rbx\n"
                            "    movq 8(%rsi), %rbp\n"
                            "    movq 16(%rsi), %r12\n"
                            "    movq 24(%rsi), %r13\n"
                            "    movq 32(%rsi), %r14\n"
                            "    movq 40(%rsi), %r15\n"
                            "    movq 48(%rsi), %rsp\n"
                            "    ret\n");

static void ctx_prepare(wg_coop_ctx_t *ctx, void *stack_top, void (*entry)(void))
{
    /* After the first `ret` into entry, rsp must look as it does just
     * after a call: 8 below a 16-byte boundary. */
    uint64_t *sp = (uint64_t *)stack_top;
    *--sp = 0;                          /* entry never returns */
    *--sp = (uint64_t)(uintptr_t)entry; /* popped by ret */
    memset(ctx, 0, sizeof(*ctx));
    ctx->rsp = (uint64_t)(uintptr_t)sp;
}

#elif defined(__aarch64__)

/* AAPCS64: x19-x28, x29 (fp), x30 (lr), sp, and the low halves of v8-v15. */
typedef struct {
    uint64_t x[12]; /* x19..x30 */
    uint64_t sp;
    uint64_t d[8]; /* d8..d15 */
} wg_coop_ctx_t;

__asm__(".text\n"
        ".globl " WG_COOP_SYM(
            wg_coop_switch) "\n"
                            ".p2align 2\n" WG_COOP_SYM(
                                wg_coop_switch) ":\n"
                                                "    stp x19, x20, [x0, #0]\n"
                                                "    stp x21, x22, [x0, #16]\n"
                                                "    stp x23, x24, [x0, #32]\n"
                                                "    stp x25, x26, [x0, #48]\n"
                                                "    stp x27, x28, [x0, #64]\n"
                                                "    stp x29, x30, [x0, #80]\n"
                                                "    mov x9, sp\n"
                                                "    str x9, [x0, #96]\n"
                                                "    stp d8, d9, [x0, #104]\n"
                                                "    stp d10, d11, [x0, #120]\n"
                                                "    stp d12, d13, [x0, #136]\n"
                                                "    stp d14, d15, [x0, #152]\n"
                                                "    ldp x19, x20, [x1, #0]\n"
                                                "    ldp x21, x22, [x1, #16]\n"
                                                "    ldp x23, x24, [x1, #32]\n"
                                                "    ldp x25, x26, [x1, #48]\n"
                                                "    ldp x27, x28, [x1, #64]\n"
                                                "    ldp x29, x30, [x1, #80]\n"
                                                "    ldr x9, [x1, #96]\n"
                                                "    mov sp, x9\n"
                                                "    ldp d8, d9, [x1, #104]\n"
                                                "    ldp d10, d11, [x1, #120]\n"
                                                "    ldp d12, d13, [x1, #136]\n"
                                                "    ldp d14, d15, [x1, #152]\n"
                                                "    ret\n");

static void ctx_prepare(wg_coop_ctx_t *ctx, void *stack_top, void (*entry)(void))
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->x[11] = (uint64_t)(uintptr_t)entry; /* x30: where ret goes */
    ctx->sp = (uint64_t)(uintptr_t)stack_top;
}

#else
#error "WG_PLATFORM_COOP: no context switch for this architecture"
#endif

void wg_coop_switch(wg_coop_ctx_t *from, const wg_coop_ctx_t *to);

/* ────────────────────────────────────────
 * Fibers
 * ──────────────────────────────────────── */

#define WG_COOP_DEFAULT_STACK (256u * 1024u)
#define WG_COOP_MIN_STACK     (16u * 1024u)
#define WG_COOP_CANARY        0x57474346u /* "WGCF" */

struct wg_coop_fiber {
    wg_coop_ctx_t ctx;
    struct wg_coop_fiber *next; /* ring, in run order */
    struct wg_coop_fiber *prev;
    void *(*start)(void *);
    void *arg;
    void *retval;
    void *stack; /* lowest address; NULL for the host */
    int done;
};

/* The host's own context: whoever calls in first, on the stack it came
 * with. It is never done and never freed, so the ring is never empty. */
static struct wg_coop_fiber g_host = {.next = &g_host, .prev = &g_host};
static struct wg_coop_fiber *g_current = &g_host;
static size_t g_stack_size = WG_COOP_DEFAULT_STACK;
static int g_fiber_count;

static void check_canary(const struct wg_coop_fiber *f)
{
    /* A fiber that ran off the bottom of its stack has already written
     * over someone else's memory; stop here rather than run on. */
    if (f->stack && *(const uint32_t *)f->stack != WG_COOP_CANARY)
        abort();
}

void wg_coop_yield(void)
{
    struct wg_coop_fiber *from = g_current;
    struct wg_coop_fiber *to = from->next;

    while (to->done && to != from)
        to = to->next;
    if (to == from)
        return;

    check_canary(from);
    g_current = to;
    wg_coop_switch(&from->ctx, &to->ctx);
}

static void fiber_entry(void)
{
    struct wg_coop_fiber *self = g_current;

    self->retval = self->start(self->arg);
    self->done = 1;
    /* The stack is still in use, so the joiner frees it. Never runs
     * again: wg_coop_yield skips fibers that are done. */
    for (;;)
        wg_coop_yield();
}

void wg_coop_set_stack_size(size_t bytes)
{
    if (bytes < WG_COOP_MIN_STACK)
        bytes = WG_COOP_MIN_STACK;
    g_stack_size = (bytes + 15u) & ~(size_t)15u;
}

int wg_coop_fiber_count(void)
{
    return g_fiber_count;
}

int wg_coop_thread_create(wg_coop_thread_t *out, const void *attr, void *(*start)(void *),
                          void *arg)
{
    (void)attr;

    struct wg_coop_fiber *f = calloc(1, sizeof(*f));
    if (!f)
        return EAGAIN;
    /* malloc aligns to at least 16 on the targets above. */
    f->stack = malloc(g_stack_size);
    if (!f->stack) {
        free(f);
        return EAGAIN;
    }
    *(uint32_t *)f->stack = WG_COOP_CANARY;
    f->start = start;
    f->arg = arg;

    uintptr_t top = ((uintptr_t)f->stack + g_stack_size) & ~(uintptr_t)15u;
    ctx_prepare(&f->ctx, (void *)top, fiber_entry);

    /* Last in the current round: just before whoever is running. */
    f->next = g_current;
    f->prev = g_current->prev;
    g_current->prev->next = f;
    g_current->prev = f;
    g_fiber_count++;

    *out = f;
    return 0;
}

int wg_coop_thread_join(wg_coop_thread_t t, void **retval)
{
    if (!t || t == g_current)
        return EINVAL;
    while (!t->done)
        wg_coop_yield();
    if (retval)
        *retval = t->retval;
    check_canary(t);
    t->prev->next = t->next;
    t->next->prev = t->prev;
    g_fiber_count--;
    free(t->stack);
    free(t);
    return 0;
}

/* ────────────────────────────────────────
 * Mutex
 *
 * Nothing preempts, so taking a free lock is a plain store. A lock is
 * only ever found held when its owner yielded while holding it.
 * ──────────────────────────────────────── */

int wg_coop_mutex_init(wg_coop_mutex_t *m, const void *attr)
{
    (void)attr;
    m->locked = 0;
    return 0;
}

int wg_coop_mutex_destroy(wg_coop_mutex_t *m)
{
    (void)m;
    return 0;
}

int wg_coop_mutex_lock(wg_coop_mutex_t *m)
{
    while (m->locked)
        wg_coop_yield();
    m->locked = 1;
    return 0;
}

int wg_coop_mutex_trylock(wg_coop_mutex_t *m)
{
    if (m->locked)
        return EBUSY;
    m->locked = 1;
    return 0;
}

int wg_coop_mutex_unlock(wg_coop_mutex_t *m)
{
    m->locked = 0;
    return 0;
}

/* ────────────────────────────────────────
 * Read-write lock
 * ──────────────────────────────────────── */

int wg_coop_rwlock_init(wg_coop_rwlock_t *rw, const void *attr)
{
    (void)attr;
    rw->readers = 0;
    rw->writer = 0;
    return 0;
}

int wg_coop_rwlock_destroy(wg_coop_rwlock_t *rw)
{
    (void)rw;
    return 0;
}

int wg_coop_rwlock_rdlock(wg_coop_rwlock_t *rw)
{
    while (rw->writer)
        wg_coop_yield();
    rw->readers++;
    return 0;
}

int wg_coop_rwlock_wrlock(wg_coop_rwlock_t *rw)
{
    while (rw->writer || rw->readers)
        wg_coop_yield();
    rw->writer = 1;
    return 0;
}

int wg_coop_rwlock_tryrdlock(wg_coop_rwlock_t *rw)
{
    if (rw->writer)
        return EBUSY;
    rw->readers++;
    return 0;
}

int wg_coop_rwlock_trywrlock(wg_coop_rwlock_t *rw)
{
    if (rw->writer || rw->readers)
        return EBUSY;
    rw->writer = 1;
    return 0;
}

int wg_coop_rwlock_unlock(wg_coop_rwlock_t *rw)
{
    if (rw->writer)
        rw->writer = 0;
    else if (rw->readers > 0)
        rw->readers--;
    return 0;
}

/* ────────────────────────────────────────
 * Condition variable
 *
 * A waiter remembers seq and yields until it changes. Signal wakes every
 * waiter, which POSIX allows: callers recheck their predicate.
 * ──────────────────────────────────────── */

int wg_coop_condattr_init(wg_coop_condattr_t *a)
{
    *a = CLOCK_REALTIME;
    return 0;
}

int wg_coop_condattr_destroy(wg_coop_condattr_t *a)
{
    (void)a;
    return 0;
}

int wg_coop_condattr_setclock(wg_coop_condattr_t *a, int clock_id)
{
    *a = clock_id;
    return 0;
}

int wg_coop_cond_init(wg_coop_cond_t *c, const wg_coop_condattr_t *attr)
{
    c->seq = 0;
    c->clock = attr ? *attr : CLOCK_REALTIME;
    return 0;
}

int wg_coop_cond_destroy(wg_coop_cond_t *c)
{
    (void)c;
    return 0;
}

int wg_coop_cond_signal(wg_coop_cond_t *c)
{
    c->seq++;
    return 0;
}

int wg_coop_cond_broadcast(wg_coop_cond_t *c)
{
    c->seq++;
    return 0;
}

int wg_coop_cond_wait(wg_coop_cond_t *c, wg_coop_mutex_t *m)
{
    uint32_t seq = c->seq;

    wg_coop_mutex_unlock(m);
    do {
        wg_coop_yield();
    } while (c->seq == seq);
    wg_coop_mutex_lock(m);
    return 0;
}

static int deadline_passed(int clock_id, const struct timespec *abstime)
{
    struct timespec now;

    clock_gettime((clockid_t)clock_id, &now);
    if (now.tv_sec != abstime->tv_sec)
        return now.tv_sec > abstime->tv_sec;
    return now.tv_nsec >= abstime->tv_nsec;
}

int wg_coop_cond_timedwait(wg_coop_cond_t *c, wg_coop_mutex_t *m,
                           const struct timespec *abstime)
{
    uint32_t seq = c->seq;
    int rc = 0;

    wg_coop_mutex_unlock(m);
    /* Yield at least once even when the deadline has already passed, so
     * a caller that loops on a short timeout cannot starve the rest. */
    for (;;) {
        wg_coop_yield();
        if (c->seq != seq)
            break;
        if (deadline_passed(c->clock, abstime)) {
            rc = ETIMEDOUT;
            break;
        }
    }
    wg_coop_mutex_lock(m);
    return rc;
}

/* ────────────────────────────────────────
 * Once, yield, sleep
 * ──────────────────────────────────────── */

int wg_coop_once(wg_coop_once_t *once, void (*fn)(void))
{
    while (*once == 1) /* another fiber is inside fn and yielded */
        wg_coop_yield();
    if (*once == 0) {
        *once = 1;
        fn();
        *once = 2;
    }
    return 0;
}

int wg_coop_sched_yield(void)
{
    wg_coop_yield();
    return 0;
}

int wg_coop_sleep_ns(uint64_t ns)
{
    struct timespec start, now;

    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        wg_coop_yield();
        clock_gettime(CLOCK_MONOTONIC, &now);
        uint64_t elapsed = (uint64_t)(now.tv_sec - start.tv_sec) * 1000000000ULL +
                           (uint64_t)now.tv_nsec - (uint64_t)start.tv_nsec;
        if (elapsed >= ns)
            return 0;
    }
}

int wg_coop_nanosleep(const struct timespec *req, struct timespec *rem)
{
    if (req->tv_sec < 0 || req->tv_nsec < 0 || req->tv_nsec >= 1000000000L) {
        errno = EINVAL;
        return -1;
    }
    wg_coop_sleep_ns((uint64_t)req->tv_sec * 1000000000ULL + (uint64_t)req->tv_nsec);
    if (rem) {
        rem->tv_sec = 0;
        rem->tv_nsec = 0;
    }
    return 0;
}

#else /* !WG_PLATFORM_COOP */

/* ISO C wants a declaration in every translation unit. */
typedef int wg_coop_unused_t;

#endif /* WG_PLATFORM_COOP */
