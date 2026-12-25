/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE: assert() ends in the host's fatal hook.
 */

#ifndef WG_BARE_ASSERT_H
#define WG_BARE_ASSERT_H

_Noreturn void wg_bare_assert_fail(const char *expr, const char *file, int line);

#ifndef static_assert
#define static_assert _Static_assert
#endif

#endif /* WG_BARE_ASSERT_H */

/* Like the C library's, assert follows NDEBUG at each inclusion. */
#undef assert
#ifdef NDEBUG
#define assert(e) ((void)0)
#else
#define assert(e) ((e) ? (void)0 : wg_bare_assert_fail(#e, __FILE__, __LINE__))
#endif
