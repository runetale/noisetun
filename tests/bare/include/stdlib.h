/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE test host: the library's <stdlib.h>, plus what only the
 * tests call (tests/bare/bare_linux.c).
 */

#ifndef WG_BARE_TEST_STDLIB_H
#define WG_BARE_TEST_STDLIB_H

#include_next <stdlib.h>

_Noreturn void exit(int status);
char *getenv(const char *name);

#endif /* WG_BARE_TEST_STDLIB_H */
