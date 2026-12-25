/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2025-2026 Runetale Inc.
 * Copyright (C) 2025-2026 gx14ac
 *
 * WG_PLATFORM_BARE: errno and the codes the library uses (Linux values).
 * One errno for the whole image: fibers share it, as they share the CPU.
 */

#ifndef WG_BARE_ERRNO_H
#define WG_BARE_ERRNO_H

extern int errno;

#define ENOENT       2
#define EINTR        4
#define EIO          5
#define EBADF        9
#define EAGAIN       11
#define EWOULDBLOCK  EAGAIN
#define ENOMEM       12
#define EACCES       13
#define EFAULT       14
#define EBUSY        16
#define EEXIST       17
#define EINVAL       22
#define ENOSPC       28
#define EPIPE        32
#define ERANGE       34
#define EDEADLK      35
#define ENOSYS       38
#define ENOTSUP      95
#define EOPNOTSUPP   95
#define EAFNOSUPPORT 97
#define ENOBUFS      105
#define ETIMEDOUT    110
#define ECANCELED    125

#endif /* WG_BARE_ERRNO_H */
