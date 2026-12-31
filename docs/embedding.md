# Embedding noisetun

noisetun is a static library with a C API in `include/wireguard.h`. There are two ways to drive it.

| You have | Use |
|---|---|
| Your own TUN and UDP layers: a mesh client with ICE or relays, a userspace network stack, packet filtering | `wg_device_new(&dev, &tun_ops, &bind_ops, &logger)` with your own `wg_tun_ops_t` and `wg_bind_ops_t`, then `wg_uapi_set` / `wg_uapi_get` and `wg_device_up` |
| Only the TUN fd the platform gave you: Android's `VpnService`, an Apple Network Extension | `wg_tunnel_start(&t, tun_fd, settings, &logger)`, which uses noisetun's own TUN and UDP code |

Both are covered below. The platform notes at the end apply to either.

## Building from source without CMake

`CMakeLists.txt` is the reference build, but nothing in the sources depends on it. A build system that compiles the sources itself, such as a Zig `build.zig`, needs:

- **Sources:** the lines of `sources.txt` whose platform tag matches the target:
  - `all` everywhere
  - `posix` everywhere except Windows
  - `linux` on Linux and Android
  - `apple` on macOS, iOS, tvOS and visionOS
  - `windows` on Windows

  Read the file rather than copying the list, so that added or removed files follow automatically. Each line is `<path> <tag>`; lines that do not start with `src/` are comments.
- **Include paths:** `include/` and `src/`, plus libsodium's headers.
- **Defines:**

  | Target | Define |
  |---|---|
  | Linux (glibc or musl) | `_POSIX_C_SOURCE=200112L` (what CMake uses) or `_GNU_SOURCE` |
  | Android | `_GNU_SOURCE` (bionic declares `cpu_set_t` only with it) |
  | Apple platforms | `_DARWIN_C_SOURCE` |
  | Windows | `WIN32_LEAN_AND_MEAN` and `_WIN32_WINNT=0x0602` |

  Optional:
  - `WG_USE_OPENSSL=1`, with OpenSSL 3 linked, for the OpenSSL AEAD backend.
  - `WG_MEMORY_CONSTRAINED=1` to cap buffer pools on a platform where it is not the default (see Memory below).
  - Nothing else is required. The version is `WG_VERSION` in `wireguard.h`.
- **Language:** C17.
- **Link:**

  | Target | Libraries |
  |---|---|
  | All | libsodium |
  | POSIX | pthreads |
  | Windows | `ws2_32`, `ntdll`, `ole32`, `advapi32`, `synchronization` |
  | MinGW-w64 | also winpthreads, for `clock_gettime` and `nanosleep` (CMake links `libwinpthread.a` statically) |

  With `WG_USE_OPENSSL=1`, also OpenSSL's `libcrypto`.

CI compiles the Linux sources this way, straight from `sources.txt` without CMake, and links a test against them.

## Your own TUN and bind: `wg_device_new`

This is how a mesh VPN client with its own ICE/relay bind and TUN wrapper embeds noisetun: the client owns the sockets and the TUN, and noisetun does the WireGuard part.

- **`wg_tun_ops_t`:** read and write IP packets. On mobile the fd comes from the platform.
- **`wg_bind_ops_t`:** open, send, receive and close.
  - `open(ctx, port)` returns the port it bound (the device keeps it, so UAPI reports it and a rebind reuses it), 0 if the bind has no port of its own, or a negative value on error.
  - Because the bind creates the sockets, it is also where Android's `VpnService.protect()` belongs: call it on each socket before its first send.
- **Initialization:** `wg_device_new` calls `wg_init()` itself. It sets up libsodium and the constants every handshake starts from.
- **Configuration:** `wg_uapi_set` / `wg_uapi_get` speak the same text protocol as `wg(8)`.
- **Other calls:**
  - `wg_device_set_mlkem768` and `wg_device_set_peer_handshake` turn on the post-quantum hybrid handshake; see [hybrid-handshake.md](hybrid-handshake.md).
  - `wg_device_disable_roaming(dev)` keeps peers' configured endpoints on networks where replies come from addresses that cannot be reached back.
  - `wg_logger_default(level)` gives a stderr logger.

## Only a TUN fd: `wg_tunnel_*`

| Call | What it does |
|---|---|
| `wg_tunnel_start(&t, tun_fd, settings, &logger)` | `settings` is a UAPI set body. The tunnel owns `tun_fd` and closes it in `wg_tunnel_stop`, or in `wg_tunnel_start` if starting fails. On Apple platforms the utun fd belongs to the Network Extension, so pass `dup(fd)` if the extension may start the tunnel again. |
| `wg_tunnel_set` / `wg_tunnel_get` | Reconfigure it and read its state. |
| `wg_tunnel_bump_sockets(t)` | Reopen the UDP sockets after a network change, on the same port. |
| `wg_tunnel_socket_fd(t, AF_INET)` / `(t, AF_INET6)` | The sockets, for `VpnService.protect()`. Ask again after a port change or `wg_tunnel_bump_sockets`. |
| `wg_tunnel_disable_roaming(t)` | As `wg_device_disable_roaming`. |
| `wg_tunnel_stop(t)` | Stop the tunnel and close the fd and the sockets. |

## One OS thread: `WG_PLATFORM_COOP`

The library starts threads of its own: a TUN reader, a UDP receiver, a handshake worker, a rate-limiter sweep, and one per timer. On a host with one CPU and a polled main loop (a kernel without a scheduler, an event loop that must not block) build with `WG_PLATFORM_COOP` and they become fibers on the caller's thread instead. Nothing runs in parallel and nothing is preempted.

- **Build:** `-DWG_PLATFORM_COOP=ON` with CMake. Without CMake, define `WG_PLATFORM_COOP` and compile only the `all` lines of `sources.txt`; pthreads is not linked. The AEAD backend is libsodium (`WG_USE_OPENSSL` is not supported), and packets are encrypted and decrypted inline, without the crypto workers.
- **Drive it:** call `wg_coop_yield()` from the main loop. Each call lets every fiber run once, up to the point where it waits again. Calls into the library (`wg_device_up`, `wg_uapi_set`, `wg_device_close`, ...) yield by themselves while they wait.
- **Your TUN and bind must not block the thread.** When `read` or `recv` has nothing, loop on `wg_coop_yield()` until it does or until `cancel` was called. A call that blocks the OS thread stops every fiber, the timers included.
- **Stacks:** each fiber has its own, 256 KiB unless `wg_coop_set_stack_size()` is called before the device is created. A peer adds five timer fibers.
- **Targets:** x86-64 (System V) and AArch64. It still needs a C library: `malloc`, `clock_gettime`, and the socket-address headers. `WG_PLATFORM_BARE`, next, supplies them.

`src/platform/wg_coop.h` has the details. CI does not build this configuration yet; `cmake -DWG_PLATFORM_COOP=ON` builds the 16 tests that need no OS TUN or socket.

## No operating system: `WG_PLATFORM_BARE`

For a kernel, a UEFI image or firmware: `WG_PLATFORM_COOP` plus the C library functions the library and libsodium call, built on what the host hands over. The result is one archive that needs nothing from outside.

- **Build:** `scripts/build_bare.sh <libsodium source tree> [<output directory>]` writes `libnoisetun_bare.a`: the library, the part of libsodium it uses (15 files, portable C only), and `src/platform/bare/`. It ends by listing the symbols the archive still needs, which must be none. The default compiler is `zig cc -target x86_64-freestanding-none`; set `CC`, `AR` and `NM` for another, and put what your ABI needs in `CFLAGS` (`-mno-red-zone`, a code model, `-fpie`).
- **Start it:** fill in a `wg_bare_host_t` (`src/platform/bare/wg_bare.h`) and call `wg_bare_init()` before anything else. The host gives:
  - one memory region, which is the heap for every allocation;
  - a monotonic clock in nanoseconds;
  - the time since the Unix epoch, required: it must not fall behind across restarts, and it must advance as finely as the monotonic clock (see below);
  - random bytes fit for keys;
  - where a log line goes, and what to do on a fatal error.
- **Drive it** as any cooperative host: your TUN and bind, and `wg_coop_yield()` from the main loop.
- **Memory:** two connected devices with one peer each, passing a few packets, peak at 10 to 11 MiB of heap in the tests, fiber stacks included. That is a floor, not a size to give the heap: the packet pools grow with traffic, and they are capped only on iOS, on Android and with `WG_MEMORY_CONSTRAINED=1`. With that set, the test that drains the pools peaks near 81 MiB. `wg_bare_heap_peak()` reports what a run used.
- **What is left out:** the OS TUNs and binds, the UAPI socket server, `wg_tunnel_*`, and `wg_rwcancel`. `wg_uapi_set` and `wg_uapi_get` on a buffer are there. The default logger writes to the host's log hook. Floating-point `printf` conversions are not supported.
- **Vector code:** libsodium is built without its SSE and AVX implementations, so ChaCha20-Poly1305 is the portable C one (64-bit limbs where the compiler has a 128-bit integer).
- **Not from an interrupt handler:** the heap and the fibers take no locks. Poll the network card from the main loop and call the library there.
- **Calling convention:** the System V ABI as the compiler uses it: a 16-byte aligned stack at each call, the direction flag clear, and SSE enabled on x86-64. A fiber that overruns its stack is caught only at its next switch; there is no guard page.

**The wall clock matters.** A handshake initiation carries a timestamp, and a peer drops one that is not later than the last it accepted from the same key. A host that restarts with its clock back at zero cannot handshake again until the peer forgets it (a restart of the peer, or removing and adding the key). Give `realtime_ns` a clock that survives restarts: an RTC, UEFI `GetTime`, or a counter kept in non-volatile storage. Timed waits read the same clock, so read the source once at start and add the monotonic time since, rather than return a value that steps once a second.

**Testing:** `scripts/test_bare.sh <libsodium source tree>` builds the archive and links 21 of the library's tests, and one for the bare C library itself, against it with no C library. Each runs as a Linux x86-64 process that makes system calls only (`tests/bare/bare_linux.c`), reports the heap it used, and fails if it returns with anything not freed. Set `RUN` to run them elsewhere, for example `RUN="qemu-x86_64"`. CI does not run this yet.

## Platform notes

### Memory

A Network Extension on iOS is stopped at about 50 MB. iOS builds therefore bound the data path, as wireguard-go's `queueconstants_ios.go` does (defined in `wg_constants.h`):

- queues of 1024 packets
- at most 1024 packet buffers per direction (a thread that needs one more waits for one to come back)
- 1700-byte buffers, since utun hands over one packet per read and there is no UDP coalescing

Android builds use queues of 1024 and at most 4096 buffers. `WG_MEMORY_CONSTRAINED=1` applies the caps elsewhere; the buffer size stays at 64 KB there, because Linux GSO/GRO needs it.

### iOS

- The SDK has no utun control API, so noisetun cannot create a utun there. `wg_tun_darwin_create` returns `WG_ERR_TUN`, and only the fd path is built.
- The app finds the utun fd the way WireGuardKit does. It looks for the socket whose peer is the `com.apple.net.utun_control` kernel control, calling `getpeername` and `CTLIOCGINFO` on each candidate fd.
- `os_sync_wait_on_address` is used from iOS 17.4 on and checked at run time, so older releases work.

### Android

- Build with the NDK toolchain and `_GNU_SOURCE`.
- Worker threads are not pinned to cores.
- `VpnService.Builder.establish()` gives the TUN; pass `detachFd()`.
