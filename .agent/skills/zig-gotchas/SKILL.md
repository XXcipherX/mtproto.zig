---
name: MTProto Proxy Zig Gotchas
description: Critical Zig-specific execution gotchas, profiling, stability fixes, and development conventions for this project.
---

# Zig Gotchas and Stability Notes

This file tracks practical pitfalls and current runtime constraints for `mtproto.zig`.

Use stable Zig 0.17.1. Build modes are `std.lang.Optimize` values
`debug`/`safe`/`fast`/`small`; target fields come from `builtin.target`.
Repeat array elements with `@splat`, specifying the array type when there is
no result context. Use `@backingInt`/`@fromBackingInt` for enums,
`allocator.print` for allocated formatting, and `std.ArrayList` for explicitly
allocated lists. Build run steps use `addPassthruArgs` and `addFileArg2`.
Pass the WEB bridge compiler as `LazyPath.zig_exe` through its `--zig` argument.
Do not freeze `b.graph.zig_exe` or a cloned environment into the configure cache:
GitHub setup paths change across runners, while the cached graph is reused.

Use `std.mem.print` for formatting into caller-owned buffers and the `find`,
`findScalar`, `findScalarLast`, `findAny`, and `findAnyPos` memory search APIs.
Use `std.Io.Dir.path` and `std.Io.Dir.max_path_bytes` for filesystem helpers.
Use `@memmove` for copies that may overlap; prove equal source/destination
element counts and retain the existing bounds and ordering. Unlike the old
copy helpers, two slices passed to `@memmove` must have equal lengths.

Zig 0.17 `@bitCast` uses logical bits, independent of native memory order.
At the IPv4 sockaddr boundary, use native-endian `readInt` and `mem.toBytes`;
wire integers still use their explicit protocol endian. Crypto uses byte
vectors for XOR on either endian without logical array/integer
conversions on the per-block CBC path.
Never use an array/integer logical bitcast to reinterpret OS socket memory.

## Current Architecture Baseline

- Relay core is Linux `epoll`, worker-local and single-threaded on each hot path. Default `workers=1`; optional workers use distinct reuseport listeners and epoll/timer/control fds.
- The large `EventLoop` container is heap-allocated and initialized in place; shared fixed subnet/replay tables live in one process allocation. Returning either by value can overflow the Debug daemon stack. Worker connection pools partition the process slot/deadline capacity, but slot indices are worker-local; `ConnectionSlot` objects are heap-created on demand. Epoll payloads carry index/generation/role directly; do not reintroduce an fd hash map.
- `src/proxy/proxy.zig` owns orchestration; `connection.zig` owns slot reset/wipe paths, `connection_pool.zig` owns generation tokens, `timeout_policy.zig` calculates deadlines from narrow inputs, and `deadline_queue.zig` owns only heap ordering/index updates. Do not put timerfd policy into the heap or import `EventLoop` from those modules.
- `middle_proxy_handshake.zig` only prepares KDF keys and outgoing frames. `MiddleProxyTransport` owns nonce/auth framing, CBC/sequence state, and bounded nonblocking frame parsing; the cold slot embeds it until authentication transfers state once to `MiddleProxyContext`. Keep fd/epoll ownership, socket address queries, the versioned-secret lock, deadlines, fallback, and phase transitions in `EventLoop`. The caller must wipe KDF outputs and frame scratch even on fallback/error paths.
- Production release/deploy builds default to `fast` + PIE (`dataplane_safety=false`). Opt into `safe` + PIE with `-Ddataplane_safety=true` when requesting `fast`; this also applies to the E2E/stress proxy, while other optimize modes and bench/soak retain their requested mode. The bare build still defaults to `debug`. Docker, Make and the source installer expose `DATAPLANE_SAFETY=false` by default. Security fuzzing, ThreadSanitizer and Valgrind must retain their explicit `safe` modes.
- The Valgrind profile must use a baseline-CPU safe build plus `--max-stackframe=8388608`, including on the Ubuntu 26.04 runner. Baseline keeps the probe independent of Valgrind support for host-specific instructions such as SHA-NI; the proxy's legitimate multi-MiB initialization frame otherwise looks like a stack switch and creates false invalid-access reports.
- Non-blocking writes are queue-based (`MessageQueue`) and flushed with `writev`.
- FakeTLS S2C batches up to 32 header/payload pairs in the existing 64-iovec limit. `writevSlotFd` charges the shared event budget; partial or blocked sends copy the exact suffix through atomic `MessageQueue.appendParts`, which reserves all pool/managed blocks before tail mutation. Stack headers must never outlive the batch call; a successfully written kernel prefix cannot be rolled back after allocation failure, so the caller still closes on error.
- Cap S2C FakeTLS application payloads in the encoder at `max_tls_plaintext_size - 17` (16367), including when DRS is disabled or has ramped to full size. Do not lower shared TLS constants or rewrite the DRS state machine for this heuristic. TLS 1.3 ciphertext length `0x4000` is legal; the cap only removes that repeated FakeTLS bulk length and does not prove traffic indistinguishability.
- `MessageQueue` has intrusive page-sized storage blocks from a capped worker-local pool and a 4 MiB pending-byte cap; aggregate managed memory remains bounded by the original process limit. Queue overflow is a close-worthy backpressure signal.
- Runtime discovery runs in a joinable updater thread during startup without blocking on discovery when MiddleProxy or masking resolution is active; shutdown is cooperative, DNS/HTTPS/curl tasks are canceled in their owning thread, and endpoint probes run in cancellable batches of at most four sockets.
- Keep `SIGINT`/`SIGTERM` cleanup out of async signal context. `runtime/signals.zig` owns the bridge: its production handler may only notify the non-blocking `eventfd`; with multiple workers one control thread reads that fd and broadcasts to distinct worker eventfds. Allocator, socket, epoll, listener, and updater cleanup belongs to event-loop/defer paths. The first notification disables listener interest and begins the configured graceful drain; accepts must never resume while `shutting_down`, and another notification or the deadline force-closes remaining slots. The signal bridge must outlive every runtime worker and is dismantled only after the updater is joined. Do not permanently block these signals process-wide for `signalfd`: Zig 0.17's POSIX child-spawn path preserves the caller's signal mask across `exec`, which would also block `std.process` cancellation signals in curl fallback children.
- Zig 0.17 `Io.Future.cancel` and `Io.Group.cancel` are not thread-safe, while `Io.Select.cancel` is explicitly thread-safe. Runtime discovery nevertheless keeps cancellation with the Select owner because its tasks borrow scope-local buffers and arguments; `Select.cancel()` must be drained until `null` so late successful tasks cannot leak allocated results.
- High-level file/DNS/HTTPS/WEB helpers borrow `main(init).io`; `ProxyState` and WEB DNS cache join their OS threads before the application-owned backend is deinitialized. Do not create a new `Io.Threaded` for each helper call or pass the borrowed handle past shutdown. The Linux epoll/timerfd/eventfd path, direct logging, monotonic clock, and per-thread DRBG remain separate.
- Keep the dedicated `Io.Threaded` in the WEB child-process signal-mask test: it is initialized only after TERM is blocked so its workers inherit the mask being tested; `std.testing.io` might have workers created earlier with a different mask.
- Before Zig 0.17's resolver reads `/etc/resolv.conf`, enforce nonzero final `attempts`, its `HostName.max_len` search buffer (254 bytes in Zig 0.17), its 512-byte line bound, and the 253-byte DNS wire-name limit for the base host plus any applied search suffix.
- Native DNS must drain concurrently with HostName.lookup: installed Zig 0.17 Threaded hosts/DNS loops use blocking `Queue.putOne` without the capacity-16 limit suggested by the API comment. Use `Io.concurrent`, never an inline-capable `async` fallback, and keep the Future owner in the same scope as the borrowed queue/hostname. Use cancelable `getOne` so updater stop can cancel the consumer; its defer must cancel/join the producer. Only the producer may close the queue while lookup runs. After OOM, drain without further allocations, join, then return OutOfMemory; producer failures must discard partial address lists. Pass functions with concrete parameter types to concurrent (ArgsTuple rejects anytype parameters).

Do not reintroduce thread-per-connection or blocking relay loops.

## Logging Gotchas

- `std.log.defaultLog` can serialize on global stderr lock and hurt throughput under load.
- Project uses custom lock-free `logFn` in `src/main.zig`.
- Left-align standard log level names to Zig's longest built-in label (`warning`), then print ` (scope):` and exactly one separator space. This aligns the left edge, scope, and message columns for every level within any scope without enumerating or constraining scope names; keep message text free of manual leading padding.
- Keep hot-path logging minimal (`debug` only where needed, avoid noisy per-packet logs).
- Guard WEB pause tracking with `runtime_io.logEnabled(.debug, .web)` before clock
  reads or counter updates. Runtime log filtering happens inside the logger and
  cannot prevent evaluation of expensive log arguments. Saturate diagnostics and
  report state transitions/periodic waits rather than every readiness sync.
- WEB lifetime diagnostic totals (`rx_passes`, stalls, received bytes and session DATA totals) use saturating addition. Flow-control windows and bounded batch/session counts retain their protocol semantics; never let diagnostic overflow introduce fast illegal behavior.
- Do not force global `.log_level = .debug` in production builds.
- The authenticated `valid FakeTLS ClientHello` debug line includes the real client IP (without its ephemeral source port) from `slot.peer_addr`; keep this address-bearing diagnostic at debug level and never move it into normal production logs.
- Mask-relay close diagnostics keep the initial classification in `mask_cause`; the later `reason` is only the relay termination. Preserve the distinction between expected `web_carrier`, routing failures, structural FakeTLS failures, secret mismatch, clock skew, and replay. Authentication failures must be classified during the original constant-time secret scan, not by recomputing HMAC for logging. For `timestamp_skew`, retain the original signed `skew_s` calculation (`server - client`) alongside the cause instead of trying to reconstruct it after authentication material has been wiped.
- Startup output redacts user secrets and connection links by default. Prefer `--print-links`, whose one-shot path must return after config parsing and before daemon signal/listener initialization; it is safe to invoke inside a running container. `--show-secrets` is only an explicit opt-in for a full foreground daemon run. Never add secrets back to normal service logs. When WEB-only is active, every banner, one-shot, and installer summary must suppress ordinary `tg://proxy`/`t.me/proxy` links and emit only the WEB link.
- The Docker image ships `config.toml.example` as documentation only. If the selected config path is absent, `docker-entrypoint.sh` must create it atomically with a fresh 32-hex secret and mode `0600`, without writing the secret to container logs. Inspection options must stay read-only, and the `web-relay` subcommand must pass through without implicit config creation.
- HTTP discovery handles redirects explicitly and validates the resolved URI as HTTPS before opening the next request; never restore automatic `std.http` redirects, which also accept HTTP targets.

## Allocator and Concurrency

- Runtime uses `std.heap.page_allocator` as its process backing allocator, with worker-local managed budgets for dynamic relay storage. Reassess this policy using allocation profiles; historical thread-per-connection contention is not the current event-loop model.
- AES-CTR processes aligned bulk in eight-block batches and then a `4/2/1` cascade before its partial-block tail. Keep cross-call keystream continuity and counter wraparound covered by the byte-at-a-time equivalence test; a plain `4` to `8` threshold change would regress 64–127-byte inputs to scalar AES.
- Keep ownership boundaries explicit and wipe crypto material on teardown (`resetOwnedBuffers` paths).
- Prepared FakeTLS HMAC states depend on Zig 0.17 `HmacSha256`/`Sha256` being arrays and integer state, with no borrowed storage; `Sha256.peek` also finalizes a by-value copy. Recheck that layout on Zig upgrades. Share only immutable prepared states and wipe each mutable clone. The startup cache uses a finalized user snapshot, stays in identical secret order, and is wiped on error/teardown before freeing. Check erasure while storage is still owned: `Allocator.free` itself writes `undefined`, so a post-free zero-byte assertion is invalid.
- Publish `client_hello_len` only after inline/heap backing storage is available. Heap OOM must leave the length zero so `closeSlot` cannot build an oversized inline slice; the header-path regression covers the inline boundary and maximum TLS record.
- `releaseHandshakeOnly()` and `resetOwnedBuffers()` live with `ConnectionSlot`; do not copy a slot to move it between modules or lengthen secret lifetime while editing the event loop. `message_queue.zig` retains the exact one-page block invariant and size ceilings guard the embedded slot/queue/wedge structures.
- Zig 0.17's protected software AES contexts cache bitsliced keys and exceed the compact hardware-AES layout. Keep the slot's original 6 KiB project allowance plus the exact stdlib expansion for six encryption and two decryption contexts; share that allowance with RAM admission. Do not disable side-channel mitigations, require AES hardware for generic images, or raise an arbitrary layout ceiling. Update the context counts if ownership changes, and retain baseline-CPU CI coverage.
- Avoid hidden allocations inside event callbacks when possible.
- Keep one-to-four DC/mask candidates in `ConnectionSlot` inline storage. Candidate replacement must free only an owned heap fallback, preserve allocation-failure cleanup, and continue supporting bounded larger DNS sets.
- Candidate count and cursor are `usize`; use the slot's checked traversal helper, including exhaustion. Native masking snapshots have no 255-address cap. Mask retries iterate after immediate failures, stop on local resource failures, and respect the original handshake deadline.

## Socket and I/O Realities

- `src/runtime/linux_fs.zig` reads procfs/cgroup pseudo-files until actual EOF rather than trusting stat size. Zig 0.17 `allocRemaining` can treat zero stat size as EOF. Preserve the byte cap, accept exact-cap EOF, and reject larger input with `StreamTooLong`; `runtime/resources.zig` cgroup membership/mount discovery depends on this.

- Sockets are non-blocking and epoll-driven.
- Ordinary relay reads share one 32 KiB `EventLoop` scratch buffer. Never retain a slice into it across an event callback; crypto must finish in place and queued/pipelined ownership must copy before the next read. Keep the pipelined-handshake initial allocation independently bounded at 4 KiB.
- FakeTLS C2S reads a full scratch chunk through `readSlotFd` and iterates `relay_io.nextClientTlsPayload` over it. Preserve partial header/body positions, skip CCS without advancing AES, and finish every consumed chunk even after output queues: stopping early would lose borrowed scratch bytes. Only the next socket read is blocked by pending output. EOF still requires both TLS and MiddleProxy frame boundaries.
- Only the direct FakeTLS C2S branch (`middle_ctx == null` with `tg_encryptor`) gathers up to `relay_io.max_scatter_parts` borrowed slices after the existing per-payload AES transformations. Flush via `queueUpstreamParts` at the limit or current read end, with no new budget or persistent scratch pointer. Its existing multipart primitive copies exact partial/EAGAIN/budget-exhausted suffixes and appends behind pending output. Preserve per-piece wedge/byte counters after acceptance, immediate forwarding of incomplete bodies, and valid-prefix forwarding before a later parser error. Never collect `encapsulateC2S()` results: the next MP call can overwrite or replace their scratch.
- Exactly one part in `queueOrWriteParts` uses the existing `writeSlotFd` primitive without constructing iovecs; two or more retain `writevSlotFd`. Keep one common preflight and atomic `appendParts` fallback instead of dispatching to `queueUpstream`/`appendCopy`, which would weaken OOM queue guarantees. Empty parts charge no operation or bytes.
- Set `TCP_NODELAY` on an admitted client before reading its handshake. Configuring relay sockets only after the DC connection is too late to guarantee the intentional one-byte FakeTLS desync boundary.
- `desync` defaults to false; explicit true retains the existing ServerHello split, delay/jitter and timer phases. Timing keys alone must not enable it. The source/Compose installers and Docker entrypoint omit this key, so they inherit the runtime default; existing explicit opt-ins are preserved. Compose install summaries must read `[censorship].desync` with fallback false instead of unconditionally showing Split-TLS as enabled. Keep this proxy setting independent of zapret/nfqws deployment policy.
- Relay sockets use best-effort TCP_NODELAY, per-fd staggered keepalive (30–60-second idle, 10-second probes, three probes), and 90-second TCP_USER_TIMEOUT through `runtime/tcp_options.zig`. Keep the maximum first-probe delay plus probe window within the user timeout; otherwise Linux can abort prematurely. Non-blocking sends are not governed by `SO_SNDTIMEO`.
- For raw Linux syscalls, keep known errno-to-domain-error mappings; route genuinely unexpected errno through Zig 0.17 `posix.unexpectedErrno` so optional diagnostics retain the original code. A failed `getsockopt(SO_ERROR)` syscall has its own errno, distinct from the pending connect error returned in the option value. Best-effort socket tuning remains non-fatal.
- Both nonblocking TCP accept helpers use `net_helpers.acceptNeedsRetry`. EINTR retries inside the helper, resetting sockaddr length; NETDOWN/PROTO/NOPROTOOPT/HOSTDOWN/NONET/HOSTUNREACH/OPNOTSUPP/NETUNREACH follow EAGAIN as documented by Linux accept(2), ending the current round under level-triggered epoll. Keep abort/reset and MFILE/NFILE/NOBUFS/NOMEM mappings and caller backoff intact. EPERM must surface as `BlockedByFirewall`, never as transient wait; do not mechanically expand the transient list to unknown listener/protocol failures. Reference: https://man7.org/linux/man-pages/man2/accept.2.html
- Handshake/idle behavior is driven by monotonic `timerfd` plus an indexed min-heap (`idle_timeout_sec`, `handshake_timeout_sec`); each active slot owns at most one heap entry.
- `timeout_policy.nextSlotDeadline` classifies the selected minimum, with absolute priority on ties. Call `DeadlineQueue.updateRelayIdle` only for `.relay_idle`; retain an earlier entry for later/equal idle deadlines, but update shortened idle and every selected absolute limit immediately. Never add a generic later-deadline skip to `update`. `popExpired` must clear the slot's heap index before live timeout checks/reinsertion, and close must remove it before reuse. The scheduled wakeup must stay at or before the actual minimum; early wakeups are allowed, late mandatory timeouts are not. Keep mask lifetime/wedge eligibility, half-close, WEB exception, and independent shutdown/accept/stats rearm rules unchanged.
- `mask_relay_max_secs` defaults to 300 seconds and stays absolute from `created_at_ms`, even after activity. Explicit zero opts out; parsing and installers must preserve existing nonzero/zero values. Both deadline selection and timer expiry apply it only to `.mask_relaying` with `!web_carrier`; authenticated `.relaying` and WEB carriers retain their independent idle/wedge policy. Source/Compose/Docker generators omit the key and inherit the default. Do not reuse the temporary `mask_send_proxy_header` flag for lifetime eligibility or relax an absolute deadline through the lazy-idle heap path.
- Pre-first-byte admission has a separate fixed 10-second deadline, and unauthenticated sockets are capped concurrently per IPv4 `/24` or IPv6 `/48`.
- IPv6 subnet keys preserve all 48 prefix bits; IPv4-mapped IPv6 intentionally shares the corresponding native IPv4 `/24` key.
- `SIGPIPE` is ignored process-wide before socket relay starts; write paths must continue handling `EPIPE` as a normal connection failure.
- There is no active `SO_RCVTIMEO`-based relay timeout path in current code.
- `EPOLLRDHUP` is only a hint to drain until `read()==0`; do not detach that fd while its write half is still carrying the reverse relay. Track both directions separately, flush the destination queue before `shutdown(SHUT_WR)`, and accept graceful EOF only at FakeTLS/MiddleProxy frame boundaries.
- Error-free `EPOLLHUP` in established relay phases follows that same bounded drain. HUP cannot be masked with `CTL_MOD`: remove its registration when no read/write can progress under backpressure, then re-add on the opposite queue's drain with a new token generation. Fully read-closed/write-shut fds stay removed. `EPOLLERR` and pre-relay HUP retain close/connect/MP recovery policy. Reference: https://man7.org/linux/man-pages/man2/epoll_ctl.2.html
- `EventLoop.drainRelayReads` handles both ordinary IN and RDHUP with the same shared read/write `EventIoBudget`; never reset it between chunks or after a writable flush. Recheck phase, fd, registration generation, read EOF and destination queue before every read. No byte-budget progress ends the loop after WouldBlock even though the syscall consumed an operation. Keep direct-obfuscated streams on their normal handlers, and retain dispatch-boundary interest/deadline updates under level-triggered epoll.
- Never update `last_activity_ms` just because epoll reported readability: EAGAIN, budget exhaustion, ignored phases and pending-output guards are not progress. Relay and raw-mask handlers sample after actual transfer; MTProto/MP handshake drains track consumed bytes and sample once on return. Reuse a first successful prefix read's timestamp for first-byte/activity, and a relay progress sample for its wedge observations. Do not cache time across drain chunks, crypto, allocation, health locks or unrelated stage/desync operations. Preserve the existing one-time EOF transition and successful writable-flush timing.
- Record the first relay EOF only after that frame-boundary check; a later opposite-side EOF, duplicate notification, fatal hangup, or timeout must not rewrite it. Connection lifetime diagnostics use the existing monotonic `created_at_ms`, and worker 0 alone prints global first-EOF deltas.
- FakeTLS validation requires a 32-byte ClientHello Session ID. Authentication, TLS 1.3 cipher, and PQ key-share detection share one strict parser. WEB-host routing deliberately uses a separate bounds-checked SNI walker: unrelated extension policy must not hide a valid SNI and route the browser to the ordinary masking certificate. The Session ID is stored by value and echoed into the fixed browser-like ServerHello template; the complete ClientHello is securely zeroed/freed immediately after response construction.
- Check `tls.max_authenticated_hello_len` (4096 including the record header) before authentication parsing/HMAC/clock work. Preserve general TLS limits and the separate SNI router so oversized ordinary/WEB traffic still reaches its existing masking destination with owned, unmodified prebuffer bytes. Keep `oversized_client_hello` distinct from malformed input and secret mismatch.
- WEB SNI routing can reassemble a ClientHello across TLS records, including a split handshake header. Keep the 32 KiB handshake and 64 KiB wire bounds, the ordinary I/O and handshake budgets, and the original record bytes for masking. Strip headers only into worker scratch for SNI inspection. FakeTLS authentication continues to require the original single record.
- ServerHello selection consumes `TlsValidation.key_share` and `first_tls13_cipher` from its authenticated parse; absence of supported PQ/X25519 shares must mask instead of falling back blindly to X25519. Keep client lengths 1216/32, PQ priority and current duplicate policies. Adding a share to a synthetic fixture changes its nested lengths and HMAC input, but not the digest offset 11 or Session ID offset 44.
- ServerHello builders initialize every emitted byte before HMAC. The X25519 path copies only the 138-byte template prefix before randomizing AppData; PQ zeroes only the 32-byte digest field, then explicitly writes all fixed fields, key share and AppData. Preserve prefix/session/cipher bytes, canonical X25519 generation, digest-zero semantics and untouched output spare capacity.
- Zig 0.17.1's Curve25519 ladder reports `IdentityElement` for both infinity and the order-two point. Keep the mixed-order ServerHello test vector when upgrading Zig and recheck the assertion that reproduces the old result. For ML-KEM c2, verify the exact 209/208 preimage counts exhaustively. Small per-builder samples only detect gross bias.
- Keep the deterministic 1088-byte ML-KEM regression on the same fill function as production. The daemon passes the crypto namespace at compile time. The test supplies known draws and checks both their consumption and the independently packed c1 and c2 bytes.
- Call `effectiveFakeCertSize` only during process-template initialization: zero draws once from 2400..3600, while explicit nonzero values retain the 256..16384 clamp. Both classical and PQ preparation must derive size from that shared template, never reroll per connection or worker. Keep the existing per-response ciphertext randomness and scratch ownership. `default_fake_cert_size` remains the legacy static fixture's 2878 bytes, not the runtime default; treat the new range as a fallback heuristic rather than a proven backend profile.
- `buildServerHelloWithTemplateInto` and `buildServerHelloPqInto` return only the used caller buffer, checking capacity before mutation. Normal ServerHello lives in worker scratch, never `slot.server_hello`; queue/copy its suffix synchronously and wipe the used slice after queueing, including queue failures. Preparation wipes scratch on builder failure. Explicit desync must keep an allocated response until the delayed rest write completes; never store a borrowed worker buffer in the slot. Derive scratch capacity from both protocol prefixes and the shared certificate cap.
- WEB relay trust is fixed from the kernel-reported address at accept time. PROXY v2 may replace the client address for accounting but must never grant direct-obfuscated access. Keep WEB RDHUP reads on the direct-obfuscated crypto/framing path; the ordinary relay-step helpers expect FakeTLS records. `[web].only` is active only together with `[web].enabled`; in that mode apply the gate to the accepted peer before FakeTLS secret validation so every direct peer is masked while the trusted relay still reaches direct-obfuscated handling.
- Keep WEB root and path derivation separate: empty `[web].base_path` must remain
  byte-identical v1, while a canonical non-empty path uses v2 with `H + "\n" + P`.
  Serve only the trailing-slash bridge base and prefix the configured `ws_path`
  without URL normalization. A path link must wrap the complete decoded `dd`
  secret with byte `0x70` before unpadded base64url encoding; root links stay hex.
- Extra TLS appdata bytes after the 64-byte MTProto obfuscation nonce are buffered as `pipelined_data` and flushed after the DC/MiddleProxy path is ready.

## Queueing and Partial Write Model

The following block-pool rules describe the ordinary proxy. The separate WEB relay
uses `src/web/message_queue.zig` and accounts retained input/fragment/batch capacities,
queue blocks, free blocks, and queue pointer capacities against `web.max_buffer_mb`.
Reserve growth against that budget before allocating, keep accounting synchronized on
every mutation, release empty queues, and reclaim idle capacity so throttling can clear.
Reserve deferred-close/free list capacity before exposing a new fd to
epoll; OOM must not force immediate teardown inside an event batch. A connecting
WEB backend must queue the PROXY header and payload until `SO_ERROR` succeeds, and
retain those bytes across candidate retries. Never retry an established stream.
WEB's borrowed dispatch budget also applies to writes on other fds and deferred
batch/timer visits; exhausted budget is a yield, never EOF or a zero-byte write.
Zig 0.17 has no `std.posix.write`; socket fixtures must use the existing raw
write helpers (and separate setup counters), just as production paths do.
Keep already-read coalesced bytes owned before yielding. Backend HUP must survive
budget exhaustion and be removed/re-added under flow control to avoid epoll spin.

- Outbound data is queued in intrusive page-sized blocks served by the shared `MessageBlockPool`; append into the current tail before acquiring a new page.
- Recycled/destroyed queue blocks are securely wiped. If appending an acquired block pointer fails, return it to the shared pool (or destroy it) before propagating OOM.
- Flush path uses scatter-gather `writev` with explicit queue consumption.
- Backpressure is represented by pending queue state and epoll `OUT` interest toggles.
- Keep per-dispatch byte/operation budgets on queue flushes and RDHUP drains so one fd cannot monopolize the single event-loop thread.
- Legacy `writeAll` assumptions are outdated for this codebase.
- Avoid owned-slice queue helpers that require later freeing; current queue paths copy into block storage and keep ownership local.

## WEB Credential Lookup

- Keep the authoritative capability/token arrays and full `timing_safe.eql` scans
  after a prefix hit. The prefilter rejects unknown 64-bit decoded prefixes only;
  hash membership never authenticates or selects a user. Do not short-circuit the
  full scan or weaken malformed/multiple-query fail-closed behavior.
- Eleven base64url characters encode 66 bits. Decode ten complete symbols plus the
  high four bits of symbol eleven; its low two bits belong to byte nine. Capabilities
  sharing the first eight decoded bytes must share a key regardless of those bits.
- `PrefixIndex` uses an owned native hash map with an independently random SipHash
  key. Lookups accept no allocator. Capability membership is frozen after startup;
  token membership changes only on the event-loop thread. The hash salt has no wire
  or persistent signing role. Expected O(1) misses are not a hard worst-case hash
  probe bound, and known-prefix hits still scan the authoritative array.
- Native `HashMapUnmanaged` deletions retain tombstones. Keep the bounded, in-place
  mutation-side rehash/empty-clear policy; otherwise token churn can make misses
  probe an entire retained table. Its `rehash` context parameter is `anytype`, so
  pass an explicit `Context` value rather than an anonymous `.key` struct without
  hash/eql methods. No borrowed map pointer may survive that rehash.
- Token insertion must reserve array capacity before adding its prefix and use
  `appendAssumeCapacity` afterwards. Route every expiry/consumed removal through
  `removeEntry`; one reference is removed even when `swapRemove` moves another token.
  Shared-prefix counts must survive until the last member disappears. Keep mutation
  side effects outside `std.debug.assert`, including `removeContext`, so fast
  preserves them. Maintain the collision, comparison-counter and all-allocation-
  failure regressions when changing ownership or lifecycle.

## WEB DNS and Child Processes

WEB DNS is separate from the ordinary proxy updater. Its joinable cache worker
resolves hostname targets through a bounded NSS child on Linux and publishes
immutable address snapshots. Literal targets require no worker. The WEB relay
uses signalfd, so its child-process wrapper must unblock and reset inherited
TERM/INT/HUP/USR1 signals with GNU `env --default-signal` before running getent;
without this, timeout cancellation can hang. Prefer `/usr/bin/gnuenv` on Ubuntu
26.04: its default Rust `env` resets handlers but leaves the inherited mask
blocked. Select the path before spawning, falling back to `/usr/bin/env` only
on `FileNotFound` from its executable-access check, as on Debian and Ubuntu 24.04.
Do not probe by failed execution: Zig 0.17's POSIX spawn-error path does not close
the child's stdio pipes or reap it. Preserve the strict child SIGTERM regression
and never unblock the live parent's signalfd mask. Do not remove that wrapper or
move DNS work into the epoll callbacks. SIGHUP does not reload WEB capabilities: restart both
processes after changing shared access settings.

## MiddleProxy Specific Notes

- Endpoints and secret are refreshed from Telegram core endpoints; bundled defaults remain fallback.
- Candidate rotation and direct fallback behavior are part of normal operation.
- MiddleProxy handshake stages have a 5-second deadline; endpoint-specific protocol/read stalls cool the endpoint, request refresh, and try the next MP candidate before direct fallback when available. Missing shared-secret metadata skips same-version candidate retries, and local failures do not cool endpoints.
- MiddleProxy endpoint health is bounded, by-value, and protected by the existing metadata lock. Update connect timing only on successful TCP connect and auth timing only on a completed authenticated MP handshake; do not score a queued write or relay data, let one delayed sample flip a stable route, let health override cooldown, or retain scores from an obsolete secret epoch or removed endpoint.
- Direct fallback can happen for both regular and media traffic when MiddleProxy candidates are missing or ME transport fails.
- MiddleProxy connect and stage deadlines must reserve part of the still-live global handshake budget for direct fallback. Never start fallback after that global deadline has already expired.
- `middleproxy_buffer_kb` is a per-direction cap, not an eager allocation. Each MiddleProxy context starts with 16 KiB C2S/S2C buffers and grows on demand up to `min(middleproxy_buffer_kb, 3840)` KiB. That cap is the 4 MiB relay-queue limit minus 256 KiB reserved for MP/TLS framing; do not raise it independently.
- Empty MiddleProxy buffers above 64 KiB and at most 128 KiB are retained until 16 completed small (at most 16 KiB buffered input) passes. Large/accumulating input resets the direction's counter; empty calls do not count. Buffers above 128 KiB still shrink immediately. Optional shrink allocates before wiping/freeing, preserves old storage on OOM and backs off another 16 small passes for bounded retained buffers; all storage remains managed-budget charged.
- Abridged `RPC_PROXY_ANS` data must be 4-byte aligned before its word-count header is encoded; reject an unaligned upstream payload instead of truncating the byte length.
- Secure/padded-intermediate S2C frames may add only 0..3 bytes of padding. The receiver truncates the declared length down to a multiple of four and has no padding-length field, so wider padding leaves random bytes attached to the MTProto message.
- The event loop keeps lazy reusable C2S/S2C scratch buffers. C2S scratch is `effective_cap + 256 KiB`; S2C scratch is `effective_cap`.
- The startup capacity clamp budgets the guaranteed connection baseline and reserves half of post-headroom memory for a process-wide managed-buffer limit. Each worker owns a `ManagedBufferAllocator` partition; the partitions sum to that limit. Relay blocks (including retained pool pages), MiddleProxy C2S/S2C buffers, worker-local scratch, and allocate-before-free growth are charged to the owning worker's partition. Do not bypass it for dynamically growing relay/ME storage or multiply every connection by its independent worst-case caps.
- `force_media_middle_proxy` defaults to true and controls negative DC1..5 media paths. CDN DC203 is not optional: it always uses ME because its `proxy_for 203` address does not accept raw MTProto.
- `middle_proxy_nat_ip` can override the IPv4 embedded into MiddleProxy NAT/AES derivation. Never derive this value from client-facing `public_ip`, and only trust an AWG endpoint while the proxy is running inside the active tunnel network namespace; a stale host-side AWG config does not prove tunnel egress.
- A connection snapshots the MiddleProxy secret version and NAT IPv4 together with its endpoint plan. The current and immediately previous secrets remain centrally available under the metadata lock, so rotation cannot split key-selector and KDF inputs mid-handshake without copying the secret into every slot.
- The snapshot contains only the selected route candidates, not every DC/media list. C2S scratch sizing is a constant-time upper bound; frame headers are parsed once by encapsulation.
- CBC encrypt/decrypt state is direction-specific, and high-frequency random output uses the thread-local DRBG. New entropy-sensitive code must preserve periodic OS-CSPRNG reseeding.
- AES-CBC decryption batches independent AES transforms in an `8/4/2/1` cascade, then applies CBC chaining in ciphertext order. Encryption remains serial by definition. Preserve the IV across calls and keep the one-shot/split-call equivalence test when changing either direction.

## Protocol Validation Notes

- Replay detection compares the full canonical HMAC digest even when the hash-table key collides. Its retention horizon must cover every still-valid FakeTLS timestamp, while saturation must never be reported as a proven replay.
- `prepareTgNonce` accepts exactly a 48-byte key+IV pointer, MiddleProxy KDF rejects inputs that exceed its fixed transcript buffer, and unknown DC indices are rejected before routing.
- Direct-obfuscated handshakes reject protocol-reserved nonce prefixes before tag decryption; `PUT ` is not reserved. Only FakeTLS after user HMAC/replay validation may use `fromAuthenticatedFakeTls`, which accepts arbitrary random prefixes with that authenticated user's secret. Trusted WEB streams still use `fromHandshake`; preserve key/tag and subsequent DC validation in both paths.
- Obfuscated secret trials inspect a single 16-byte AES block, selected from tag/DC layout constants with comptime bounds checks. Use big-endian u128 wrapping counter addition (`IV +% block_index`), wipe trial plaintext/key/cipher state, and return the original traffic IV. Do not propagate the trial's advanced counter into `createDecryptor`; EventLoop separately skips the complete four-block handshake. Keep full-decrypt reference coverage for every tag, signed DC, counter carry/wrap and post-handshake split-call continuity.
- Direct-user bypass only applies when the name exists in `[access.users]`; unknown names in `[access.direct_users]` warn and are ignored. DC203 is always exempt from the bypass because it has no direct DC endpoint.
- Duplicate user/direct-user/config string entries are last-write-wins. Direct users accept `false`/`0`/`no` to remove a previous duplicate entry.
- Unknown proxy sections/keys and malformed config lines are fatal parse errors. `[monitor].host` and `[monitor].port` are the intentional externally consumed exception.
- `Config.validate()` runs after parsing for the daemon, WEB relay, link output, and `--check-config`. Keep it offline and deterministic: validate syntax and cross-field relationships without DNS or socket operations. Fatal diagnostics may identify fields and error classes but must not echo raw values.
- Config diagnostics may name a key, line number, and parse error, but must never echo raw values or source lines because malformed input can still contain user secrets.

## Timeout and Lifetime Notes

- The fixed 12-second silence-recovery eligibility window is derived from MtProtoKit, not a universal client watchdog. Optional Rust has RTT-dependent liveness timers; the encrypted relay cannot identify which engine is active. Keep both client profiles in `client-behavior/SKILL.md`.
- Current runtime enforces a fixed 10-second pre-first-byte timeout, configured handshake timeout after first byte, and configured relay idle timeout.
- Process shutdown has a separate `graceful_shutdown_timeout_sec` deadline. It is armed in the existing `timerfd`; it is not a per-connection lifetime and must not be lost when slot deadlines or accept backoff are rearmed.
- iOS silence recovery is an encrypted-stream heuristic, not MTProto parsing: preserve upstream request-delivery accounting, the 12-second response window, client-queue delivery accounting, cancellation on any client progress, fresh-reconnect backoff keyed by real IP/access user/DC, the cooldown anchored to the most recent actual breaker close, one fresh-arm diagnostic per candidate, one proven-arm diagnostic per connection/backoff stage, one suppression diagnostic per logical episode, and exclusions for media/DC203, masking, half-close, backpressure, and graceful shutdown. Diagnostic deduplication must never disable candidate tracking or move its deadline. `client_silence_close_sec` is the only public control; do not reintroduce separate fast-path tuning keys.
- Fixed max connection lifetime (for example "30 minutes hard cap") is not implemented in current code.

## Practical Change Guardrails

- Keep epoll interest synchronization correct (`IN`/`OUT` toggles per phase).
- Preserve handshake assembly correctness for fragmented TLS records.
- Preserve replay-cache behavior (`canonical_hmac` keying).
- Keep docs aligned with real log messages and runtime flow.

## Development Conventions

- Pass allocators explicitly and free deterministically.
- Securely wipe secret-bearing and plaintext buffers before allocator release, including Config user-secret values, queue blocks, MiddleProxy stream/scratch buffers, nonce/KDF state, and cipher contexts.
- Avoid value captures and optional-unwrapping copies for secret-bearing records. Use pointer captures where ownership permits, clear named handshake/KDF/hash/cipher temporaries with `std.crypto.secureZero`, and wipe only the sensitive fields of structs that also contain enums or pointers.
- Use error unions and avoid swallowing critical errors on control-path boundaries.
- Keep tests close to protocol primitives and relay helpers.
- Relay re-arm lifetime tests use the relay-local, test-only registration failpoint plus a failing allocator for CLOSE notification. Do not trigger expected failures with invalid epoll descriptors: `posix.unexpectedErrno` emits unrelated stack traces in Debug builds. Keep the registration failpoint absent from production state and code.
- Zig 0.17 can print `run test w` and `failed command:` for a successful test step with stderr output. Check actual test results and the command exit status before treating warnings or `unexpectedErrno` tracing as a failed test.
- Give `@memcpy` literal sources an explicit array type, such as `&[_]u8{ ... }`. Unlike calls with a typed slice parameter, this builtin does not coerce `&.{ ... }` from a tuple into an indexable byte array. `zig fmt` and `zig ast-check` do not perform semantic type checking, so passing those checks cannot confirm test compilation; always honor the user's limits on local builds and tests.
- When translating an error union into a narrower error set, return the `else => |remaining|` switch capture after handling excluded errors. The outer `catch |err|` variable keeps the full source error set; returning it from `else` can fail compilation even though earlier branches handled those errors (for example WEB accept maps WouldBlock to null and Unexpected to UnexpectedAccept).
- Handshake benchmarks must use protocol-valid vectors and the production
  ServerHello scratch builders for separate X25519 and hybrid timings. Keep the
  handshake-path benchmark on the production
  candidate-store adapter. Keep 1/4/8-candidate results as comparable CI
  artifacts; do not turn shared-runner timing into a hard pass/fail threshold.
- For substantial behavior changes, update `README.md` and relevant `.agent` docs in the same change.
- Keep CI expectations in mind: formatting, Debug/safe/fast tests, bounded coverage-guided security fuzzing with explicit `.zig-cache/f/crash` detection and artifact preservation, real daemon smoke (valid FakeTLS, bad-secret rejection, and graceful SIGTERM drain), cross-builds plus native ARM64 runtime coverage, ShellCheck, Python harness syntax, Docker build plus safe-default smoke, the Debian/Ubuntu Docker Compose installer E2E matrix, fast encapsulation/FakeTLS/1-4-8-candidate benchmarks plus soak, and weekly/manual ThreadSanitizer, Valgrind Memcheck, plus extended fuzz checks.
