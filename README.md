<div align="center">

# mtproto.zig

**High-performance Telegram MTProto proxy written in Zig**

Disguises Telegram traffic as standard TLS 1.3 HTTPS to bypass network censorship.

<p align="center">
  <strong>Zero third-party Zig dependencies. Historical capacity snapshot: <a href="test/README.md#historical-capacity-snapshot">12,000 stable idle connections on 1GB RAM</a>.</strong>
</p>

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Zig](https://img.shields.io/badge/zig-0.17.1-f7a41d.svg?logo=zig&logoColor=white)](https://ziglang.org)
[![Platform](https://img.shields.io/badge/platform-linux-blueviolet.svg?logo=linux&logoColor=white)](#-quick-start)
[![Dependencies](https://img.shields.io/badge/dependencies-0-success)](build.zig)

---

[Features](#-features) &nbsp;&bull;&nbsp;
[Quick Start](#-quick-start) &nbsp;&bull;&nbsp;
[Update](#-update-existing-server) &nbsp;&bull;&nbsp;
[Docker](#docker-image) &nbsp;&bull;&nbsp;
[Deploy](#-deploy-to-server) &nbsp;&bull;&nbsp;
[Monitoring](#-monitoring) &nbsp;&bull;&nbsp;
[Tunnel](#-amneziawg-tunnel-blocked-regions) &nbsp;&bull;&nbsp;
[Configuration](#-configuration) &nbsp;&bull;&nbsp;
[Troubleshooting](#-troubleshooting-updating)

</div>

## &nbsp; Features

| | Feature | Description |
|---|---------|-------------|
| **TLS 1.3** | Fake Handshake | Connections are indistinguishable from normal HTTPS to DPI systems |
| **MTProto v2** | Obfuscation | AES-256-CTR encrypted tunneling (abridged, intermediate, secure) |
| **DRS** | Dynamic Record Sizing | Mimics real browser TLS behavior (Chrome/Firefox) to resist fingerprinting |
| **Multi-user** | Access Control | Independent secret-based authentication per user |
| **Anti-replay** | Timestamp + Digest Cache | Accepts clock skew through ±120 seconds and rejects duplicate canonical digests retained in a bounded cache |
| **Masking** | Connection Cloaking | Forwards unauthenticated clients either to `tls_domain:443` or, for self-domain installs, to a local Caddy 404 backend |
| **WEB Proxy** | Browser HTTPS Carrier | Runs Telegram Desktop, Android and iOS WEB links in parallel with ordinary MTProto, using the existing Caddy instance for real TLS/WebSocket termination |
| **PQ FakeTLS** | DPI Evasion | Answers `X25519MLKEM768` (`0x11ec`) offers with a synthetic ML-KEM-768 ciphertext and a fresh X25519 public key |
| **Fast Mode** | Direct-Path S2C Offload | Reduces CPU usage by delegating S2C AES work to Telegram DCs on direct paths (non-MiddleProxy) |
| **MiddleProxy** | Telemt-Compatible ME | Optional ME transport for DC1..5 (`use_middle_proxy`); retries candidates after TCP or endpoint-specific protocol failures within the global handshake deadline, applies a 5-second per-stage deadline, cools failed endpoints for 60 seconds, learns from successful TCP/auth latency, and falls back directly only when a real DC endpoint exists (never for CDN DC203) |
| **Auto Refresh** | Runtime Discovery | Periodically updates regular/media MiddleProxy metadata and re-resolves all masking DNS candidates without delaying listener startup |
| **Promotion** | Tag Support | Optional promotion tag for sponsored proxy channel registration, carried only through MiddleProxy `RPC_PROXY_REQ` |
| **IPv6 Hopping** | DPI Evasion | Rotates IPv6 from a routed /64 and updates Cloudflare AAAA records; installers schedule a hop every 5 minutes, while `--auto` provides foreground ban-detection mode |
| **Optional TCPMSS=88** | Legacy DPI fallback | Disabled by default; can force tiny ClientHello fragmentation on external traffic when explicitly enabled; loopback is always excluded |
| **Server-side TCP segmentation** | Optional host feature | [zapret2](#optional-host-zapret2) can split external TLS ServerHello responses independently of built-in Split-TLS. Disabled by default |
| **Split-TLS** | DPI Evasion | Opt-in `desync=true` (default `false`) splits fake `ServerHello` into `1 byte + short pause + rest`; `TCP_NODELAY` is set before handshake processing to prevent Nagle buffering of the small write |
| **Zero-RTT** | DPI Evasion | Local self-domain Caddy 404 masking (`127.0.0.1:8443`, with tunnel netns auto-routing and PQ TLS groups) to defeat active probing timing analysis |
| **0 deps** | Stdlib Only | No third-party Zig packages (proxy core uses Zig standard library only) |
| **Explicit State** | Runtime Ownership | Proxy state is passed explicitly; runtime log level is the only mutable global knob |

> **Engineering Notes:** For deep technical details, cryptography internals, systemd hardening, and benchmarks, refer to the `.agent/skills` and `.agent/workflows` directories.

Connection-capacity methodology and command profiles: `test/README.md`.

## Runtime Model

- Client relay uses one Linux `epoll` event loop by default. `[server].workers=0` auto-selects a bounded count or an explicit `2..16` runs independent loops and `SO_REUSEPORT` listeners. Each accepted connection stays on its worker. `epoll_event.data.u64` retains the slot index, generation, and fd role, so stale events cannot attach to a reused slot. Each loop has one 32 KiB relay-read scratch buffer; queued output copies data before another event reuses it.
- `SIGINT` and `SIGTERM` use a non-blocking `eventfd`; the async signal handler only writes a notification. In multi-worker mode one control thread reads it and broadcasts to separate worker eventfds, so every sleeping `epoll_wait` wakes. The first signal disables new accepts and drains each worker's active slots for `graceful_shutdown_timeout_sec`; a second signal or each deadline closes remaining slots before all workers are joined and background discovery stops.
- External discovery never delays the listening socket: hostname-based masking resolution runs independently of MiddleProxy metadata and NAT detection. Both background workers refresh hourly; MiddleProxy reachability probes run in cancellable batches of at most four sockets, and stalled MiddleProxy handshakes can request an early metadata refresh. In-flight discovery is canceled cooperatively during shutdown.
- Zig 0.17's `main(init).io` owns high-level startup and background file/DNS/HTTPS I/O. The discovery and WEB DNS workers borrow it only while their owning process is alive and are joined before shutdown. The proxy relay path deliberately stays on Linux epoll/timerfd/eventfd and its own low-level clock, logging, and thread-local CSPRNG.
- Native hostname resolution runs its producer with `std.Io.concurrent` while draining the bounded result queue. Allocation failure still drains without more allocations; cancellation joins the producer before releasing borrowed state. Resolver preflight and literal-address handling are retained. WEB's bounded Linux getent path remains separate and requires GNU `env` to unblock inherited signals in the child. Ubuntu 26.04 provides it as `/usr/bin/gnuenv`; Debian and Ubuntu 24.04 use `/usr/bin/env`.
- Startup keeps capacity policy in `main.zig`; host/cgroup memory detection and the signal/eventfd bridge live in focused runtime modules. This separation does not change `init.io` ownership or shutdown order.
- FakeTLS validation expects Telegram-style 32-byte ClientHello Session IDs and copies the Session ID into the synthetic ServerHello.
- Obfuscated-handshake secret trials decrypt only the 16-byte AES block containing the protocol tag and signed DC index. The big-endian CTR counter skips three blocks with wrapping arithmetic; successful traffic ciphers retain their original IVs and the existing four-block client offset.
- Reserved nonce prefixes are filtered on direct-obfuscated streams, including trusted WEB relay streams. Inside authenticated FakeTLS, the nonce may have arbitrary random prefixes, as in the [Rust client transport](https://github.com/macosswift/mtproto-engine/blob/0de759a36cbb50c1e98560c1ffa38590d317b0fc/crates/mtproto-core/src/transport/obfuscation.rs#L23); parsing stays bound to the authenticated user's secret, with transport-tag and DC validation retained.
- FakeTLS requires an offered supported key share: `X25519MLKEM768` (`0x11ec`, 1216 client bytes) takes priority, otherwise `X25519` (`0x001d`, 32 bytes). Inputs with neither share go to masking (`unsupported_key_share`). The client must also offer at least one of `0x1301`, `0x1302`, `0x1303` or the record goes to masking (`unsupported_cipher`). ServerHello uses the selected share and TLS cipher retained by authentication, avoiding repeated ClientHello parsing.
- Both ServerHello formats derive a fresh X25519 public key. The hybrid response models ML-KEM-768 coefficient compression and packing to address [GHSA-6x7m-3xqv-jc6p](https://github.com/sleep3r/mtproto.zig/security/advisories/GHSA-6x7m-3xqv-jc6p). FakeTLS authenticates the response with HMAC and performs no ML-KEM key exchange. This provides no post-quantum confidentiality guarantee.
- FakeTLS authentication accepts at most 4096 bytes including the TLS record header, before parsing or hashing user secrets. Current X25519/PQ fixtures, including both shares, fit below 2 KiB with room for larger SNI and extensions. Larger ClientHellos retain the normal TLS read limit and go through masking with their complete original bytes (`oversized_client_hello`).
- When WEB routing is enabled, the proxy can assemble a ClientHello split across TLS records to select the Caddy listener. It bounds assembly at 32 KiB of handshake data and 64 KiB of TLS records, subject to the existing handshake deadline. The selected backend receives the original TLS records. FakeTLS authentication still uses its single-record format.
- With default `desync=false`, both X25519 and PQ ServerHello are built in worker scratch and wiped after synchronous queueing; a complete socket write needs no response allocation. Partial or blocked output is copied into the existing owned queue. Explicit Split-TLS retains a slot-owned response across its timer delay. Scratch covers the PQ prefix plus the maximum 16 KiB fake certificate.
- Handshake and relay lifetimes are controlled by monotonic `timerfd` deadlines in an indexed min-heap (`handshake_timeout_sec`, `idle_timeout_sec`), not by periodic slot scans or `SO_RCVTIMEO`; a silent connection gets at most 10 seconds to send its first byte.
- Sliding relay idle extensions keep an earlier scheduled heap wakeup until it fires, then recheck live activity and reschedule. Shorter idle deadlines and selected absolute deadlines update immediately. Handshake/connect/MP-stage/desync, masking lifetime and wedge deadlines retain their exact limits; absolute deadlines win ties with idle. Shutdown, accept backoff and stats remain independent timer minima.
- Readability alone does not extend activity: relay, masking and handshake handlers record successful progress, and writable handlers record sent bytes. EAGAIN, exhausted event budgets and pending-output guards leave it unchanged. Each relay read/transform/queue iteration samples fresh time once for activity and wedge timing; the first handshake read shares one timestamp for first-byte and activity. Stage, desync and absolute lifetime clocks remain separate.
- Unauthenticated sockets share a per-/24 or per-/48 concurrent allowance (`clamp(max_connections / 8, 16, 128)`). The global handshake-inflight budget is charged after the first byte and released after authentication.
- Graceful `EPOLLRDHUP` and error-free `EPOLLHUP` on established relays are read-side hints, drained to actual EOF within the shared dispatch budget. A HUP fd blocked by its destination queue is removed from epoll and resumed with a fresh generation after that queue drains; a fully drained and write-shut fd remains removed. Client and upstream halves stay independent: queued data is delivered before `shutdown(SHUT_WR)` propagates FIN or the slot is destroyed. Socket errors and handshake hangups retain failure/recovery handling.
- The first frame-aligned relay EOF is recorded as client- or upstream-initiated without changing half-close behavior. Debug close diagnostics show `first_eof` and monotonic `lifetime_ms`; worker 0 alone reports process-wide first-EOF counters.
- A MiddleProxy `RPC_CLOSE_EXT` stops forwarding new requests upstream. Replies decoded before the close are sent to the client before FIN, including when the close arrives in the same TCP read.
- Proxy and WEB relay sockets share best-effort TCP_NODELAY, keepalive (per-socket 30–60-second idle stagger, 10-second probes, three probes), and a 90-second TCP_USER_TIMEOUT policy. Staggering avoids a burst of simultaneous kernel probes after mass admission without delaying any socket's first probe beyond the previous 60-second policy. The user timeout leaves room for all three probes; these options do not change non-blocking operation or make socket tuning fatal.
- Failed non-blocking upstream connects are reclaimed immediately on fatal hangup events; the relay loop should not spin on dead upstream sockets.
- Ordinary and WEB TCP listeners retry interrupted `accept4` calls. Documented pending network errors end the current accept round like EAGAIN; abort/reset and fd/resource backoff retain their existing handling. Firewall rejection (`EPERM`) remains an explicit `BlockedByFirewall` error.
- The timerfd wakes only for the earliest connection/admission deadline or the 10-second aggregated `conn stats` report; timer maintenance does not scan the slot pool.
- Client payload bytes pipelined after the 64-byte MTProto obfuscation nonce are buffered and forwarded once the upstream path is ready.
- FakeTLS C2S parses every application record already present in a bounded read. Direct DC relay batches up to 64 transformed payload slices, flushing at the limit or the end of that read, even for an incomplete record. One payload uses the existing single-buffer write primitive; two or more use scatter `writev`. Both retain the multipart queue's cap checks, atomic owned suffix and shared event budget. TLS headers and CCS stay out of the upstream byte stream. MiddleProxy retains its per-payload framing and scratch consumption.
- WEB mode runs as a separate `mtproto-proxy web-relay` process. Caddy terminates the browser TLS/WebSocket carrier, while the public `:443` data plane continues to serve ordinary FakeTLS links and admits direct-obfuscated WEB streams only from trusted relay source addresses.
- Outbound client/upstream writes use intrusive page-sized block queues backed by a worker-local free list and a process-wide hard buffer-memory budget partitioned among workers. The sum of worker slot capacities equals `max_connections`; the sum of worker managed-buffer limits equals the original process budget. Bounded `writev`, a fixed 4 MiB pending-byte cap per queue (shared with MiddleProxy headroom limits), tail packing, wiping recycled pages, and per-event I/O budgets remain unchanged. Replay, subnet admission/handshake limits, iOS wedge recovery, and numeric connection/handshake caps stay process-global.
- MiddleProxy per-direction C2S/S2C buffers start at 16 KiB and grow on demand up to the effective `middleproxy_buffer_kb` cap; shared event-loop scratch buffers are allocated lazily and reused. Queue pages, retained free-list pages, stream buffers, scratch, and transient growth are all charged to the same runtime budget. C2S headers are parsed once during encapsulation, padded-intermediate S2C replies use only 0..3 padding bytes so the receiver's truncate-to-4 rule cannot retain garbage, and completed handshakes release route candidates, validation state, and ME handshake buffers immediately.
- MiddleProxy frame limits apply independently of TCP read boundaries: complete frames are consumed before buffering more input. S2C storage reserves up to 15 extra bytes for CBC block completion; shared S2C scratch also allows one 32 KiB read beyond the frame cap. These bounded allowances remain charged to the managed memory budget.
- MiddleProxy route snapshots contain only candidates for the selected DC/path plus a versioned secret reference and NAT address. The common one-to-four-address connect plans stay inside each connection slot and use heap storage only for larger failover sets. The current and immediately previous secrets are retained centrally, so concurrent rotations do not copy a 256-byte secret into every handshake or split selector/KDF inputs.
- MiddleProxy candidate ordering uses bounded process-wide endpoint health: stable TCP-connect and authenticated-handshake latency estimates prefer faster routes only after two successful samples, with hysteresis against noisy measurements and periodic exploration of unknown routes. A failed endpoint's 60-second cooldown remains authoritative; recent failures remain deprioritized after cooldown, old samples age out, and metadata/secret rotation prunes or resets history. This is handshake-only bookkeeping under the existing metadata lock, not a relay data-plane dependency.
- Secret-bearing handshake, KDF, hash, and cipher temporaries are traversed by pointer where possible and explicitly cleared with `std.crypto.secureZero`; cleanup is field-wise for mixed structs so enum and pointer fields are never overwritten with invalid representations.
- Runtime AES-CBC state keeps only the key schedule required by its direction, CTR and CBC decryption use eight-block AES bulk batches followed by `4/2/1` cascades where chaining permits, XOR runs a full 128-bit block at a time, and high-frequency FakeTLS/ME randomness comes from a thread-local ChaCha20 DRBG periodically reseeded from the OS CSPRNG.

The ordinary proxy's fd/epoll and connection orchestration remains in
`src/proxy/proxy.zig`; worker-owned connection state, pool/generation tokens,
indexed deadlines, queues/memory, relay I/O, pure deadline selection, shared
security/wedge logic, MiddleProxy discovery/routing, and handshake KDF/frame
preparation live in focused modules beside it. The worker still owns the
versioned-secret lock, socket address lookups, fd/epoll registration,
retry/fallback and timerfd arming. The client-independent
`MiddleProxyTransport` owns nonce/auth framing, CBC chaining and RPC sequence
state until successful authentication; the resulting state moves once into
the client-specific `MiddleProxyContext`. The wire protocol remains in `src/protocol/`. Ownership and
dependency boundaries are documented in
`.agent/skills/architecture/SKILL.md`.

## &nbsp; Quick Start

### Prerequisites

- **Linux 5.10+** (x86_64 or aarch64) — the proxy uses `epoll` and does not support macOS, FreeBSD, or OpenBSD at runtime
- [Zig](https://ziglang.org/download/) **0.17.1** (the version pinned by CI, Docker, and installers; macOS is fine for cross-compilation)

### Build & Run locally

```bash
# Clone
git clone https://github.com/XXcipherX/mtproto.zig.git
cd mtproto.zig

# Build (debug)
make build

# Build (optimized for production)
make release

# Create a local config (replace example secrets/domain before exposing it)
cp config.toml.example config.toml

# Run with config.toml (or pass CONFIG=<path>)
make run
```

The binary defaults to `config.toml`; the repository intentionally ships `config.toml.example` instead of a real local config.

The example listens on privileged port `443`. Run locally with sufficient bind permissions (for example, as root) or change `[server].port` to a port above `1024`. The systemd unit uses `CAP_NET_BIND_SERVICE`, but `make run` does not grant that capability.

Production defaults to genuine `fast`: `zig build -Doptimize=fast`
and `make release` compile `mtproto-proxy` in that mode. `dataplane_safety` defaults
to `false`; explicitly passing `-Ddataplane_safety=false` has the same result.
For the optional hardened `safe` mode with bounds, overflow and null checks,
use `zig build -Doptimize=fast -Ddataplane_safety=true`, or
`make release DATAPLANE_SAFETY=true`. Direct `-Doptimize=safe` also works;
other optimize modes are unchanged. `bench` and `soak` retain the requested mode
regardless of `dataplane_safety`. PIE remains enabled in both production modes so
Linux ASLR can randomize the proxy's load address.

### Run Tests

```bash
make test
```

CI also runs the stricter local checks below:

```bash
zig fmt --check build.zig src test/hardware_aes_probe.zig
python3 -m py_compile deploy/web_probe.py test/*.py test/web-bridge/*.py
python3 -m unittest discover -s test -p 'test_probe_helpers.py'
python3 -m unittest discover -s test -p 'test_web_setup_probe.py'
shellcheck --severity=error deploy/*.sh deploy/monitor/*.sh
zig build -Doptimize=safe test
zig build -Doptimize=safe -Dcpu=baseline test
zig build -Doptimize=fast test
```

On a 64-bit Linux development host, Zig 0.17 can drive the security parser
harnesses with coverage-guided input generation. Use a finite per-target budget
for a bounded local/CI campaign:

```bash
make fuzz                       # 100K iterations per target
make fuzz FUZZ_ITERATIONS=1M   # deeper bounded campaign
```

Omit the limit only for an intentional interactive campaign, then stop it with
`Ctrl+C`:

```bash
zig build -Doptimize=safe fuzz --fuzz
```

The dedicated `fuzz` build step covers FakeTLS and obfuscated handshakes,
MiddleProxy stream framing, and the public WEB HTTP, WebSocket, PROXY-protocol
and multiplexed-frame parsers without pulling the benchmark test binary into the
campaign. CI runs 25K iterations per target for pull requests and 100K per target
for pushes to `main`, in a separate parallel job with a 15-minute hard timeout.
The shared `test/run_fuzz.sh` wrapper also detects Zig 0.17's bounded-fuzz crash
file even when `zig build` returns success. `make fuzz` stores its evidence under
`fuzz-artifacts/`; failed CI campaigns preserve the run log and crash input as a
90-day artifact.

Push/PR CI skips its heavy jobs only when every changed path is in an explicit
documentation allowlist. Existing check names are retained; mixed or unknown
paths and unavailable comparisons run the full checks. Manual CI runs are always
full. Review that allowlist when adding documentation as a build or runtime input.

The separate **Deep CI** workflow runs weekly and on demand. Its ThreadSanitizer
job instruments the unit-test, real multi-worker E2E proxy, and benchmark/soak artifacts; normal production
builds are unchanged. A separate Valgrind Memcheck job drives the real daemon
smoke through a controlled startup and graceful shutdown. Invalid memory accesses
and definite/indirect leaks fail the job; all leak categories remain available in
the uploaded report. Its safe build uses a baseline CPU so Ubuntu's
Valgrind never has to emulate unsupported host-specific crypto instructions; an
8 MiB stack-frame threshold covers the proxy's legitimate initialization frame
without suppressing memory errors. A third job runs a bounded
1M-iteration-per-target fuzz campaign, with an internal 40-minute limit so
failure evidence can be uploaded before the workflow's hard timeout. The checks
can be reproduced on supported Linux hosts:

```bash
zig build -Doptimize=safe -Dtsan=true test
zig build -Doptimize=safe -Dtsan=true soak -- --seconds=30 --threads=4

zig build -Doptimize=safe -Dcpu=baseline
python3 test/daemon_smoke.py --binary zig-out/bin/mtproto-proxy \
  --startup-timeout-sec 20 --shutdown-timeout-sec 20 \
  --launcher valgrind --tool=memcheck \
  --leak-check=full --show-leak-kinds=all \
  --errors-for-leak-kinds=definite,indirect --track-origins=yes \
  --max-stackframe=8388608 \
  --error-exitcode=97 --log-file=valgrind.log

bash test/run_fuzz.sh 1M deep-fuzz-artifacts 40m
```

### Performance & Stability Checks

```bash
# Fast microbenchmark for C2S encapsulation
make bench

# FakeTLS authentication and separate scratch ServerHello timings (up to 20000 per group)
zig build -Doptimize=fast bench -- handshake --iterations=500000

# Full obfuscated-handshake path; 1/4 use inline candidate storage,
# while 8 deliberately measures the heap fallback
zig build -Doptimize=fast bench -- handshake-path --iterations=500000 --candidate-count=1
zig build -Doptimize=fast bench -- handshake-path --iterations=500000 --candidate-count=4
zig build -Doptimize=fast bench -- handshake-path --iterations=200000 --candidate-count=8

# 30-second multithreaded soak (crash/stability guard)
make soak

# Real daemon smoke verifies complete classic and hybrid FakeTLS responses
# with desync enabled, including the session ID, selected suite and HMAC,
# and rejects the same SNI with a bad secret
zig build
python3 test/daemon_smoke.py --binary zig-out/bin/mtproto-proxy

# Full real-process path through a deterministic loopback DC
zig build e2e

# Two actual SO_REUSEPORT listeners, relay, and graceful shutdown
zig build e2e -- --workers=2

# The same process path under the shipping optimization/safety policy
zig build -Doptimize=fast e2e

# Custom soak shape
zig build -Doptimize=fast soak -- --seconds=120 --threads=8 --max-payload=131072
```

The process E2E compiles a non-shipping daemon variant with a loopback-only DC
override, then drives the real listener through FakeTLS, the 64-byte obfuscated
handshake, direct-DC setup, and bidirectional relay. Its fake DC checks that the
proxy's nonce decodes correctly and compares every byte of the decrypted client
frame. The client compares the decrypted response across TLS record boundaries.
The test uses the system OpenSSL `libcrypto` and a loopback DC.
CI runs this scenario in both Debug and the shipping build mode, so the installed
optimization/safety combination must execute successfully rather than merely link.

Small offline unit tests also protect the Python measurement layer itself. They
reject partial `/proc` snapshots as valid evidence, ensure local FD exhaustion
terminates an idle-load attempt, require per-connection payload factories during
churn, and verify reuse of the expensive realistic ClientHello template. This
keeps a broken probe from reporting a misleading proxy result.

The GitHub workflow additionally covers default `fast` and optional hardened
`safe` builds and real-process relay E2E, PIE output,
Linux `x86_64`, deploy-target `x86_64_v3+aes`, Linux `aarch64`, Docker build smoke,
and genuine `fast` tests and benchmark/soak paths. The benchmark job records
FakeTLS validation, classical and hybrid ServerHello construction, and single, inline-four and heap-eight handshake candidate paths
as downloadable artifacts; these are regression signals, not noisy shared-runner
pass/fail thresholds. The ARM64 job runs the unit tests, real daemon smoke and a short soak natively on GitHub's official
`ubuntu-26.04-arm` runner; the existing aarch64 cross-build remains as an
independent portability check.
All Ubuntu CI jobs use explicit `ubuntu-26.04` or `ubuntu-26.04-arm` runner
labels. The installer E2E still covers its Debian 12/13 and Ubuntu 24.04/26.04
container matrix on the Ubuntu 26.04 runner.

The separate Stress CI builds its proxy with `-Doptimize=fast stress-tools`,
matching the default production optimize mode. Debug and safe unit tests,
safe security fuzzing, ThreadSanitizer and Valgrind checks retain their modes.
CI also runs safe unit tests on the baseline CPU target to cover protected
software AES and its connection-memory accounting.

The separate Debian/Ubuntu installer matrix builds the proxy image from the
checked-out commit, publishes it only to a registry inside the isolated test host,
and verifies that both installed proxy containers run that exact image ID. This
prevents a green installer result from actually exercising an older published
`latest` image. Source, build, entrypoint, and image-definition changes therefore
also trigger the installer matrix. It verifies SYNFIX persistence and tests the
optional zapret2 service with real IPv4 and IPv6 clients in a network namespace.
Its NFQUEUE rules live only for the lifetime of the service. In addition to
HTTPS masking and WEB, the Ubuntu 24.04 job exercises authenticated classic
and PQ FakeTLS through the installed nfqws2 profile and a local test DC.
It checks data integrity across stop and restart with Split-TLS off and on.
See the [offline relay scenarios](test/README.md#faketls-and-zapret2).

`zig build test` runs the tests reachable from `src/main.zig` plus `src/bench.zig`. A normal `zig build` installs only `mtproto-proxy`; benchmark execution remains explicit through `bench`/`soak`, and `zig build install-bench` installs `mtproto-bench` when a standalone benchmark binary is needed.
MiddleProxy regression coverage compares coalesced input with bytewise, CBC-boundary,
and 32 KiB splits across all three client transports, including near-cap frames,
partial EOF, and malformed checksums.

`bench` prints per-payload throughput (`in_mib_per_s`, `out_mib_per_s`) and `ns_per_op`.
Its `handshake` and `handshake-path` modes additionally print match counts,
operations per second and a checksum that keeps the measured work observable.
`soak` prints aggregate `ops/s`, throughput, and `errors`; non-zero errors fail the step.
Each worker accumulates successful-operation totals locally and publishes once on
exit; the final report reads them after joining all workers. This avoids per-operation
contention in the measurement counters.

<details>
<summary>All Make targets</summary>

| Target | Description |
|--------|-------------|
| `make build` | Debug build |
| `make release [DATAPLANE_SAFETY=true]` | Production build (`fast` + PIE by default; optional `safe` + PIE) |
| `make run CONFIG=<path>` | Run proxy (default: `config.toml`) |
| `make test` | Run unit tests |
| `make fuzz [FUZZ_ITERATIONS=100K]` | Run bounded safe security fuzzing (64-bit Linux) |
| `make bench` | Run the default fast encapsulation microbenchmark; handshake modes are available through `zig build ... bench -- ...` |
| `make soak` | Run fast multithreaded soak stress test (30s default) |
| `make capacity-probe-idle` | Run the idle-socket capacity profile with free test ports and the external `/root/benchmarks` workspace described in `test/README.md` |
| `make capacity-probe-active` | Run the TLS-auth capacity profile; requires the same external benchmark workspace |
| `make stability-check PID=<pid> [HOST=127.0.0.1 PORT=443]` | Run churn + idle-pool stability harness against an existing proxy process |
| `make stability-check-load [HOST=127.0.0.1 PORT=443]` | Run load-only stability smoke without `/proc` assertions |
| `make clean` | Remove build artifacts |
| `make fmt` | Format Zig files under `src/` |
| `make deploy SERVER=<ip> [DATAPLANE_SAFETY=true]` | Build `x86_64-linux` with the `x86_64_v3` CPU baseline (`fast` + PIE by default), upload binary/scripts/config to VPS, restart service |
| `make migrate SERVER=<ip> [PASSWORD=<pass>]` | Bootstrap server, push local `config.toml`, then run `make deploy` |
| `make update-dns SERVER=<ip>` | Run the Cloudflare DNS update helper on demand (`DNS_NAME`, `CF_TOKEN`, `CF_ZONE` come from `.env`) |
| `make deploy-tunnel SERVER=<ip> AWG_CONF=<path> [PASSWORD=<pass>] [TUNNEL_MODE=direct\|preserve\|middleproxy]` | Full migration + AmneziaWG tunnel for blocked regions |
| `make deploy-tunnel-only SERVER=<ip> AWG_CONF=<path> [TUNNEL_MODE=direct\|preserve\|middleproxy]` | Add AmneziaWG tunnel to existing installation |
| `make deploy-monitor SERVER=<ip>` | Deploy monitoring dashboard to server |
| `make monitor SERVER=<ip>` | Open SSH tunnel to monitoring dashboard |

</details>

Always pass `SERVER=<ip>` explicitly to remote Make targets. The current `Makefile` contains a repository-specific default address, so omitting `SERVER` does not fail safely. `make deploy` is x86_64-only and uses `-Dcpu=x86_64_v3`; use the manual build/Docker paths for aarch64 or when you specifically require `x86_64_v3+aes`.

## &nbsp; Update existing server

To update an already installed proxy, simply re-run the same install command:

```bash
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install.sh | sudo bash
```

The script is **idempotent**: it rebuilds from latest source, replaces the binary, and preserves your existing `config.toml`. Host installs keep `config.toml` as `mtproto:mtproto` with mode `0640`; `env.sh` stays root-only (`0600`) and is untouched unless you rerun install with new `CF_TOKEN` / `CF_ZONE` / `IPV6_PREFIX` settings. User secrets and connection links remain unchanged.
Both installers write new configuration and IPv6 credentials to private files
before atomically publishing them. New Compose configs are root-owned (`0600`).

Every source install/update sets `/opt/mtproto-proxy` and its proxy binary to
`root:root`, mode `0755`, so the `mtproto` services can traverse the directory and
execute the binary even under an inherited `umask 077`.

For a fresh self-domain install, pass `MASK_DOMAIN` as shown below or enter the domain at the installer prompt. Non-interactive bootstrap paths must pass `MASK_DOMAIN` explicitly.

## Docker image

The repository includes a **multi-stage Dockerfile**: Zig is bootstrapped from the official tarball inside the build stage; the runtime image is Debian **trixie-slim** with `curl` and CA certs. Both stages use the same pinned multiarch image-index digest for amd64 and arm64. The proxy binary performs background HTTPS public-IPv4 detection for MiddleProxy NAT derivation and refreshes Telegram metadata itself, so CA certs are required; `curl` is kept for container-side diagnostics and as a fallback when a bounded preflight rejects `/etc/resolv.conf` before Zig 0.17 can reach its unsafe `attempts:0`, oversized search, or overlong DNS-name paths. Both the built-in client and that fallback follow only a bounded number of HTTPS-to-HTTPS redirects; a redirect to plain HTTP is rejected before the next request. The process runs as **root** inside the container (simple bind to port 443). `config.toml.example` is shipped as documentation only. On a first start without a mounted config, the entrypoint creates `/etc/mtproto-proxy/config.toml` with mode `0600` and a random user secret without printing that secret into Docker logs. Mount your own file for production settings; the Compose installer always does so.

[Dependabot](.github/dependabot.yml) checks the Debian base and the installer E2E's pinned `docker:dind` tooling image every Monday at 06:00 Europe/Moscow and opens update pull requests. The E2E host distributions remain selected by the explicit CI matrix.

### Build

```bash
docker build -t mtproto-zig .
```

The default image uses `fast` + PIE on both `amd64` and `arm64`, including
the optional `amd64-v3` CPU profile. Set `--build-arg DATAPLANE_SAFETY=true` for
`safe` + PIE without changing the CPU profile.

### Build arguments

| Argument       | Default   | Description |
|----------------|-----------|-------------|
| `ZIG_VERSION`  | `0.17.1`  | Version string passed to `ziglang.org/download/…/zig-<arch>-linux-<version>.tar.xz`. Must match a published Zig release. |
| `ZIG_SHA256`   | _(empty)_ | Optional pinned SHA256 for the downloaded Zig tarball. If set, Docker build verifies integrity before extraction. |
| `MTPROTO_CPU`  | `x86_64` on `amd64`, Zig default on `arm64` | Optional Zig CPU baseline. Use `x86_64_v3+aes` on modern `amd64` hosts to enable hardware AES and avoid software-only AES builds. |
| `DATAPLANE_SAFETY` | `false` | Production mode: `false` builds genuine `fast`; `true` selects `safe`. PIE is enabled in both modes. |

Example:

```bash
docker build --build-arg ZIG_VERSION=0.17.1 -t mtproto-zig .
docker build --platform linux/amd64 --build-arg MTPROTO_CPU=x86_64_v3+aes -t mtproto-zig:amd64-v3 .
docker build --build-arg DATAPLANE_SAFETY=true -t mtproto-zig:release-safe .
```

### Architecture (`TARGETARCH`)

The **builder** stage maps Docker’s auto-injected `TARGETARCH` to Zig’s Linux tarball name:

| `TARGETARCH` (BuildKit) | Zig tarball |
|-------------------------|-------------|
| `amd64`                 | `x86_64`    |
| `arm64`                 | `aarch64`   |

You normally **do not** pass `TARGETARCH` yourself; BuildKit sets it from the requested platform.  
If BuildKit auto-args are unavailable, the Dockerfile falls back to host architecture detection.

**Build for a specific CPU architecture** (e.g. from an Apple Silicon Mac to run on an `amd64` VPS):

```bash
docker build --platform linux/amd64 -t mtproto-zig:amd64 .
docker build --platform linux/arm64 -t mtproto-zig:arm64 .
```

**Multi-platform image** (push requires a registry and `buildx`):

```bash
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  -t your-registry/mtproto-zig:latest \
  --push .
```

### Publish from GitHub Actions

The repository includes a manual workflow: **Actions -> Publish Docker image -> Run workflow**.
Its **Production mode** selector defaults to **fast**; choose **safe**
for the hardened mode. The selection applies equally to the generic multi-platform
image and optional `amd64-v3` image, and appears in the workflow summary.
The generic image always includes both `linux/amd64` and `linux/arm64`.
A Buildx matrix builds them in parallel on native `ubuntu-26.04` and
`ubuntu-26.04-arm` runners, without QEMU. Each architecture has a separate build
cache and uploads its image to GHCR by digest. The optional `amd64-v3` job runs
in parallel on `ubuntu-26.04` with its own cache.

After both generic builds and any requested `amd64-v3` build succeed, the publish
job verifies the digest counts and runnable platforms, then assembles the image
indexes and applies the existing tags. Disabling `amd64-v3` still publishes the
generic image. Concurrent publishing runs are serialized to avoid overlapping
tag updates. The resulting GitHub Container Registry tags are:

```text
ghcr.io/<owner>/<repo>:latest
ghcr.io/<owner>/<repo>:<tag>
ghcr.io/<owner>/<repo>:sha-<commit>
ghcr.io/<owner>/<repo>:latest-amd64-v3
ghcr.io/<owner>/<repo>:<tag>-amd64-v3
```

For this repository, the default public image name is:

```text
ghcr.io/xxcipherx/mtproto.zig:latest
```

The `*-amd64-v3` tags are built with `-Dcpu=x86_64_v3+aes` for modern x86_64 CPUs and enable Zig's hardware AES backend. The generic tags stay baseline-compatible. The workflow lowercases the repository path automatically because GHCR image names must be lowercase. If the package is private, log in on the server before pulling, or pass `GHCR_USER` and `GHCR_TOKEN` to the Compose installer below.

CI derives the optimized CPU profile directly from the publishing workflow and
compiles `test/hardware_aes_probe.zig` for that exact target. The probe fails at
compile time unless Zig selects its hardware AES implementation, preventing an
image-label or build-argument change from silently turning the optimized image
into a software-AES build. Generic multi-architecture images deliberately remain
baseline-compatible and are not covered by this hardware-only assertion.

Zig 0.17's protected software AES backend retains additional expanded keys.
The startup RAM estimate includes this target-dependent storage: the normal
MiddleProxy connection allowance is 40 KiB with hardware AES and 70 KiB with
software AES on 64-bit Linux. Generic images therefore have a lower automatic
connection ceiling for the same memory limit. The configured connection cap
and buffer limits are unchanged.

### Run

Publish the listen port from your config (the bundled example listens on `443`). For production, mount your `config.toml` over the default:

```bash
docker run --rm \
  -p 443:443 \
  -v "$PWD/config.toml:/etc/mtproto-proxy/config.toml:ro" \
  mtproto-zig
```

`docker run --rm -p 443:443 mtproto-zig` also works using the in-image example config (replace example user secrets before exposing the service).

If your config sets `server.port = 8443`, publish `-p 8443:8443` instead.

The image runs the proxy only. Host features such as zapret2 and TCPMSS require host deployment. Setting `ENABLE_ZAPRET2` inside a container has no effect.

### Docker Compose install

The VPS installer creates `config.toml` and `compose.yml` under `/opt/mtproto-proxy`, installs the `mtproto-proxy.service` wrapper, configures Caddy masking, pulls and starts the containers, and prints the `tg://` link. It supports the same optional host features as the source installer.

```bash
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install_docker_compose.sh \
  | sudo env TLS_DOMAIN=proxy.example.com IMAGE=ghcr.io/xxcipherx/mtproto.zig:latest bash
```

Useful environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `IMAGE` | auto | Explicit Docker image to pull; when set, disables automatic CPU image selection |
| `AUTO_IMAGE_CPU_VARIANT` | `true` | When `IMAGE` is not set, use `latest-amd64-v3` automatically on compatible x86_64 hosts |
| `TLS_DOMAIN` | _(required on first install)_ | Domain encoded into the `ee` secret and used as FakeTLS SNI |
| `PUBLIC_IP` | `TLS_DOMAIN` | Host/domain shown in generated Telegram links |
| `PORT` | `443` | Listen port in generated config |
| `SECRET` | random | 32-hex user secret; generated once when config is absent |
| `USE_MIDDLE_PROXY` | `true` | Initial `use_middle_proxy` value |
| `ENABLE_MASKING` | `true` | Install Caddy/certbot masking and set `mask = true`; Docker installs run Caddy in Compose |
| `ENABLE_WEB` | `false` | Enable the WEB relay alongside ordinary MTProto; an existing enabled WEB setup is preserved when this variable is omitted |
| `WEB_DOMAIN` | _(required with `ENABLE_WEB=true`)_ | Separate public DNS hostname used by `tg://webproxy` links; it must differ from `TLS_DOMAIN` |
| `WEB_BASE_PATH` | generated on first enable | Optional canonical carrier prefix without surrounding slashes. Omit it to generate a 16-character lowercase base32 path on a new WEB setup and preserve the current path on updates; use `none` for the historical host root |
| `WEB_ONLY` | `false` | With `ENABLE_WEB=true`, mask all direct MTProto clients and serve only the trusted WEB relay; an existing value is preserved when omitted |
| `ENABLE_TCPMSS` | `false` | Enable legacy `TCPMSS=88` ClientHello fragmentation fallback for external traffic; disabled by default with PQ-capable Caddy masking |
| `ENABLE_SYNFIX` | `false` | Install inbound SYN pacing rules for external Android/Desktop routes that need it; loopback is excluded |
| `ENABLE_ZAPRET2` | `false` | Install or update [host zapret2](#optional-host-zapret2) with `true`. Explicit `false` removes it. Omit to preserve the choice |
| `SYNFIX_RATE` | `30/minute` | Per-source SYN rate for non-iOS-like fingerprints |
| `SYNFIX_BURST` | `1` | Per-source SYN burst for non-iOS-like fingerprints |
| `SYNFIX_ACTION` | `drop` | Over-limit SYN action: `drop` is quiet, `reject` sends TCP reset, `icmp-host-unreachable` fails the attempt immediately without an RST |
| `MASK_PORT` | `8443` | Local Caddy HTTPS masking backend port |
| `CADDY_IMAGE` | `caddy:2-alpine` | Caddy image used by the Docker Compose installer; follows stable Caddy 2 releases without crossing into a future major version |
| `GHCR_USER` / `GHCR_TOKEN` | _(empty)_ | Optional login for private GHCR packages |

The installer requires Docker Compose v2 (`docker compose`) and installs Docker Engine + the Compose plugin via Docker's convenience script if either Docker or the plugin is missing. When `IMAGE` is not set, compatible x86_64 hosts automatically pull the `latest-amd64-v3` image; if that tag is unavailable, the installer falls back to generic `latest`. The proxy, WEB relay, and Caddy Compose services use `network_mode: host`; the proxy owns public `:443`, Caddy owns public ACME `:80` plus local masking/WEB listeners, and the relay stays on loopback. Masking/WEB setup and certificate-renewal hooks serialize Caddy recreation with a host lock; the health timer skips a tick when that lock is busy, so it cannot race an installer-driven `docker compose up --force-recreate`. Re-run the installer to pull and restart with newer images, or update manually:

The tracked `deploy/compose.yml` is only a minimal proxy plus optional WEB-relay example. The installer generates a richer `/opt/mtproto-proxy/compose.yml` containing Caddy, resource limits, and install-specific settings; do not treat the tracked example as the installer's exact output.

```bash
cd /opt/mtproto-proxy
docker compose --env-file .env -f compose.yml pull
sudo systemctl restart mtproto-proxy
docker compose --env-file .env -f compose.yml logs -f
```

To print the connection links again without starting a second proxy listener:

```bash
docker exec -it mtproto-proxy \
  /usr/local/bin/mtproto-proxy \
  /etc/mtproto-proxy/config.toml \
  --print-links
```

The one-shot process reads the container's mounted config, writes the secret links only to the current terminal, and exits while the main proxy process keeps running.

To add a user on either installer-managed Docker Compose or source/systemd setup, run on the server (use any distinct name, for example `iphone` or `tablet`):

```bash
sudo /opt/mtproto-proxy/add_user.sh --add-user iphone
```

The host-side command generates a separate 16-byte secret, updates `config.toml`, validates it, reloads the proxy and (when enabled) the WEB relay, then prints only the new user's link(s). Docker services are recreated rather than restarted because `config.toml` is a file bind mount. Names may contain letters, digits, `_`, `-` and `.`, up to 64 characters; existing names are rejected. Keep the printed links private. There is no need to rebuild or pull an image to add a user.

## WEB proxy (Telegram Desktop, Android and iOS)

By default, WEB mode is an additional transport rather than a replacement for the ordinary proxy. Existing `tg://proxy` FakeTLS clients continue to use public TCP `443`; Telegram Desktop 7.1+, Android and iOS 13.0 can additionally use a `tg://webproxy` link whose traffic is carried by a real browser HTTPS/WebSocket session. Optional WEB-only mode disables that direct door.

The client sources checked here are
[Desktop 7.3.0](https://github.com/telegramdesktop/tdesktop/blob/42f8a36d43b8c805bc821905bea4cfeb3af1d41d/Telegram/SourceFiles/core/version.h#L25),
[Android 12.10.6 (7112)](https://github.com/DrKLO/Telegram/blob/f2908b14133bbffbf7ab04f641ecb5bfaf533242/gradle.properties#L16)
and iOS 13.0.0. These are source snapshots, not minimum-version claims for Android.

Source-backed iOS 13.0 behavior: MtProtoKit and the optional Rust engine use the same
WEB carrier and relay framing. Rust passes obfuscated MTProto bytes through
[raw carrier streams](https://github.com/TelegramMessenger/Telegram-iOS/blob/f1dd7a2dbd02cbbf513e75d5695d8d36d1cf5838/submodules/MTProtoRustEngine/Sources/MTProtoRustEngine/RustCarrierStreams.swift#L15),
so the server needs no separate Rust transport. The carrier is
[shared across accounts in one application process](https://github.com/TelegramMessenger/Telegram-iOS/blob/f1dd7a2dbd02cbbf513e75d5695d8d36d1cf5838/submodules/WebProxyTransport/Sources/WebProxyDemandSet.swift#L3).

The checked iOS app controls carrier lifetime through its
[MTProto connection demand and background grace windows](https://github.com/TelegramMessenger/Telegram-iOS/blob/f1dd7a2dbd02cbbf513e75d5695d8d36d1cf5838/submodules/TelegramCore/Sources/Network/Network.swift#L1050).
App extensions do not start the carrier. Server keepalive cannot keep it running
after all holders release that demand.

Call audio/video uses a separate VoIP transport. The checked iOS
[call-media integration accepts only SOCKS5 proxy settings](https://github.com/TelegramMessenger/Telegram-iOS/blob/f1dd7a2dbd02cbbf513e75d5695d8d36d1cf5838/submodules/TelegramVoip/Sources/OngoingCallContext.swift#L972);
WEB and MTProxy settings do not route call media through this proxy.

`max_sessions` counts simultaneous carrier sessions across all users, while
`max_streams` limits logical MTProto connections inside each carrier. Android's main
carrier is also shared across the application's accounts, but its
[availability checker creates a separate temporary carrier](https://github.com/DrKLO/Telegram/blob/f2908b14133bbffbf7ab04f641ecb5bfaf533242/TMessagesProj/src/main/java/org/telegram/utils/proxy/WebProxyTransport.java#L100).
A check against the active proxy can therefore consume an extra session: eight
sessions do not necessarily mean eight devices. Leave headroom for checks and
reconnect/teardown overlap.

The default `max_streams=32` is server policy, not a WEB protocol limit. The checked
[Android client allows up to 64 logical streams](https://github.com/DrKLO/Telegram/blob/f2908b14133bbffbf7ab04f641ecb5bfaf533242/TMessagesProj/src/main/java/org/telegram/utils/proxy/WebProxyTransport.java#L64).
When an OPEN exceeds the server cap, the relay refuses only that stream with CLOSE;
the carrier and existing streams stay active. Inspect stream-refusal logs/counters
before increasing the cap, because a larger value also raises the WEB slot budget.

```text
ordinary client ───────────────────────────────▶ mtproto-proxy :443 ─▶ Telegram

Telegram WEB client ─▶ mtproto-proxy :443 ─▶ Caddy :8444
                                               └─ WebSocket ─▶ web-relay :8081
                                                                  └─ MTProto streams ─▶ mtproto-proxy :443 ─▶ Telegram
```

The deployment uses the existing `mtproto-mask-caddy` instance only. Caddy's built-in PROXY-protocol listener wrapper preserves the real browser address across the proxy-to-Caddy hop; the relay then prefixes every backend MTProto stream with PROXY v2. Only the source identifies the client. The destination is advisory and may reflect an earlier candidate after a retry or a same-family placeholder. No additional public port is opened: Caddy `8444` and relay `8081` remain local. Both local Caddy TLS listeners are restricted to HTTP/1.1 and HTTP/2 so responses do not advertise unreachable public HTTP/3 endpoints on UDP `8443` or `8444`. Host SYN pacing, optional zapret2, and TCPMSS rules explicitly exclude loopback, so internal WEB streams never consume external-client limits or DPI processing.

The relay requires a single nonempty `Host` for HTTP/1.1. A `close` option on any `Connection` line disables reuse and WebSocket upgrade.

Without `[web].public_dir`, an ordinary request to the WEB hostname receives the same bodyless `404` as the MTProto masking hostname. An optional operator-owned public directory is loaded once at relay startup and served as exact static routes with MIME types and ETags. GET and HEAD support weak `If-None-Match` lists. Other methods receive `405` with `Allow: GET, HEAD`. Dotfiles, symlinks and traversal forms are excluded and file/count/total-size limits are enforced. The path is resolved in the relay process's filesystem namespace and must be readable at startup (mount it into the relay container when using a custom Docker site). Caddy forwards the whole WEB hostname to one relay handler and removes its reverse-proxy `Via` header; it never selects a backend merely because an unauthenticated URL resembles a carrier route.
The relay pauses pipelined HTTP requests while a large response is queued and
resumes them in order as the response drains.

The permanent HMAC capability authenticates only the exact origin-form bootstrap `GET /?bridge=<capability>` (or `GET /P/?bridge=…` with `[web].base_path = "P"`). Each successful bootstrap mints a random 32-byte, 43-character carrier token valid for about two minutes. The WebSocket then uses the exact path `/api/v1/socket` (or `/P/api/v1/socket`) with no bearer in its URI and sends the token only as `Sec-WebSocket-Protocol: tproxy-v1.<token>`. Tokens are bounded, single-attach credentials: a failed pre-WELCOME carrier may retry, while an adopted carrier consumes its token. Random invalid capabilities behave like ordinary public traffic, but a genuine capability in a malformed/duplicated request fails closed instead of selecting public content. `/P` without the trailing slash is deliberately not redirected.

An upgraded WEB carrier has 10 seconds to send a valid `HELLO`. Other WebSocket
traffic does not extend that deadline.

WEB credential lookup first checks an index of the first 64 decoded bits. Unknown
prefixes require no full credential comparisons or lookup allocations, with expected
constant lookup cost even for large user/token sets. A prefix hit still performs the
complete constant-time comparison scan; colliding prefixes retain every credential.
Capability derivation, existing links and carrier-token lifecycle remain unchanged.

Base paths follow the official WEB-proxy contract. Empty/omitted `base_path` keeps the frozen v1 HMAC context byte-for-byte. A non-empty path selects v2 and binds the capability to both the normalized hostname and the exact case-sensitive path, so a token minted for the root or another prefix cannot authenticate. Segments must match `[A-Za-z0-9][A-Za-z0-9_-]*`, joined by `/`, with a 128-byte total limit and no leading/trailing slash, escapes, dot segments or empty segments. The link address is `domain%2Fpath`; its secret is unpadded base64url of `0x70 || <complete decoded MTProxy secret>`. The marker makes clients without path parsing reject the new secret type instead of silently accepting an empty/pathless host. Root links retain their existing `dd<secret>` representation.

Requirements:

1. Create a second DNS-only `A` record such as `web.example.com -> <VPS_IP>`.
2. Keep it distinct from `[censorship].tls_domain` (for example `proxy.example.com`). The two SNI names select different local Caddy paths on the same public `:443` listener.
3. Keep public TCP `80` reachable while Certbot issues or renews the WEB certificate.
4. Keep Caddy masking enabled; the WEB setup extends that same Caddy configuration.

For an existing Docker Compose installation made by this repository's installer, run:

```bash
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install_docker_compose.sh \
  | sudo env ENABLE_WEB=true WEB_DOMAIN=web.example.com bash
```

The installer preserves the existing proxy config and user secrets, updates the image and Compose definition, adds `mtproto-web-relay`, extends `mtproto-mask-caddy`, obtains the certificate, and restarts the affected containers. A newly enabled WEB setup receives a random 16-character base32 path. Reinstalling an existing setup preserves its path; configurations created before path support therefore remain at the root. Set `WEB_BASE_PATH=none` to choose the root explicitly or provide a canonical value such as `WEB_BASE_PATH=phcf2vfe7zgbrslg`. On a fresh Docker install, add `TLS_DOMAIN=proxy.example.com` to the same command.

To migrate an existing root deployment intentionally, generate one stable path and
authorize the link-invalidating change:

```bash
WEB_PATH="$(head -c 10 /dev/urandom | base32 | tr 'A-Z' 'a-z')"
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install_docker_compose.sh \
  | sudo env ENABLE_WEB=true WEB_DOMAIN=web.example.com \
      WEB_BASE_PATH="$WEB_PATH" WEB_FORCE_BASE_PATH_CHANGE=true bash
```

Save the new printed link before closing the terminal. The old root WEB link stops
authenticating after the switch. A source/systemd deployment uses the same generated
value with `sudo /opt/mtproto-proxy/setup_web.sh --force --base-path "$WEB_PATH" web.example.com`.

For an updated source/systemd installation:

```bash
sudo /opt/mtproto-proxy/setup_web.sh web.example.com
```

Inspect all three processes with:

```bash
cd /opt/mtproto-proxy
docker compose --env-file .env -f compose.yml logs -f \
  mtproto-proxy mtproto-web-relay mtproto-mask-caddy
```

Print both ordinary and WEB links without starting another listener:

```bash
docker exec -it mtproto-proxy \
  /usr/local/bin/mtproto-proxy \
  /etc/mtproto-proxy/config.toml \
  --print-links
```

WEB links use the same 16-byte `[access.users]` secret. Root links encode it as `dd<secret>`; base-path links wrap those complete 17 decoded bytes with the `0x70` marker described above. FakeTLS links keep their existing `ee<secret><hex-domain>` encoding. The public proxy still rejects direct-obfuscated traffic from untrusted Internet peers: only loopback and explicit `[web].relay_sources` may carry WEB streams into that path. A PROXY v2 header from a trusted relay selects `dd` directly. Connections without that header retain TLS detection.

WEB relay hardening includes the semantic fixes from upstream PR #429. Backend queues accommodate
the protocol's full 4 MiB receive window. Incoming WebSocket messages, including
fragment reassembly, accept up to 2 MiB of complete relay frames including their headers,
matching [native iOS batching](https://github.com/TelegramMessenger/Telegram-iOS/blob/f1dd7a2dbd02cbbf513e75d5695d8d36d1cf5838/submodules/WebProxyTransport/Sources/WebProxyFrame.swift#L3).
Drained upload bytes replenish client credit only when a WINDOW grant is queued;
grants held during throttling cannot authorize more incoming DATA.
Each relay frame still has a 1 MiB payload limit, and each message is limited to 4096
frames. Retained input and fragment capacities both count against `max_buffer_mb`.
Outbound DATA/WINDOW frames share a 256 KiB grouping target with the native bridge,
including frame headers; DATA payloads remain at most 64 KiB. Pending batches flush
at the end of the current event-loop pass without waiting for more data or a timer.
Input frames are consumed with one buffer compaction per pass.
The WEB listener and accepted sockets are nonblocking from creation. Failed epoll
interest updates close the affected connection. A failed listener resume retries
after the accept backoff.
Admission reserves room for every live descriptor in the WEB timer snapshot,
so allocation pressure cannot truncate timeout or flow-control scans.
Each WEB dispatch shares a 256 KiB/64-operation I/O budget across reads and writes,
including writes to other sockets and EINTR retries. Unsent bytes remain owned by
queues; level-triggered readiness resumes work in the next pass. Deferred batch
flushes and timer visits get a fresh budget per connection. Backend HUP is drained
to EOF; while flow control blocks it, the fd is parked until WINDOW or carrier drain.
If re-arming a backend also fails to notify the carrier, teardown stops that
session's resume pass immediately.
WebSocket Close frames with invalid status fields receive code 1002. Invalid UTF-8 in the close reason receives 1007.
Every inbound relay message is validated completely before its first stream/window
mutation; client control frames are restricted to HELLO before adoption and PONG after
it, and 4096 deduplicated closed-stream tombstones make valid late DATA/WINDOW/CLOSE
races harmless while the ID remains in history. Clients must avoid reusing IDs
even after eviction. A later frame in an accepted batch stays valid even if an
earlier close evicts its tombstone. Before WELCOME the browser can open up to
two replacement sockets, sending the queued HELLO once per open socket. After
WELCOME the bridge never reconnects. The browser shares a 32 MiB / 16,384-message
budget between retained messages and WebSocket output. If even an empty socket
cannot fit the next queued message, the bridge reports failure. WELCOME preserves
any unsent suffix. The nonce-CSP bridge validates the entire
downlink message before delivery. Native bridges receive existing batches in groups
of at most 256 KiB at complete frame boundaries, without a batching timer; a larger
single frame retains its 1 MiB payload limit. Small batches and standalone frames
reuse the original buffer, reducing native calls and buffer copies. Each group's
base64 representation also fits Telegram Desktop's 2 MiB native-message limit on
Windows and macOS; the shared Swift iOS/macOS carrier and Android accept multiple
frames per message. Loopback-iframe delivery retains the whole message and transfers
its buffer. WELCOME remains the sole frame of the first message. The bridge bounds
outbound bytes and outstanding items, closes on `pagehide`, and strictly validates
native and loopback-iframe initialization. A missing WebSocket `Origin` is
accepted for native WebViews; if supplied it must be the exact same origin and may not
be duplicated.

`[web].max_buffer_mb` limits retained userspace buffer memory across HTTP/WebSocket
input, fragmented messages, outbound batches, queue blocks, queue freelists and pointer
capacity. Growth is reserved against the budget before allocation, while drained idle
capacity is reclaimed so throttling can clear. It is still **not** a whole-process RSS
limit and excludes metadata outside these queues and kernel socket buffers. This
budget belongs to the separate WEB relay process; it is additional to the main
proxy's managed-buffer pool. Caddy, other process allocations and kernel memory
also require headroom when sizing the whole deployment.
WEB output blocks fit their header and payload into one minimum target page,
with a free cache sized for one 32 KiB read. On a 4 KiB-page 64-bit Linux host,
1 MiB of queued payload uses 257 blocks instead of 512; larger runtime pages
and pointer-array allocations can add rounding beyond the retained-byte gauge.

Forwarded browser identity is accepted only from loopback or explicit IP literals in
`[web].trusted_http_sources`, using the right-most value of the last matching header
line. This HTTP-terminator trust is separate from `[web].relay_sources`, which alone can
grant data-plane relay privilege. The bundled Caddy configuration enables no request
access log. A custom terminator must likewise avoid logging request URIs and WebSocket
subprotocol headers, because those fields carry bootstrap or short-lived credentials.

Hostname-based `[web].backend` and `mask_backend` addresses refresh every minute,
retain the last successful DNS answer, and provide up to 16 candidates per connect
attempt. Literal addresses do not start a DNS worker. Failed backend connects preserve
queued PROXY metadata and MTProto bytes until a candidate connects. The relay listener
itself requires an IP literal. Changing access users or other relay settings requires
restarting both proxy processes. The WEB relay keeps serving sessions on SIGHUP
and logs a restart reminder. SIGINT and SIGTERM stop its event loop.

WEB metrics are available only by directly querying the loopback relay:

```bash
curl -sS http://127.0.0.1:8081/metrics
```

They report sessions, streams, refused streams/accepts, throttling, retained userspace
buffer capacity and outgoing bytes. The public Caddy routes do not expose this endpoint.
Existing Docker/source configurations need no new parameters for these changes.

For download-stall diagnosis, temporarily set `[server].log_level = "debug"` and
restart the relay. `backend read flow` logs identify the backend fd, carrier fd and
stream, with `window_paused` / `carrier_paused`, episode counts and cumulative
`window_ms` / `carrier_ms` including the current wait. Observed transitions log once;
an ongoing wait reports at most once every five seconds, and `closed backend conn`
retains the final totals. These diagnostics are collected only at debug level;
they are separate from `/metrics`. WINDOW and carrier waits can overlap and do not
prove that the backend has data ready. Batching reduces bridge calls for available
frames; its effect on download pauses still requires measurement on the client.

Re-running WEB setup preserves an existing WEB-only gate. Activating a new gate
requires a certificate-verified end-to-end probe: authenticated bridge metadata,
short-lived-token WSS, HELLO/WELCOME, a logical stream, and a real MTProto
`req_pq`/`resPQ` with a matching nonce and complete TL fields. The probe accepts
0–15 bytes of padded-intermediate padding and has one absolute
deadline, uses only Python's standard library, receives probe material over stdin,
and never places a permanent secret or bearer URL in argv/logs. Production installers
ensure Python 3 is present; no pip package is used. Setup validates Caddy before
replacing its WEB files. If validation, service startup, or a required WEB-only
probe fails, setup restores the previous configuration and service state. Compose
setup uses the installed images. It also checks certificate expiry. Changing an existing WEB domain or base
path invalidates distributed links and live carrier capabilities. `setup_web.sh`
therefore requires `--force`; installers can use `WEB_FORCE_DOMAIN_CHANGE=true`
or `WEB_FORCE_BASE_PATH_CHANGE=true` for the corresponding explicit change.

Additive WEB setup runs the same full probe as a non-fatal diagnostic. If it fails,
ordinary direct MTProto remains available and setup reports the WEB path as unhealthy;
a new WEB-only gate is never written until the probe succeeds.

### WEB-only mode

Set `[web].only = true` when a direct Telegram connection itself triggers blocking of the server IP. The data plane then answers MTProto only for the relay address trusted at `accept()` time. Every external FakeTLS client—including one with a valid old `ee` link—is sent to the same Caddy masking backend used for an invalid secret. Client-provided PROXY metadata cannot grant relay trust.

For an existing Docker Compose installation:

```bash
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install_docker_compose.sh \
  | sudo env ENABLE_WEB=true WEB_ONLY=true WEB_DOMAIN=web.example.com bash
```

For a source/systemd installation:

```bash
sudo /opt/mtproto-proxy/setup_web.sh --only web.example.com
```

For first activation, setup keeps direct MTProto available until Caddy and `mtproto-web-relay` pass the full `req_pq`/`resPQ` probe. It then restarts the proxy to activate the gate, and repeats the probe before committing the change. Failure restores the previous settings and service state. Reinstall preserves an already active gate. `--print-links` and installer summaries emit only `tg://webproxy` links while the gate is active. To restore ordinary MTProto without removing WEB support, run `setup_web.sh --no-only web.example.com` (or rerun the Docker installer with `ENABLE_WEB=true WEB_ONLY=false`).

WEB-only requires Caddy masking and an enabled WEB relay. It is ignored if `[web].enabled=false`, so removing WEB support cannot leave an unreachable all-masked proxy. Existing ordinary `tg://proxy` links do not work until WEB-only is disabled, and `[web].max_sessions` becomes the effective carrier-session ceiling, including temporary availability checks.

Capacity is separate from the relay's queue-memory limit. The relay permits up to `min(4 * max_sessions + 32, 4096)` HTTP connections, including upgraded WebSocket carriers. Its potential proxy occupancy is `min(max_sessions, HTTP limit) * max_streams + HTTP limit` when HTTP traffic crosses the proxy's masking listener. Carriers are already included in the HTTP limit and are counted once. The default `8 × 32` configuration therefore budgets up to **320 slots**: 256 backend streams plus 64 HTTP/carrier connections. Startup warns when this budget reaches the effective connection cap's 90% admission-pause threshold; leave additional room for ordinary clients and reconnects. The budget is a planning estimate, not a reservation or a bound on transient connections awaiting teardown.

To remove WEB mode while leaving ordinary MTProto and Caddy masking intact:

```bash
sudo env MTPROTO_DOCKER_INSTALL=1 \
  bash /opt/mtproto-proxy/setup_web.sh --remove
```

## &nbsp; Deploy to Server

### One-line install (Ubuntu/Debian)

```bash
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install.sh | sudo bash
```

This will:
1. Install **Zig 0.17.1** (if not present)
2. Clone and build the proxy as `fast` + PIE for the native CPU by default
3. Generate a random 16-byte secret on first install
4. Create a `systemd` service (`mtproto-proxy`)
5. Open the configured proxy port in `ufw` (if active)
6. Remove legacy **TCPMSS=88** iptables/ip6tables rules unless `ENABLE_TCPMSS=true` is set
7. Optionally install inbound SYN pacing for Android/Desktop handshake stability (`ENABLE_SYNFIX=true`)
8. Install **IPv6 hop script** when `CF_TOKEN`+`CF_ZONE`+`IPV6_PREFIX` are provided
9. Set up self-domain Caddy 404 masking on `127.0.0.1:8443`, including Let's Encrypt on TCP/80, X25519MLKEM768 TLS groups, and the masking health timer
10. Refresh optional monitor files if `proxy-monitor` already exists
11. Print a ready-to-use `tg://` connection link when `[access.users]` contains a valid 32-hex secret
12. Apply the [optional host zapret2](#optional-host-zapret2) setting after the proxy starts

To install or update in the optional hardened `safe` + PIE mode, pass the
build setting to the installer:

```bash
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install.sh | sudo env DATAPLANE_SAFETY=true bash
```

On a fresh source install the generated config omits `[general].use_middle_proxy`, so regular DC1..5 traffic uses the parser default `false`; negative DC1..5 media traffic still prefers MiddleProxy because `force_media_middle_proxy=true` by default, while CDN DC203 always requires MiddleProxy. This differs from `config.toml.example` and the Docker Compose installer, both of which enable regular MiddleProxy routing explicitly.

Inbound SYN pacing is disabled by default. Enable it only on filtered routes where Android/Desktop clients open too many parallel handshakes:

```bash
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install.sh \
  | sudo env ENABLE_SYNFIX=true bash
```

The SYN pacing default is `SYNFIX_RATE=30/minute SYNFIX_BURST=1 SYNFIX_ACTION=drop`. This keeps excess Android/Desktop retry bursts quiet instead of feeding immediate tcp-reset retries. Use `SYNFIX_ACTION=reject` only when you intentionally want fast reset feedback. `SYNFIX_ACTION=icmp-host-unreachable` immediately rejects excess attempts without encouraging the same TCP-reset retry loop; it can be paired with a cautiously higher rate such as `54/minute` when filtered Android/Desktop routes need faster primary and media connections. The INPUT jump excludes `lo`, so WEB relay backend connections never share the `127.0.0.1` hashlimit bucket. Installers persist SYNFIX and optional TCPMSS iptables state with `netfilter-persistent` so it is restored after reboot.

Legacy `TCPMSS=88` ClientHello fragmentation is disabled by default for PQ-capable Caddy masking setups. Re-enable it only as an explicit fallback with `ENABLE_TCPMSS=true`. Both installers exclude loopback and remove the older loopback-inclusive TCPMSS rule.

### Optional host zapret2

Fresh installs default to **off**. Both installers ship a management helper.
When off, setup downloads no zapret2 release, installs no extra packages and
adds no service, queue or rules. Only lowercase `true` and `false` are valid.
On updates, omitting `ENABLE_ZAPRET2` preserves the service's enabled state.
The installers do not migrate or remove a previous `nfqws-mtproto` installation.
Resolve that conflict separately before enabling zapret2.

To opt in on a fresh host, choose one of these commands. Omit
`ENABLE_ZAPRET2=true` for a standard installation.

```bash
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install.sh \
  | sudo env MASK_DOMAIN=proxy.example.com ENABLE_ZAPRET2=true bash
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install_docker_compose.sh \
  | sudo env TLS_DOMAIN=proxy.example.com ENABLE_ZAPRET2=true bash
```

`make deploy SERVER=host ENABLE_ZAPRET2=true` also applies the setting on the
server. Manage the component independently on the host without reinstalling or
restarting the proxy. Use your installation directory if it differs.

```bash
cd /opt/mtproto-proxy
sudo env ENABLE_ZAPRET2=true python3 -I setup_zapret2.py    # install or update
sudo python3 -I setup_zapret2.py --status
sudo journalctl -u mtproto-zapret2 -n 50
sudo env ENABLE_ZAPRET2=false python3 -I setup_zapret2.py   # remove, same as --remove
```

Each enabled setup queries the [latest stable GitHub release](https://github.com/bol-van/zapret2/releases/latest).
It checks the official Linux archive against GitHub's SHA-256 before selecting
`nfqws2` and two Lua files. This trusts the upstream release and GitHub metadata.
The tag and digest appear in `--status` and the systemd unit. An unchanged
release reuses verified files. Service restarts never check for updates.
Failed downloads leave the previous version in place. Setup tries to restore
the previous unit if activation fails and exits nonzero. The proxy runs
independently. Removal leaves shared system packages and the helper installed.

Requires a Debian/Ubuntu systemd host (x86_64 or aarch64), the initial user
namespace, a host-network proxy, kernel NFQUEUE and nftables with `@ih` support.
Setup installs `nftables` if missing. Reserve `inet mtproto_zapret2`, queue
`45219` and mark bit `0x40000000`. The AmneziaWG namespace and bridged containers
bypass this host output path. Remove the component before switching to the tunnel.
Rerun the helper after changing the proxy port or reloading a firewall that
flushes the ruleset.

The service queues external TCP replies on the verified proxy port and socket
UID for SYN+ACK tracking and possible TLS ServerHello processing. It excludes
loopback, UDP and marked reinjections. The server profile attempts one split
after the first byte. Public masking and WEB/WEB-only HTTPS share that port and
can also match. Built-in `[censorship].desync` is independent. A ServerHello
already split across packets may skip this profile.

`--status` checks the listener, queue owner and rules. Compare counters before
and after an external connection. Matches alone do not prove segmentation or
improved reachability. Queue bypass covers an absent consumer. An overloaded
or stalled consumer can still add latency or lose packets. Keep this feature
off unless measurements on your route justify it.

### Self-Domain 404 Masking

For the recommended Reality-style self-domain masking flow, use a domain you own:

1. Create an `A` record, for example `proxy.example.com -> <VPS_IP>`.
2. If you use Cloudflare, keep this record **DNS only** (gray cloud), not proxied.
3. Keep public TCP `443` for `mtproto-proxy`; Caddy will answer `404` locally on `127.0.0.1:8443` for non-proxy clients.
4. Keep public TCP `80` reachable for Let's Encrypt HTTP-01 certificate issuance.

Fresh install with a self-domain masking domain:

```bash
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install.sh | \
  sudo env MASK_DOMAIN=proxy.example.com LE_EMAIL=admin@example.com bash
```

The installer writes `server.public_ip = "proxy.example.com"` and `censorship.tls_domain = "proxy.example.com"` on first install, configures Caddy on `127.0.0.1:8443` to return `404` for non-proxy requests, obtains a Let's Encrypt certificate via `:80`, configures X25519MLKEM768 (`0x11ec`) before x25519, installs a renewal hook that reloads Caddy, and generates links that use the domain. Docker Compose installs run Caddy as the `mtproto-mask-caddy` container; source installs run it as `mtproto-mask-caddy.service`. Existing installs can be converted with:

```bash
sudo env MASK_DOMAIN=proxy.example.com LE_EMAIL=admin@example.com \
  bash /opt/mtproto-proxy/setup_masking.sh
sudo systemctl restart mtproto-proxy
```

The Caddy backend intentionally does not publish a site body. Only `/.well-known/acme-challenge/` on port `80` is served for Let's Encrypt; all other HTTP/HTTPS requests receive `404`. If another service already owns public `:80`, stop it before running `setup_masking.sh` so Caddy can serve the ACME challenge.

To enable IPv6 hopping, provide Cloudflare API credentials plus your routed `/64` prefix. The installer stores these values in root-owned `/opt/mtproto-proxy/env.sh` (`0600`) and installs a root cron job that invokes `ipv6-hop.sh` every five minutes. A rotation publishes the new AAAA once the local address is usable, then retains the previous address for its DNS TTL. If Cloudflare does not confirm the update, the next invocation retries the same address. The separate `ipv6-hop.sh --auto` mode also retries pending rotations and otherwise uses its handshake-timeout heuristic. Installers use cron. `DNS_NAME` defaults to the masking TLS domain when omitted.

#### Obtaining Cloudflare Credentials

1. **`CF_ZONE` (Zone ID)**:
   - Go to your Cloudflare dashboard and select your active domain.
   - On the right sidebar of the Overview page, scroll down to the "API" section and copy the **Zone ID**.
2. **`CF_TOKEN` (API Token)**:
   - Click "Get your API token" below the Zone ID (or go to *My Profile -> API Tokens*).
   - Click **Create Token** -> **Create Custom Token**.
   - Permissions: `Zone` | `DNS` | `Edit`.
   - Zone Resources: `Include` | `Specific zone` | `<Your Domain>`.
   - Create the token and copy the secret string.
3. **`IPV6_PREFIX`**:
   - Use the routed `/64` prefix assigned to your VPS, without a trailing `::` (for example, `2001:db8:1234:5678`).
   - Optionally set `IPV6_INTERFACE` if your public interface is not `eth0`.

#### Enabling the Bypass during Installation

You can either pass variables directly inline:

```bash
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install.sh | \
  sudo CF_TOKEN=<your_cf_token> CF_ZONE=<your_zone_id> DNS_NAME=proxy.example.com IPV6_PREFIX=2001:db8:1234:5678 bash
```

Or, for a cleaner and more secure approach, create a `.env` file first (you can copy `.env.example` as a template):

```bash
export $(cat .env | xargs)
curl -sSf https://raw.githubusercontent.com/XXcipherX/mtproto.zig/main/deploy/install.sh | sudo -E bash
```

### Manual deploy

<details>
<summary>Step-by-step instructions</summary>

**1. Install Zig on the server**

```bash
# x86_64
curl -sSfL https://ziglang.org/download/0.17.1/zig-x86_64-linux-0.17.1.tar.xz | \
  sudo tar xJ -C /usr/local
sudo ln -sf /usr/local/zig-x86_64-linux-0.17.1/zig /usr/local/bin/zig

# Verify
zig version   # → 0.17.1
```

**2. Build the proxy**

```bash
git clone https://github.com/XXcipherX/mtproto.zig.git
cd mtproto.zig
zig build -Doptimize=fast
```

This builds genuine `fast` + PIE. Add `-Ddataplane_safety=true` to select
the optional hardened `safe` + PIE mode. The source installer and Docker
image also default to `fast`, with `DATAPLANE_SAFETY=true` as their opt-in.

Or cross-compile on your Mac for a baseline-compatible x86_64 target:

```bash
zig build -Doptimize=fast -Dtarget=x86_64-linux
scp zig-out/bin/mtproto-proxy root@<SERVER_IP>:/opt/mtproto-proxy/
```

For a modern x86_64 VPS where AES-NI support is known, use `-Dcpu=x86_64_v3+aes` to match the optimized CI/Docker variant and avoid the software-only AES backend warning.

**3. Configure**

```bash
sudo mkdir -p /opt/mtproto-proxy
sudo cp zig-out/bin/mtproto-proxy /opt/mtproto-proxy/

# Generate a random secret
SECRET=$(openssl rand -hex 16)
echo $SECRET

sudo tee /opt/mtproto-proxy/config.toml <<EOF
[general]
# use_middle_proxy = true               # Enable if you use @MTProxybot promo tags

[server]
port = 443
public_ip = "proxy.example.com"
# tag = "<your-promotion-tag>"   # Optional: 32 hex-char promotion tag from @MTProxybot
# max_connections = 10000        # Optional high-capacity override; startup auto-clamps unless unsafe_override_limits=true
# client_silence_close_sec = 0      # Unified bounded iOS wedge recovery; use 15 to enable

[censorship]
tls_domain = "proxy.example.com"
mask = true
mask_port = 8443
fast_mode = true

[access.users]
user = "$SECRET"
EOF
```

### &nbsp; Capacity & RAM Monitoring

On startup, the proxy uses the lower of host RAM and every visible limit from the process's active cgroup v2/v1 hierarchy, including parent groups and non-standard mount points, and prints a **CAPACITY** banner. The estimate reserves fixed headroom, splits the remaining allowance between guaranteed connection baselines and a process-wide dynamic-buffer budget, and enforces that budget as a hard runtime limit partitioned among workers. Because every normal runtime may receive mandatory CDN DC203 traffic, the baseline includes initial MiddleProxy buffers even when both optional DC1..5 routing preferences are disabled; the banner labels that case `direct DC1..5 + required DC203 middleproxy`. The displayed **RAM ceiling** is a baseline admission ceiling, not a promise that every admitted connection can simultaneously grow all MiddleProxy buffers and relay queues to their independent maxima. Its TLS working allowance deliberately remains conservative after moving relay reads to one scratch buffer per event loop, so the optimization does not inflate the advertised ceiling. Startup applies the RAM clamp unless `unsafe_override_limits = true`, then the independent FD clamp before sizing the pool and displaying the effective connection cap and rounded 90%/80% admission thresholds. It fails safely if an enforced limit cannot support 32 slots.

The memory estimate uses the effective total limit, not current `MemAvailable` or the cgroup `memory.high` throttle boundary. Numeric zero is a real hard limit in both cgroup v1 and v2. The main proxy's managed pool and the separate WEB relay's retained-buffer budget do not cover total stack RSS; leave headroom for other allocations, Caddy, kernel memory and other services.

Buffer failures at debug level retain the concrete error name and current sizes.
WEB `BufferBudgetExceeded` indicates a capacity/budget refusal; MiddleProxy logs
also identify the framing or scratch stage and managed usage. Allocator
`OutOfMemory` can reflect the managed budget, so correlate it with
`memory_pressure` before attributing it to exhausted host RAM.

User secrets and `tg://`/`t.me` links are redacted from the daemon banner by default so they do not enter journald or container logs. Use the one-shot `--print-links` mode in a private terminal to load the config, print the links, and exit before opening the listener. The existing `--show-secrets` flag remains available for an intentional foreground daemon run with secrets included in its startup banner.

Validate TOML syntax and cross-field semantics without opening a listener:

```bash
/opt/mtproto-proxy/mtproto-proxy --check-config /opt/mtproto-proxy/config.toml
```

The same validation runs automatically on every ordinary proxy and WEB-relay startup. It rejects unusable configurations such as an empty user set, invalid FakeTLS/WEB domains, a non-IPv4 `middle_proxy_nat_ip`, missing WEB masking backend, or colliding WEB listener ports.

**4. Install the systemd service**

```bash
sudo cp deploy/mtproto-proxy.service /etc/systemd/system/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin mtproto
sudo chown mtproto:mtproto /opt/mtproto-proxy/config.toml
sudo chmod 0640 /opt/mtproto-proxy/config.toml

sudo systemctl daemon-reload
sudo systemctl enable mtproto-proxy
```

**5. Open ports 443 and 80**

```bash
sudo ufw allow 443/tcp
sudo ufw allow 80/tcp   # Let's Encrypt HTTP-01 for self-domain masking
```

**6. Set up self-domain masking and start the proxy**

```bash
sudo env MASK_DOMAIN=proxy.example.com LE_EMAIL=admin@example.com \
  bash deploy/setup_masking.sh
sudo systemctl start mtproto-proxy
```

`setup_masking.sh` installs Caddy/certbot, obtains or reuses a Let's Encrypt certificate, configures the local HTTPS masking backend on `127.0.0.1:8443`, and updates `config.toml` for self-domain masking.

**7. Generate connection link**

For a source/systemd installation:

```bash
sudo /opt/mtproto-proxy/mtproto-proxy \
  /opt/mtproto-proxy/config.toml \
  --print-links
```

For a running Docker Compose installation:

```bash
docker exec -it mtproto-proxy \
  /usr/local/bin/mtproto-proxy \
  /etc/mtproto-proxy/config.toml \
  --print-links
```

This command does not start a second listener, so it can run while the service is active. It prints the access secrets only to the current terminal and exits. Keep the terminal and its scrollback private.

You can also build a link manually:

```
tg://proxy?server=<DOMAIN_OR_IP>&port=443&secret=ee<SECRET><HEX_DOMAIN>
```

Where `<HEX_DOMAIN>` is your `tls_domain` encoded as hex:

```bash
echo -n "proxy.example.com" | xxd -p
```

</details>

### Managing the service

```bash
# Status
sudo systemctl status mtproto-proxy

# Live logs
sudo journalctl -u mtproto-proxy -f

# Restart (e.g., after config change)
sudo systemctl restart mtproto-proxy

# Stop
sudo systemctl stop mtproto-proxy
```

## &nbsp; Monitoring

The project includes a lightweight, Zig-themed web dashboard for real-time server monitoring. It runs as a separate systemd service (~30 MB RAM). By default, it is accessible only via SSH tunnel — no ports are exposed to the internet, though this is configurable.

**Features:**
- **Interactive Charts** — glassmorphism hover tooltips with exact values and time
- **CPU & Memory** — live gauges with sparkline history charts (0–100% Y-axis)
- **Network** — realtime RX/TX throughput graph with X-axis timeline and auto-scaling Y-axis labels
- **Proxy stats** — active connections, handshakes, total served, drops breakdown
- **AmneziaWG** — tunnel status, endpoint, handshakes, transfer metrics (optional, auto-hides if not installed)
- **Live logs** — WebSocket-streamed `journalctl` output with color-coded log levels, search, and filters
- **Poll controls** — adjustable refresh interval (1s–10s), pause/resume, data freshness indicator

### Deploy

```bash
make deploy-monitor SERVER=<SERVER_IP>
```

This uploads `deploy/monitor/` (Python FastAPI backend + static frontend), installs Python dependencies (`fastapi`, `uvicorn`, `psutil`, `websockets`), creates a `proxy-monitor` systemd service, and starts it. By default, it binds to `127.0.0.1:61208`; the optional `[monitor]` section in `config.toml` is read by `deploy/monitor/server.py` only and is ignored by the `mtproto-proxy` binary itself.

### Access

By default, the dashboard binds to `127.0.0.1` only — access it via SSH tunnel:

```bash
make monitor SERVER=<SERVER_IP>
# Then open http://localhost:61208
```

Or manually:

```bash
ssh -L 61208:localhost:61208 root@<SERVER_IP>
# open http://localhost:61208
```

### Structure

```
deploy/monitor/
├── server.py          # FastAPI backend (stats API + WebSocket log streaming)
├── install.sh         # Server-side install script
└── static/
    ├── index.html     # Dashboard markup
    ├── style.css      # Zig-themed dark UI
    └── app.js         # Charts, gauges, live logs, poll controls
```

## &nbsp; AmneziaWG Tunnel (Blocked Regions)

If your server is in a country that blocks Telegram at the network level (e.g., Russia — ТСПУ blocks TCP to Telegram DCs), you can route proxy traffic through an **AmneziaWG VPN tunnel** inside an isolated **network namespace**.

```
Client ──→ VPS:443 ──→ [iptables DNAT] ──→ 10.200.200.2:443
              (host)        (host)              (tg_proxy_ns)
                                                     │
                                                mtproto-proxy
                                                     │
                                               awg0 (tunnel)
                                                     │
                                             Telegram DC servers
```

**Key design:** the tunnel runs strictly inside a network namespace. Host SSH and other services are completely unaffected.

### Prerequisites

- An **AmneziaWG client config file** (`.conf`) — export it from the AmneziaVPN app or get it from your VPN provider
- The `.conf` must contain `[Interface]` (with `PrivateKey`, AmneziaWG junk fields) and `[Peer]` (with `Endpoint`)
- A VPS with **Ubuntu 24.04** in the target region

### Tunnel deploy via Makefile

From your workstation:

```bash
make deploy-tunnel SERVER=<VPS_IP> AWG_CONF=awg.conf PASSWORD=<root_password>
```

For a brand-new self-domain install, bootstrap the server with `MASK_DOMAIN=proxy.example.com` first, then use `make deploy-tunnel-only`; the current `make deploy-tunnel` path goes through `make migrate`, whose installer step is non-interactive and does not pass `MASK_DOMAIN`. The command above is suitable when the server is already bootstrapped or when the existing config already has a masking domain.

Optionally choose tunnel mode for `use_middle_proxy` handling:

```bash
make deploy-tunnel SERVER=<VPS_IP> AWG_CONF=awg.conf TUNNEL_MODE=middleproxy
```

This will:
1. Set up SSH key, install deps, build and deploy the proxy (via `make migrate`)
2. Install **amneziawg-tools** (DKMS kernel module + userspace tools)
3. Create network namespace `tg_proxy_ns` with AmneziaWG tunnel inside
4. Set up **DNAT** (incoming proxy port, default `:443`, → namespace) and **policy routing** (responses go back to client, not into tunnel)
5. Patch the systemd service to run the proxy inside the namespace and apply selected tunnel mode (`direct` by default)
6. Validate connectivity to all 5 Telegram DCs through the tunnel
7. Print the ready-to-use `tg://` link

### Add tunnel to existing proxy

If the proxy is already installed and running:

```bash
make deploy-tunnel-only SERVER=<VPS_IP> AWG_CONF=awg.conf
```

With explicit mode:

```bash
make deploy-tunnel-only SERVER=<VPS_IP> AWG_CONF=awg.conf TUNNEL_MODE=preserve
```

### On the server directly

```bash
scp awg.conf root@<VPS_IP>:/tmp/awg.conf
ssh root@<VPS_IP> 'bash /opt/mtproto-proxy/setup_tunnel.sh /tmp/awg.conf middleproxy'
```

### How it works

| Component | Location | Purpose |
|-----------|----------|---------|
| `awg0` | Inside `tg_proxy_ns` | Encrypted tunnel to Telegram DCs |
| `veth_main` ↔ `veth_ns` | Host ↔ Namespace | Bridge for client traffic |
| iptables DNAT | Host | Forwards the configured proxy port (default `:443`) to `10.200.200.2:<port>` |
| Policy routing (`from 10.200.200.2 table 100`) | Inside namespace | Response packets return via veth (not via tunnel) |
| `mtproto-proxy` | Inside `tg_proxy_ns` | Listens on `:443`, connects to Telegram via `awg0` |

> **Note** &nbsp; Tunnel setup supports three modes: `direct` (default, regular DC traffic stays direct; media still prefers MiddleProxy when available), `preserve` (keeps current config), and `middleproxy` (sets `use_middle_proxy=true`). Use `middleproxy` if you want full promo-tag parity for regular traffic through the tunnel.
> Adding `[general]` during tunnel setup preserves the config file's owner, group, and permissions.

> **Note** &nbsp; For local masking (`mask_port = 8443`) in tunnel netns mode, masking is now auto-routed to host-side Caddy (`10.200.200.1:8443`) by deploy scripts/runtime — no extra config key is required.

> **Note** &nbsp; If WEB mode is already enabled, `setup_tunnel.sh` also refreshes its Caddy listener and relay backend automatically (`10.200.200.1:8444` → `10.200.200.2:443`). Ordinary MTProto and WEB links remain active together.

> **Note** &nbsp; `mtproto-mask-health.timer` probes the local Caddy masking listener every minute. It restarts Caddy on failure and reports a failed check if the listener remains unreachable. The MTProto service is supervised independently.

Masking setup reuses a working HTTP-01 webroot or an existing certificate without
switching the listener to HTTP-only. It applies the proxy configuration after the
local HTTPS listener returns 404. A failed setup restores the previous managed
Caddy configuration, certificate files, and service state.

> **Note** &nbsp; To check tunnel status: `ssh root@<VPS_IP> 'ip netns exec tg_proxy_ns awg show'`

### Managing the tunnel

```bash
# Check tunnel status
ssh root@<VPS_IP> 'ip netns exec tg_proxy_ns awg show'

# Check proxy logs
ssh root@<VPS_IP> 'journalctl -u mtproto-proxy -f'

# Check masking monitor status/logs
ssh root@<VPS_IP> 'systemctl status mtproto-mask-health.timer --no-pager'
ssh root@<VPS_IP> 'journalctl -t mtproto-mask-health -n 50 --no-pager'

# Restart (recreates namespace + tunnel)
ssh root@<VPS_IP> 'systemctl restart mtproto-proxy'

# Test DC connectivity through tunnel
ssh root@<VPS_IP> 'ip netns exec tg_proxy_ns nc -zw3 149.154.167.50 443 && echo OK'
```

## &nbsp; Configuration

Create a `config.toml` in the project root:

```toml
[general]
use_middle_proxy = true                         # Telemt-compatible ME mode for promo parity
force_media_middle_proxy = true                 # Prefer ME for negative DC1..5 media paths; DC203 always uses ME
ad_tag = "1234567890abcdef1234567890abcdef"    # Optional alias for [server].tag

[server]
port = 443
public_ip = "proxy.example.com"             # Same domain as tls_domain for self-domain masking links
# middle_proxy_nat_ip = "203.0.113.10"      # Optional IPv4 override for MiddleProxy NAT/AES derivation
backlog = 4096                             # TCP listen queue size
middleproxy_buffer_kb = 2048               # ME C2S/S2C buffers grow on demand up to this cap; runtime caps effective value at 3840 KiB
max_connections = 512                      # Safe default for small (1 vCPU / ~1 GB) VPS
# workers = 1                             # 1=original loop; 0=bounded auto; 2..16=explicit multi-worker
idle_timeout_sec = 120
# idle_timeout_jitter_pct = 15             # Per-connection idle timeout jitter in percent; 0 disables
# client_silence_close_sec = 0             # Unified bounded iOS wedge recovery; use 15 to enable
handshake_timeout_sec = 15
# graceful_shutdown_timeout_sec = 15       # Drain active connections after SIGINT/SIGTERM; a second signal forces exit
# dc_connect_timeout_sec = 10              # Per-DC TCP connect ceiling; 0 still shares the global budget across candidates
tag = "1234567890abcdef1234567890abcdef"   # Optional: promotion tag from @MTProxybot
log_level = "info"                         # Runtime log level: debug, info, warn, err
rate_limit_per_subnet = 30                # Max new connections/sec per /24 subnet (0 = disabled)
# unsafe_override_limits = false           # Set true to disable auto-clamp of max_connections

[monitor]
# Optional: read only by the separate proxy-monitor service
# host = "127.0.0.1"                       # Bind address for dashboard. Use "0.0.0.0" to expose externally
# port = 61208                             # TCP port for the dashboard

[web]
# Optional Telegram WEB transport (Desktop/Android/iOS). setup_web.sh writes these
# values and extends the existing Caddy instance; ordinary MTProto remains on
# unless only=true is selected.
# enabled = true
# only = false                              # Mask direct MTProto and serve only the trusted WEB relay
# domain = "web.example.com"               # Must differ from censorship.tls_domain
# public_dir = "/srv/web.example.com"       # Optional bounded static site; unset keeps bodyless 404
# base_path = "phcf2vfe7zgbrslg"           # Empty/omitted = root v1; non-empty = path-bound v2
# Ordinary requests receive the same empty 404 as the masking domain
# listen = "127.0.0.1"                     # Plain HTTP/WebSocket relay, local only
# port = 8081
# backend = "127.0.0.1:443"                # Use 10.200.200.2:443 in tunnel-netns mode
# mask_backend = "127.0.0.1:8444"          # Caddy listener with PROXY v2 support
# ws_path = "/api/v1/socket"
# trust_forwarded_for = true
# client_ip_header = "x-forwarded-for"
# trusted_http_sources = []                 # HTTP terminator IPs only; loopback is implicit
# check_origin = true                       # Missing is allowed; supplied Origin must match exactly
# max_sessions = 8
# max_streams = 32
# max_buffer_mb = 128                       # Retained queue/list allocation budget
# relay_sources = []                       # Extra trusted relay IP literals; loopback is implicit

[censorship]
tls_domain = "proxy.example.com"
mask = true
mask_port = 8443
# mask_relay_max_secs = 300                # Probe-cover lifetime; 0 disables, WEB carriers are exempt
desync = false                            # Set true to opt into Split-TLS and its handshake delay
# desync_split_delay_ms = 3                # Base delay, used only with desync=true
# desync_split_jitter_ms = 2               # Extra 0..N ms, used only with desync=true
# fake_cert_size = 0                       # 0 chooses 2400..3600 once at process startup
drs = false
fast_mode = true

[access.users]
alice = "00112233445566778899aabbccddeeff"
bob   = "ffeeddccbbaa99887766554433221100"

[access.direct_users]
alice = true   # direct where possible; CDN DC203 still requires MiddleProxy
# bob = true   # optional
```

<details>
<summary>Configuration reference</summary>

| Section | Key | Default | Description |
|---------|-----|---------|-------------|
| `[general]` | `use_middle_proxy` | `false` | Telemt-compatible ME mode for regular DC1..5. Optional ME routes can fall back only when the requested DC has a real direct endpoint; CDN DC203 is always MiddleProxy |
| `[general]` | `force_media_middle_proxy` | `true` | Prefer MiddleProxy for negative DC1..5 media paths even if regular DC traffic stays direct. It does not control CDN DC203, which has no raw direct endpoint |
| `[general]` | `ad_tag` | _(none)_ | Telemt-compatible alias for promotion tag; ignored if `[server].tag` is set |
| `[server]` | `port` | `443` | TCP port to listen on |
| `[server]` | `public_ip` | _(none)_ | IP/domain used in generated links. Set it explicitly when using `--print-links` or `--show-secrets`; external discovery is intentionally unavailable in the one-shot path and is not allowed to delay listener startup. For self-domain masking, use the same domain as `tls_domain`. Tunnel deploy scripts preserve an existing domain instead of replacing it with the tunnel exit IP |
| `[server]` | `middle_proxy_nat_ip` | _(auto-detect)_ | Optional IPv4 override used in MiddleProxy NAT/AES derivation. Automatic discovery refreshes with MiddleProxy metadata and retains the last good IPv4 on failure. It uses the AWG endpoint only inside the active tunnel namespace, otherwise it probes public egress. `public_ip` is client-facing link metadata. |
| `[server]` | `backlog` | `4096` | TCP listen queue size (for high-traffic loads) |
| `[server]` | `max_connections` | `512` | Configured concurrent connection cap (small-VPS tuned default, parser lower bound 32), distinct from the banner's baseline RAM ceiling. On Linux, startup applies the RAM clamp unless `unsafe_override_limits=true`, then the FD clamp before sizing the managed pool and printing the effective cap. It fails safely if either enforced limit cannot support 32 slots |
| `[server]` | `workers` | `1` | MTProto data-plane loops. `1` retains single-worker behavior; `0` auto-selects by available CPUs, at least 32 slots and a managed budget of at least 8 MiB or MiddleProxy scratch plus 4 MiB per worker; `2..16` selects an explicit count and fails startup if the effective budgets cannot support it. Connection, security, and managed-memory caps remain process-wide; WEB relay and Caddy remain separate processes |
| `[server]` | `idle_timeout_sec` | `120` | Established relay idle timeout in seconds (parser lower bound 5). Pre-first-byte admission uses a separate fixed 10-second deadline |
| `[server]` | `idle_timeout_jitter_pct` | `15` | Per-connection random jitter applied once when the slot is admitted to `idle_timeout_sec` (`±N%`, clamped to `0..100`). The effective timeout is then reused for every deadline update, floored to at least 5 seconds and at least half the base timeout. Set `0` to disable |
| `[server]` | `client_silence_close_sec` | `0` | Unified proxy-side recovery for the field-captured iOS `bad_server_salt` silence pattern on generic DC relays. A request must first reach the upstream socket, subsequent server payload must begin within the [MtProtoKit-derived 12-second window](https://github.com/TelegramMessenger/Telegram-iOS/blob/f1dd7a2dbd02cbbf513e75d5695d8d36d1cf5838/submodules/MtProtoKit/Sources/MTTcpConnection.m#L677), and the response timer starts only after the client output queue drains. This fixed proxy window also applies when optional Rust is selected; Rust has different client watchdogs. Because MTProto payload and client platform are not visible to the relay, this is a bounded timing heuristic applied to the same pattern from any client, not iOS identification or message matching. Any client progress cancels it; media/DC203, masking, half-closed, backpressured, and graceful-shutdown paths are excluded. Every recovery is bounded per real client IP + access user + DC to `T`, `2T`, `4T` (up to four parallel relays per wave); after three waves, ordinary idle timeout takes over for 30 minutes from the most recent actual breaker close. Normal matching traffic does not extend that cooldown. A mature healthy continuation upgrades only the diagnostic confidence (`proven`), never bypasses the group budget. `0` disables it; values below `10` or not below `idle_timeout_sec` are rejected; `15` is recommended |
| `[server]` | `handshake_timeout_sec` | `15` | Timeout for completing handshake after first byte (parser lower bound 5) |
| `[server]` | `graceful_shutdown_timeout_sec` | `15` | Drain deadline after the first SIGINT/SIGTERM (parser lower bound 1). New accepts stop immediately; a second signal or expiry forcibly closes remaining connections |
| `[server]` | `dc_connect_timeout_sec` | `10` | Per-endpoint TCP connect ceiling for Telegram DC and MiddleProxy candidates. Every attempt is also capped by its share of the remaining global handshake budget, including the final MiddleProxy candidate and reserved direct fallback. `0` disables only the configured ceiling; global budget sharing remains active |
| `[server]` | `middleproxy_buffer_kb` | `2048` | MiddleProxy per-direction buffer cap in KiB. Active ME connections start with 16 KiB C2S/S2C buffers and grow on demand up to `min(middleproxy_buffer_kb, 3840)` KiB; each event loop also keeps lazy shared scratch buffers. The effective cap leaves 256 KiB for MP/TLS framing inside the 4 MiB relay-queue limit. Default 2048 leaves headroom for 1 MiB media parts; values below 1024 may still cause `MiddleProxyBufferOverflow` on media-heavy traffic (Stories, video messages). Parser lower bound is 64 KiB |
| `[server]` | `tag` | _(none)_ | Optional 32 hex-char promotion tag from [@MTProxybot](https://t.me/MTProxybot), carried only in MiddleProxy `RPC_PROXY_REQ`. Direct DC connections and direct fallback omit it |
| `[server]` | `log_level` | `"info"` | Runtime log verbosity: `debug` (authenticated client IPs plus all DC routing, relay, and close details), `info` (default — connection stats, warnings), `warn`, `err`. Change without recompilation; takes effect on restart |
| `[server]` | `rate_limit_per_subnet` | `30` | Max new connections per second per /24 (IPv4) or /48 (IPv6) subnet. Blocks scanner/DPI-probe flood. Set `0` to disable |
| `[server]` | `unsafe_override_limits` | `false` | Disable auto-clamping of `max_connections` to the baseline RAM admission ceiling. The shared dynamic-buffer hard limit remains enforced. Use only when the container/service limit as well as host RAM are sufficient |
| `[monitor]` | `host` | `"127.0.0.1"` | Bind address for the optional monitoring dashboard HTTP server. This section is read by `proxy-monitor`, not by the proxy binary. Set to `"0.0.0.0"` to expose on all interfaces (warning: no built-in auth) |
| `[monitor]` | `port` | `61208` | TCP port for the optional monitoring dashboard HTTP server |
| `[web]` | `enabled` | `false` | Enable the separate WEB relay process and the trusted relay path in the data plane |
| `[web]` | `only` / `web_only` | `false` | When WEB is enabled, mask direct MTProto for every non-relay peer. Existing `tg://proxy` links stop working; relay trust comes only from the address returned by `accept()` |
| `[web]` | `domain` | _(none)_ | Public ASCII DNS hostname placed in `tg://webproxy` links. It must differ from `censorship.tls_domain`; changing it invalidates existing WEB capabilities/links |
| `[web]` | `public_dir` | _(none)_ | Optional operator-owned static directory loaded once at relay startup. The path is inside the relay/container filesystem and must be readable. Exact routes support MIME/ETag; hidden files, symlinks, traversal and oversized trees are excluded. Unset preserves bodyless ordinary 404s |
| `[web]` | `base_path` | `""` | Optional case-sensitive carrier prefix without surrounding slashes. Empty keeps root v1 routes; non-empty moves bridge/WebSocket below `/<base_path>/`, uses a path-bound v2 capability, and requires a `0x70`-marked link secret. Changing it invalidates existing WEB links and sessions |
| `[web]` | `listen` / `host` | `"127.0.0.1"` | Plain HTTP/WebSocket relay bind address behind Caddy. Keep it on loopback for the bundled deployment |
| `[web]` | `port` | `8081` | Local relay listener port |
| `[web]` | `backend` | `127.0.0.1:<server.port>` | MTProto data-plane endpoint opened for each logical WEB stream. Tunnel-netns installs use `10.200.200.2:443` |
| `[web]` | `mask_backend` | _(none)_ | Local Caddy TLS listener that accepts PROXY v2 for WEB-domain SNI, normally `127.0.0.1:8444` or `10.200.200.1:8444` from the tunnel namespace |
| `[web]` | `ws_path` | `"/api/v1/socket"` | Same-origin WebSocket endpoint embedded in the bridge page. Canonical ASCII absolute path, at most 2048 bytes: no dot segments (including encoded variants), malformed percent escapes, query, fragment, backslashes, or characters rewritten by browsers. It has no bearer query; the short-lived token is carried only in `Sec-WebSocket-Protocol` |
| `[web]` | `trust_forwarded_for` | `true` | Read the real browser address from the configured forwarded header, but only from loopback or `trusted_http_sources`; the right-most entry of the last field line is used |
| `[web]` | `client_ip_header` | `"x-forwarded-for"` | Header Caddy uses to pass the real browser address to the relay |
| `[web]` | `trusted_http_sources` | `[]` | Extra IP literals trusted only as HTTP terminators for forwarded client identity. This does not grant data-plane relay trust; loopback is implicit |
| `[web]` | `check_origin` | `true` | Permit a missing `Origin` for native WebViews; if supplied, require one exact `https://<web.domain>` value |
| `[web]` | `max_sessions` | `8` | Concurrent carrier sessions across all users, not devices/accounts; an Android availability check may consume another session. Carriers also count toward the relay's HTTP limit. The default budgets 320 proxy slots including HTTP headroom within the 512-slot small-VPS profile |
| `[web]` | `max_streams` | `32` | Server cap on logical MTProto streams per carrier, independent of the client's cap. Each stream consumes one data-plane connection; excess OPENs receive CLOSE without terminating existing streams |
| `[web]` | `max_buffer_mb` | `128` | Aggregate hard ceiling for retained WEB-relay list capacities, queue blocks/freelists and queue pointer capacity; separate from the main proxy pool and excludes other RSS/kernel allocations |
| `[web]` | `relay_sources` | `[]` | Extra IP literals trusted to send PROXY-prefixed direct-obfuscated WEB streams; loopback is implicit while WEB is enabled |
| `[censorship]` | `tls_domain` | `"google.com"` | FakeTLS SNI domain. With `mask_port=443`, unauthenticated clients are forwarded to this domain directly. For self-domain masking, set it to your own domain and point its DNS A record to the VPS. Since June 2026, the real masking endpoint should negotiate X25519MLKEM768 (`0x11ec`) in one round; classical-x25519-only domains can be a passive marker |
| `[censorship]` | `mask` | `true` | Forward unauthenticated connections to the configured masking target to defeat active probing |
| `[censorship]` | `mask_port` | `443` | Masking target port. `443` connects to `tls_domain:443`; non-443 values connect to a local address on that port (`127.0.0.1:<mask_port>`, or `10.200.200.1:<mask_port>` inside tunnel netns), so that port must be served by Caddy or another local backend. Use `8443` for self-domain Caddy so public `443` remains owned by `mtproto-proxy` |
| `[censorship]` | `mask_relay_max_secs` | `300` | Maximum lifetime in seconds from accept for ordinary masking/probe connections to the configured backend. WEB-domain HTTPS/WebSocket carriers and authenticated MTProto relays are exempt; explicit `0` disables this cap |
| `[censorship]` | `desync` | `false` | Opt into splitting fake `ServerHello` into `1 byte + short pause + rest`; the default sends it without an intentional pause |
| `[censorship]` | `desync_split_delay_ms` | `3` | Base delay between the first fake `ServerHello` byte and the remaining bytes, only with `desync=true` |
| `[censorship]` | `desync_split_jitter_ms` | `2` | Random extra delay added to `desync_split_delay_ms` (`0..N` ms per connection), only with `desync=true` |
| `[censorship]` | `fake_cert_size` | `0` | Fake TLS encrypted-certificate AppData size in bytes. `0` chooses one random size in `2400..3600` at process startup; explicit values take priority and are clamped to `256..16384` |
| `[censorship]` | `drs` | `false` | Dynamic Record Sizing: start S2C FakeTLS records at 1369 bytes, then use the 16367-byte bulk cap after 8 records |
| `[censorship]` | `fast_mode` | `false` | **Recommended** for direct-path traffic, including fallback from MiddleProxy connect or handshake failure. Delegates S2C AES encryption to Telegram DC and reduces proxy CPU/RAM pressure |
| `[access.users]` | `<name>` | -- | Unique 32 hex-char secret (16 bytes) per user. Reusing the same bytes across names fails validation |
| `[access.direct_users]` | `<name> = true` | _(none)_ | Optional per-user MiddleProxy bypass. `<name>` must match a user from `[access.users]`; the bypass covers regular and media paths with real direct endpoints, without promotion even if a global tag is configured. CDN DC203 always uses its required MiddleProxy. Values `false`/`0`/`no` remove a previous duplicate entry. Alias section: `[access.admins]` |

</details>

`client_silence_fast_close_sec` and `client_silence_fast_after_idle_sec` were removed in favor of the single bounded `client_silence_close_sec` policy. Remove the legacy keys before upgrading; strict config parsing rejects unknown keys.

Outbound FakeTLS application payloads are capped at 16367 bytes with either DRS policy. The `16384 - 17` cap uses the TLS 1.3 inner content-type and 16-byte tag margin as a sizing heuristic to avoid repeated bulk `0x4000` wire lengths; FakeTLS does not add that AEAD framing. Real TLS 1.3 permits ciphertext length `0x4000`, so this cap is not a protocol requirement or a guarantee against fingerprinting ([RFC 8446 §5.2](https://www.rfc-editor.org/rfc/rfc8446#section-5.2), [RFC 5116 §5.1](https://www.rfc-editor.org/rfc/rfc5116#section-5.1)).

Ordinary masking/probe relays have a default absolute lifetime of 300 seconds from accept. Activity can extend their idle deadline but never this lifetime cap. An explicit `mask_relay_max_secs = 0` disables the cap; any other explicit value is preserved. Idle timeout still applies independently, including to WEB carriers and authenticated MTProto relays. Source/Compose installers and the Docker entrypoint omit this key and inherit the runtime default; existing explicit settings are preserved.

The default `fake_cert_size = 0` uses one size for every connection and both classical/PQ responses during that process's lifetime; a restart can choose another size. AppData contents remain freshly randomized per response. The `2400..3600` range is a fallback sizing heuristic. Set an explicit size if you have a measured masking-backend profile; the fallback alone does not establish a profile match or anti-DPI effectiveness.

Built-in Split-TLS is opt-in: set `[censorship].desync = true` to split fake `ServerHello` with the configured delay and jitter (3–5 ms with default timing). Source/Compose installers and the Docker entrypoint omit this key, so their generated configs use the `false` default. Existing configs explicitly setting `true` continue to opt in after an upgrade. Both installers read this setting for the Split-TLS summary. Host zapret2 is configured separately.

> **Operational note** &nbsp; High-churn mobile networks can produce many normal disconnects (`ConnectionResetByPeer`/`EndOfStream`). In release builds these are logged at debug level to keep production logs signal-focused.

The runtime log filter also skips diagnostic-only client-IP/address formatting and close-lifetime clock reads when their level is disabled. Enabled messages retain the same details; `log_level` takes effect on restart for both ordinary proxy and WEB relay processes.
On Linux, both daemons send log records to a bounded nonblocking pipe drained
by a dedicated stderr writer. The proxy's writer emits the full startup banner
and configuration warnings before draining runtime records, keeping them in
order on stderr. CLI commands such as `--print-links` still use stdout for their
output. A stalled log sink can cause runtime records to be dropped when the pipe
fills. Shutdown waits up to 100 ms for the remaining logs.

Before rejecting an allocation at a worker's dynamic-buffer limit, the ordinary
proxy releases enough free cached queue pages for one retry. Active output and
MiddleProxy buffers stay owned, and replacement growth still counts both old
and new storage. The cache remains available when allocations fit the budget.
The ordinary proxy rounds each page-backed allocation to the actual OS page
size for the worker budget and the connection capacity estimate. Linux hosts
with larger pages can therefore have a lower safe connection count.

> **Operational note** &nbsp; `deploy/mtproto-proxy.service` ships with `LimitNOFILE=131582` to allow higher custom caps when needed. Default `max_connections=512` is tuned for small VPS profiles; increase it only after capacity testing.

> **Shutdown note** &nbsp; The bundled systemd and Docker Compose definitions allow 25 seconds for the proxy's default 15-second graceful drain before the supervisor may force termination.

> **Operational note** &nbsp; SNI routing reads the ClientHello independently of FakeTLS cipher and key-share selection. The strict authentication parser rejects inconsistent nested lengths and non-32-byte Session IDs. Current Telegram MTProto-over-TLS clients use a 32-byte Session ID, which the proxy echoes in its TLS-like ServerHello template.

FakeTLS prepares keyed HMAC state once per configured user at startup and copies
it for each authentication trial. This avoids repeated inner-pad preparation and
one SHA-256 block compression per tried secret. Timestamp and replay checks remain
in place. Changing user secrets requires a restart, which rebuilds the cache;
derived states are securely wiped when startup fails or the process stops.

> **Operational note** &nbsp; The parser rejects unknown sections, unknown proxy keys, keys outside a section, and malformed non-comment lines. `[monitor].host` and `[monitor].port` remain accepted for the separate dashboard service. Socket ports must be in `1..65535`, and `backlog` must fit Linux's signed listen backlog range; invalid numeric values keep their safe defaults with a warning. Diagnostics identify the key or line number and reason but never echo raw config values or lines, which may contain credentials. Config load failures exit non-zero.

> **Operational note** &nbsp; If `accept()` hits `EMFILE`/`ENFILE`, the listener temporarily disables `EPOLLIN`, waits 500ms, and retries. In periodic `conn stats`, the first `paused=` flag reflects this fd-quota backoff.

> **Operational note** &nbsp; On startup, `max_connections` is automatically clamped to an effective-memory estimate derived from host RAM and the lowest readable limit in the process's cgroup hierarchy. After kernel/process headroom, half of the remaining allowance backs guaranteed connection baselines and half is reserved for dynamic relay/MiddleProxy buffers. Set `unsafe_override_limits = true` to disable only the RAM connection-count clamp; the FD clamp and shared runtime buffer limit remain enforced. Admission control pauses new accept batches at 90% connection occupancy, resumes at or below 80%, and limits concurrent unauthenticated sockets per source subnet.

> **Operational note** &nbsp; MiddleProxy C2S/S2C buffers start at 16 KiB per direction and grow lazily. Relay pages, retained free-list pages, MiddleProxy stream buffers, scratch, and temporary replacement buffers during growth are charged to worker-local hard budgets whose sum is the original process limit. A denied allocation is reported as `worker ... memory_pressure+=...`; an optional shrink keeps its existing buffer, while required growth closes the requesting path or uses direct fallback where available. This avoids reserving every connection's independent worst case simultaneously. Configured `middleproxy_buffer_kb` values above 3840 are accepted but the per-direction runtime cap remains 3840 KiB, leaving 256 KiB of framing headroom inside the 4 MiB relay queue.

> **Operational note** &nbsp; Relay reads drain available 32 KiB chunks within one epoll dispatch until blocked, backpressured or stopped by a phase/EOF change. Reads and writes share a 256 KiB and 64-operation budget per dispatch, including pending-output flushes, so a busy connection yields to other ready connections. Ordinary IN and graceful RDHUP use the same handlers; epoll remains level-triggered for the next dispatch.

MiddleProxy retains empty buffers between 64 and 128 KiB during a burst, avoiding
repeated grow/shrink allocations for consecutive large messages. Sixteen completed
passes with at most 16 KiB of buffered input shrink that direction to 16 KiB; large
or accumulating input resets the count. Empty buffers above 128 KiB shrink immediately.
Silent burst connections may retain 128 KiB per direction until further traffic or
teardown. Retained storage stays charged to the worker budget; optional shrink OOM
keeps the existing buffer and does not interrupt relay output.

> **Operational note** &nbsp; The proxy limits new connections to 30/sec per /24 subnet by default (`rate_limit_per_subnet`). Native IPv6 keys retain all 48 prefix bits, while IPv4-mapped IPv6 shares the native IPv4 `/24` key. This blocks ТСПУ scanners and DPI replay probes without affecting legitimate Telegram clients.

> **Operational note** &nbsp; Self-domain masking expects DNS `A proxy.example.com -> <VPS_IP>`, Cloudflare DNS-only mode if used, public TCP `80` for Let's Encrypt, public TCP `443` for `mtproto-proxy`, and local Caddy TLS on `127.0.0.1:8443` returning `404` for non-proxy requests. Docker Compose installs serve that local Caddy endpoint from the `mtproto-mask-caddy` container; source installs serve it from `mtproto-mask-caddy.service`. `setup_masking.sh` serves ACME HTTP-01 on `:80` and configures Caddy with `x25519mlkem768 x25519` curves. The `ee` link secret changes when `tls_domain` changes, so regenerate client links after changing the domain.

> **Tip** &nbsp; Generate a random secret: `openssl rand -hex 16`

> **Note** &nbsp; The documented sections and aliases are compatible with the Rust-based `telemt` proxy; unsupported keys are rejected instead of silently falling back to defaults.

> **Note** &nbsp; For compatibility, `fast_mode` is accepted in `[general]`, `[server]`, or `[censorship]`; all three set the same runtime flag.

> **Note** &nbsp; The parser supports inline `#` / `;` comments after values and treats duplicate owned string/user/direct-user entries as last-write-wins without leaking previous allocations.

> **Note** &nbsp; MiddleProxy settings (regular DC1..5 endpoints + media-path endpoints + shared secret), NAT discovery, and masking DNS resolution run in background without holding up listener startup. Metadata and all masking candidates refresh hourly, with reactive early refresh after stalled MiddleProxy handshakes and bundled MiddleProxy defaults as fallback. Shutdown cancels active resolver, HTTPS, and curl tasks before joining the updater; an unsafe resolver configuration leaves the previous masking candidates intact and is retried on the next refresh.

## &nbsp; Troubleshooting ("Updating...")

`netfilter-persistent` restores SYNFIX and TCPMSS. The installers
and SYNFIX helper preserve the previous saved rules if a new snapshot
fails, and report persistence errors instead of silently claiming success.
They tolerate the brief systemd manager restart that can follow package updates
before treating boot-service enablement as failed.
An error does not roll back live rules: resolve it and rerun setup before rebooting.
Standalone SYNFIX setup requires the `iptables-persistent` and
`netfilter-persistent` packages. TCPMSS remains opt-in; loopback traffic remains
excluded from SYNFIX, zapret2 and TCPMSS. The zapret2 service manages its
own volatile nftables table outside these snapshots.

If your Telegram app is stuck on "Updating...", your provider or network is dropping the connection.

### 0. Runtime expectations (important)

This proxy uses one Linux `epoll` event loop by default, or one per configured MTProto worker. Each loop retains its own monotonic `timerfd` and indexed min-heap with one scheduled wakeup per active slot; there is no fixed polling cadence or full-slot timeout scan. Relay idle extensions may retain an earlier wakeup, which rechecks the actual deadline before closing. If you see stale guidance mentioning `SO_RCVTIMEO`/fixed max-lifetime, treat it as outdated.

### 1. Check runtime health and fd pressure first

Before chasing client/network hypotheses, inspect the new low-noise runtime signals:

```bash
ssh root@<VPS_IP> 'journalctl -u mtproto-proxy --since "30 min ago" --no-pager | grep -E "MTProto worker|conn stats|global drops:|memory_pressure|auto-clamping max_connections|baseline RAM ceiling|RAM admission clamp|max_connections clamped|fd quota reached|failed to resume accepts|connection saturation|saturation eased"'
ssh root@<VPS_IP> 'cat /proc/$(pgrep -f mtproto-proxy)/limits | grep "open files"'
```

Interpretation:

- `RAM ceiling` in the startup banner is the baseline admission ceiling derived from effective memory; `Configured` is the effective runtime cap after startup's RAM and `RLIMIT_NOFILE` checks. The managed pool is sized from that final cap. `auto-clamping max_connections ...` identifies a RAM reduction; `max_connections clamped ... due to RLIMIT_NOFILE` identifies an FD reduction. `ProxyState.run` retains the FD guard for direct callers.
- `WEB budget` includes backend streams and the relay's HTTP limit with carriers counted once. It is potential proxy occupancy when HTTP crosses the masking listener, not reserved slots. `Admission` prints the rounded pause/resume counts as well as 90%/80%; the pause is checked before each accept batch, while the hard connection cap is enforced for every accepted slot.
- `fd quota reached ... pausing accepts for 500ms` means the listener hit `EMFILE`/`ENFILE` and intentionally backed off instead of busy-looping.
- `conn stats: worker=... local_active=... global_active=... local_pool_drops+=... paused=<fd_pause>/<saturation_pause> worker_managed_buf=<used>/<limit>KiB peak=<peak>KiB` distinguishes worker-local usage from process-wide connection totals. Worker budgets sum to the process dynamic-buffer limit; neither field is whole-process RSS. Sustained local pool drops before the global cap suggest uneven reuseport distribution; try fewer workers or a higher safe connection cap.
- `global drops: ... rate+=...` means the process-wide per-subnet rate limiter rejected excess new connections.
- `global drops: ... hs_budget+=...` means either the global handshake-inflight budget or the process-wide per-subnet unauthenticated-socket allowance rejected a new handshake.
- `global drops: ... mp_fallback+=...` means the MiddleProxy path degraded and the proxy recovered by reconnecting directly to the same DC.
- `relay first EOF: client+=... upstream+=...` counts which side first ended reads on relay connections; it is a process-wide delta printed only by worker 0, not a count of all disconnects.
- `worker ... memory_pressure+=...` means a relay page or MiddleProxy buffer allocation reached that worker's partition of the process hard limit; sustained increments call for a larger effective memory limit or a lower connection/traffic target.
- `connection saturation ...` and `saturation eased ...` are the 90%/80% admission-control logs; if the second `paused=` flag is `true`, raise capacity only after checking RAM and probe results.

If you use the AmneziaWG tunnel deployment path, also confirm the namespace tunnel is up:

```bash
ssh root@<VPS_IP> 'ip netns exec tg_proxy_ns awg show'
ssh root@<VPS_IP> 'ip netns exec tg_proxy_ns nc -zw3 149.154.167.50 443 && echo OK'
```

### 2. AAAA exists, but server IPv6 is not actually working

This proxy supports IPv6, but your VPS must have real end-to-end IPv6 routing.
If DNS has an `AAAA` record and the server has no usable global IPv6 route, iOS often tries IPv6 first, waits for timeout, then falls back to IPv4. This usually looks like a ~3-8 second connect delay.

Quick checks:

```bash
dig +short proxy.example.com A
dig +short proxy.example.com AAAA
ip -6 addr show scope global
ip -6 route
```

If `AAAA` exists but the server has no working global IPv6/default route, remove `AAAA` and keep only `A` until IPv6 is fully configured.

### 3. Home Wi-Fi restricts IPv4

Often, mobile networks will connect instantly because they use **IPv6**, but Home Wi-Fi internet providers block the destination's IPv4 address directly at the gateway.
**Solution:** Enable **IPv6 Prefix Delegation** on your home Wi-Fi router. 
- Go to your router's admin panel (e.g., `192.168.1.1`).
- Find the **IPv6** or **WAN/LAN** settings.
- Enable `IPv6`, and specifically check **IA_PD** (Prefix Delegation) for the WAN/DHCP client, and **IA_NA** for the LAN/DHCP Server.
- Reboot the router and verify your phone gets an IPv6 address at [test-ipv6.com](https://test-ipv6.com). 

### 4. Commercial / Premium VPNs Block Traffic

If your iPhone is connected to a **commercial/premium VPN** and stuck on "Updating...", the VPN provider is actively dropping the MTProto TLS traffic using their own DPI.
**Solutions**:
- **Switch Protocol**: Try switching the VPN protocol (e.g., Xray/VLESS to WireGuard).
- **Self-Host**: Use a self-hosted VPN (like AmneziaWG) on your own server.

### 5. Co-located WireGuard (Docker routing)

If you run both this proxy and AmneziaVPN (or a WireGuard Docker container) **on the same server**, iOS clients will route proxy traffic inside the VPN tunnel, and Docker will drop the bridge packets.
**Solution**: Allow traffic from the VPN Docker subnet:
```bash
iptables -I DOCKER-USER -s 172.29.172.0/24 -p tcp --dport 443 -j ACCEPT
```

### 6. DC203 media resets

If only media-heavy sessions fail on non-premium clients, check MiddleProxy logs first:

```bash
sudo journalctl -u mtproto-proxy --since "15 min ago" | grep -E "dc=203|Middle-proxy"
```

On startup the proxy refreshes DC203 metadata from Telegram automatically, regardless of the optional DC1..5 MiddleProxy preferences. If your server cannot reach `core.telegram.org`, it uses bundled defaults. DC203 has no real direct endpoint, so its route never falls back to a raw direct stream; if no MiddleProxy candidate is available, the connection fails closed and requests a debounced metadata refresh.

## &nbsp; License

[MIT](LICENSE) &copy; 2026 Aleksandr Kalashnikov
