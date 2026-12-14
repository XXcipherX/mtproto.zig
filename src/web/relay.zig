//! The WEB proxy relay: an HTTPS site that carries MTProto for Telegram Desktop 7.1+.
//!
//! ## What it is
//!
//! Desktop's WEB proxy type opens **no MTProto socket of its own**. A hidden native
//! WebView navigates to the configured root or `https://<domain>/<base_path>/?bridge=…`,
//! and the page shuttles multiplexed frames over a same-origin WebSocket. On the wire the
//! censor sees a genuine browser TLS handshake to an ordinary website — real fingerprint, real HTTP,
//! real CA-chained certificate — because it *is* one.
//!
//! This process terminates that carrier and, for each logical stream the client opens,
//! dials the stock MTProxy next door (us) and pipes the bytes through untouched. It never
//! looks inside them: the client's MTProxy obfuscation and the proxy's user
//! authentication are end-to-end, exactly as with a direct connection.
//!
//!     browser TLS ─▶ [terminator: Caddy / CDN] ─▶ relay ─▶ mtproto-proxy ─▶ Telegram
//!
//! ## Why its own process, and its own event loop
//!
//! Own *process* (`mtproto-proxy web-relay`, unit `mtproto-web-relay.service`): a fault
//! here must not take the data plane down with it. In optional safe builds,
//! a runtime safety trap aborts only this process. It remains the same binary, so
//! Docker and source updates still replace a single proxy artifact.
//!
//! Own *event loop*: `std.http.Server` exists in Zig 0.17 and even has `respondWebSocket`,
//! but it is a blocking `Io.Reader`/`Io.Writer` API (thread-per-connection) and its
//! `readSmallMessage` rejects every fragmented frame. A session here has to multiplex one
//! WebSocket against N backend sockets, so it needs readiness notification anyway. This
//! loop is the same shape as the data plane's: level-triggered epoll, `data.fd` tagging,
//! and close deferred to the top of the next iteration so the kernel cannot recycle an fd
//! number inside one event batch.
//!
//! ## Flow control
//!
//! Every stream starts with an implicit 4 MiB window in each direction (never negotiated;
//! both halves simply assume it). We spend `send_window` to push DATA at the client and
//! only replenish `recv_window` when drained client bytes are announced in WINDOW.
//! Pending grants remain unavailable to the client, including while throttled.
//!
//! Protocol reference: tdesktop `docs/web-proxy-plan.md` §6–§8.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const linux = std.os.linux;

const config = @import("../config.zig");
const crypto = @import("../crypto/crypto.zig");
const runtime_io = @import("../runtime/io.zig");
// Keep WEB resolver, queue and socket error policies local; epoll creation and
// TCP tuning primitives are shared through runtime helpers.
const socket_utils = @import("socket_utils.zig");
const net_helpers = @import("net_helpers.zig");
const dns_cache = @import("dns_cache.zig");
const message_queue = @import("message_queue.zig");
const queue_io = @import("queue_io.zig");

const proxy_protocol = @import("proxy_protocol.zig");
const trusted_peers = @import("trusted_peers.zig");

const capability = @import("capability.zig");
const credential_index = @import("credential_index.zig");
const frame = @import("frame.zig");
const http = @import("http.zig");
const page = @import("page.zig");
const ws = @import("ws.zig");
const tokens = @import("tokens.zig");
const public_site = @import("site.zig");

const log = std.log.scoped(.web);

const Address = net_helpers.Address;
const MessageQueue = message_queue.MessageQueue;
const closeFd = socket_utils.closeFd;
const nowMs = socket_utils.nowMs;

// ── tunables ──────────────────────────────────────────────────────────────────

/// Accepts per readiness notification, so one busy moment cannot starve the loop.
const accept_batch_limit: usize = 64;
/// How long the listener stays disarmed after running out of file descriptors.
const accept_backoff_ms: i64 = 500;
const event_loop_wait_ms: i32 = 50;
const read_buf_size: usize = 64 * 1024;

/// A client has this long to finish a request head, and this long to send another
/// request on a kept-alive connection.
const http_head_timeout_ms: i64 = 15_000;
const http_idle_timeout_ms: i64 = 30_000;

const backend_connect_timeout_ms: i64 = 10_000;
const session_hello_timeout_ms: i64 = 10_000;

/// Sessions are kept alive by PING/PONG, not by traffic: an idle MTProto connection is
/// legitimately silent for minutes.
const ping_interval_ms: i64 = 20_000;
const session_silence_timeout_ms: i64 = 90_000;

/// Coalesce WINDOW grants the way tdesktop does — flush at 256 KiB or on the next tick.
const window_flush_bytes: u32 = 256 * 1024;

/// Largest DATA payload we emit. tdesktop caps its own at the same 64 KiB.
const data_frame_size: usize = 64 * 1024;

/// Stop draining backends into a carrier this far behind.
const carrier_high_water: usize = 4 * 1024 * 1024;

/// Long debug waits get a bounded progress report; short waits log transitions only.
const read_pause_report_ms: i64 = 5_000;

/// Hard ceiling on one carrier's outbound queue. Past this the client is simply not
/// reading, and the queue is memory we can never hand over.
const carrier_queue_limit: usize = 8 * 1024 * 1024;

/// Hard ceiling on one stream's queue towards the backend. The client's own credit
/// already bounds this at the 4 MiB window; the backend is loopback, so anything near
/// this means the proxy is wedged and the stream is better off dead.
const backend_queue_limit: usize = frame.initial_stream_window + 256;

/// Pause pipelined requests while a large response is still queued.
const http_high_water: usize = 256 * 1024;

/// Recently-closed stream ids we tolerate late frames for, mirroring tdesktop's own
/// retention: an ordinary cross-direction close race must not fail unrelated streams.
const closed_history: usize = 4096;

pub const Error = error{
    WebProxyDisabled,
    MissingDomain,
    InvalidDomain,
    InvalidBasePath,
    InvalidBackend,
    NoUsersConfigured,
};

// ── options ───────────────────────────────────────────────────────────────────

/// Everything the relay needs, resolved once from `[web]` + `[access.users]`.
pub const Options = struct {
    /// Canonical A-label hostname, exactly as it appears in `tg://webproxy` links and in
    /// the capability HMAC.
    domain: []const u8,
    /// Canonical optional prefix without leading or trailing slashes.
    base_path: []const u8,
    listen_host: []const u8,
    listen_port: u16,
    ws_path: []const u8,
    backend: Address,
    max_sessions: u32,
    max_streams: u32,
    /// Aggregate ceiling on retained buffer allocations across all connections.
    max_buffer_bytes: usize,
    trust_forwarded_for: bool,
    client_ip_header: []const u8,
    check_origin: bool,
    public_dir: ?[]const u8 = null,
    trusted_http_sources: []const []const u8 = &.{},

    pub fn fromConfig(cfg: *const config.Config, domain_buf: []u8) Error!Options {
        if (!cfg.web.enabled) return error.WebProxyDisabled;
        if (cfg.users.count() == 0) return error.NoUsersConfigured;
        const raw_domain = cfg.web.domain orelse return error.MissingDomain;
        const domain = capability.normalizeHost(raw_domain, domain_buf) catch return error.InvalidDomain;
        const base_path = cfg.web.effectiveBasePath();
        capability.validateBasePath(base_path) catch return error.InvalidBasePath;
        return .{
            .domain = domain,
            .base_path = base_path,
            .listen_host = cfg.web.effectiveHost(),
            .listen_port = cfg.web.port,
            .ws_path = cfg.web.effectiveWsPath(),
            .backend = undefined, // resolved by the caller, which may do DNS
            .max_sessions = cfg.web.max_sessions,
            .max_streams = cfg.web.max_streams,
            .max_buffer_bytes = @as(usize, cfg.web.max_buffer_mb) * 1024 * 1024,
            .trust_forwarded_for = cfg.web.trust_forwarded_for,
            .client_ip_header = cfg.web.effectiveClientIpHeader(),
            .check_origin = cfg.web.check_origin,
            .public_dir = cfg.web.public_dir,
            .trusted_http_sources = cfg.web.trusted_http_sources,
        };
    }
};

/// Parse `[web].backend` (`host:port`), defaulting to this proxy on loopback.
pub fn resolveBackend(allocator: std.mem.Allocator, io: std.Io, cfg: *const config.Config) !Address {
    const spec = cfg.web.backend orelse {
        return net_helpers.ip4(.{ 127, 0, 0, 1 }, cfg.port);
    };
    const colon = std.mem.findScalarLast(u8, spec, ':') orelse return error.InvalidBackend;
    const host = std.mem.trim(u8, spec[0..colon], "[] ");
    const port = std.fmt.parseInt(u16, spec[colon + 1 ..], 10) catch return error.InvalidBackend;
    if (host.len == 0) return error.InvalidBackend;
    // Match getAddressList's literal fast path without allocating a temporary list.
    if (Address.parse(host, port)) |literal| return literal else |_| {}
    const list = net_helpers.getAddressList(allocator, io, host, port) catch return error.InvalidBackend;
    defer list.deinit();
    if (list.addrs.len == 0) return error.InvalidBackend;
    return list.addrs[0];
}

/// Place one absolute carrier route under the canonical base path. The bridge
/// passes `"/"`, producing either `/` or `/<base>/`; endpoint suffixes retain
/// their leading slash and produce `/<base>/api/...` without normalization.
fn prefixedPath(allocator: std.mem.Allocator, base_path: []const u8, suffix: []const u8) ![]u8 {
    std.debug.assert(suffix.len > 0 and suffix[0] == '/');
    if (base_path.len == 0) return allocator.dupe(u8, suffix);
    return allocator.print("/{s}{s}", .{ base_path, suffix });
}

// ── capabilities ──────────────────────────────────────────────────────────────

const UserCapability = struct {
    value: capability.Capability,
    user: []const u8,
};

fn buildCapabilityIndex(allocator: std.mem.Allocator, io: std.Io, caps: []const UserCapability) !credential_index.PrefixIndex {
    var index = try credential_index.PrefixIndex.init(io);
    errdefer index.deinit(allocator);
    for (caps) |cap| try index.add(allocator, &cap.value);
    return index;
}

/// Precompute the bridge capability for every configured user, in both secret encodings
/// tdesktop accepts for a WEB proxy (`dd…` random-padding, which our links use, and a
/// bare 16-byte secret). `ee` FakeTLS secrets are excluded by construction — the client
/// reports them as `Status::Unsupported`.
fn buildCapabilities(
    allocator: std.mem.Allocator,
    cfg: *const config.Config,
    domain: []const u8,
    base_path: []const u8,
) ![]UserCapability {
    var list: std.ArrayList(UserCapability) = .empty;
    errdefer list.deinit(allocator);
    var it = @constCast(&cfg.users).iterator();
    while (it.next()) |entry| {
        const secret = entry.value_ptr.*;
        try list.append(allocator, .{
            .value = capability.deriveForPaddedSecret(domain, base_path, secret),
            .user = entry.key_ptr.*,
        });
        try list.append(allocator, .{
            .value = capability.derive(domain, base_path, &secret),
            .user = entry.key_ptr.*,
        });
    }
    return list.toOwnedSlice(allocator);
}

// ── connection model ──────────────────────────────────────────────────────────

const ConnKind = enum { http, websocket, backend };

const ReadPause = struct {
    since_ms: ?i64 = null,
    episodes: u32 = 0,
    completed_ms: u64 = 0,

    fn totalMs(self: ReadPause, now: i64) u64 {
        const elapsed: u64 = if (self.since_ms) |since| @intCast(@max(0, now -| since)) else 0;
        return self.completed_ms +| elapsed;
    }

    fn observe(self: *ReadPause, blocked: bool, now: i64) void {
        if (blocked == (self.since_ms != null)) return;
        if (blocked) {
            self.since_ms = now;
            self.episodes +|= 1;
        } else {
            self.completed_ms = self.totalMs(now);
            self.since_ms = null;
        }
    }
};

/// Only observed at debug level. The two constraints may overlap; their durations
/// describe parked read eligibility, not proof that the backend has bytes ready.
const BackendReadDebug = struct {
    window: ReadPause = .{},
    carrier: ReadPause = .{},
    last_report_ms: i64 = 0,

    fn changed(self: BackendReadDebug, window: bool, carrier: bool) bool {
        return window != (self.window.since_ms != null) or carrier != (self.carrier.since_ms != null);
    }

    fn observe(self: *BackendReadDebug, window: bool, carrier: bool, now: i64) bool {
        if (!self.changed(window, carrier) and
            (!(window or carrier) or now -| self.last_report_ms < read_pause_report_ms)) return false;
        self.window.observe(window, now);
        self.carrier.observe(carrier, now);
        self.last_report_ms = now;
        return true;
    }

    fn finish(self: *BackendReadDebug, now: i64) void {
        self.window.observe(false, now);
        self.carrier.observe(false, now);
    }
};

const BackendReadState = struct {
    readable: bool = false,
    window_blocked: bool = false,
    carrier_blocked: bool = false,
};

const Conn = struct {
    accounted_bytes: usize = 0,
    batch: std.ArrayList(u8) = .empty,
    batch_pending: bool = false,
    batch_frames: usize = 0,
    fd: posix.fd_t,
    kind: ConnKind,
    peer: Address,
    out: MessageQueue,
    /// Request head (http) or WebSocket byte stream (websocket).
    in: std.ArrayList(u8) = .empty,
    /// Reassembly buffer for a fragmented WebSocket message.
    msg: std.ArrayList(u8) = .empty,
    msg_active: bool = false,
    want_in: bool = false,
    want_out: bool = false,
    backend_hup: bool = false,
    hup_parked: bool = false,
    /// Deadline in monotonic ms; 0 disables.
    deadline_ms: i64 = 0,
    /// Close as soon as the out queue drains (a final HTTP response or a CLOSE frame).
    close_after_flush: bool = false,
    session: ?*Session = null,
    stream: ?*Stream = null,
    connecting: bool = false,
    backend_candidates: net_helpers.AddressCandidates = .{},
    backend_next: usize = 0,
    /// Diagnostics for the one failure mode that matters here — bytes arriving from the
    /// proxy but never reaching the client. Comparing `rx_bytes` against the proxy's own
    /// `s2c=` for the same connection localises a stall to one side of the socket in a
    /// single log line. Stall counters count blocked read passes; read_debug tracks
    /// distinct pause episodes and their elapsed time only when debug is enabled.
    rx_bytes: u64 = 0,
    /// Lifetime diagnostic totals saturate; they must never affect relay safety.
    rx_passes: u32 = 0,
    stall_window: u32 = 0,
    stall_carrier: u32 = 0,
    read_debug: BackendReadDebug = .{},
    /// Client credit seen on the last read pass. Sampled here because closeStream
    /// detaches the stream before closeConn logs, so reading it at close is always 0.
    last_window: u32 = 0,

    fn deadlineExpired(self: *const Conn, now: i64) bool {
        return self.deadline_ms != 0 and now >= self.deadline_ms;
    }

    fn httpCanRead(self: *const Conn) bool {
        return !self.close_after_flush and self.out.total_len <= http_high_water;
    }
};

const Stream = struct {
    id: u32,
    session: *Session,
    /// Backend socket, or null once it is gone.
    conn: ?*Conn = null,
    /// Credit we may spend sending DATA to the client.
    send_window: u32 = frame.initial_stream_window,
    /// Credit the client may spend sending DATA to us.
    recv_window: u32 = frame.initial_stream_window,
    /// Drained credit awaiting a WINDOW frame; not included in recv_window.
    pending_grant: u32 = 0,
    /// Bytes queued to the backend that are ours, not the client's (the PROXY header).
    /// Draining those must not hand the client credit it never spent.
    grant_debt: usize = 0,
};

const Session = struct {
    conn: *Conn,
    user: []const u8,
    /// The real browser address, announced to the proxy with a PROXY-protocol header so
    /// per-IP accounting, flood guard and Telegram all see the actual client.
    client_addr: ?Address,
    welcomed: bool = false,
    carrier_token: ?tokens.Token = null,
    tearing_down: bool = false,
    streams: std.AutoHashMapUnmanaged(u32, *Stream) = .empty,
    closed_ids: []u32 = &.{},
    closed_pos: usize = 0,
    last_rx_ms: i64 = 0,
    last_ping_ms: i64 = 0,
    ping_payload: [8]u8 = @splat(0),
    needs_window_flush: bool = false,
    /// DATA frames and payload bytes pushed at the client. Their ratio is the average
    /// frame size. Several complete frames can share one native bridge crossing.
    data_frames: u64 = 0,
    data_bytes: u64 = 0,
    /// Most streams this carrier ever held at once, and how many OPENs were refused for
    /// being over `max_streams`. Reported when the session closes: without it, hitting
    /// the cap looks to the client like an ordinary connection failure and to the
    /// operator like nothing at all.
    streams_high_water: u32 = 0,
    streams_refused: u32 = 0,

    fn rememberClosed(self: *Session, id: u32) void {
        if (self.closed_ids.len == 0 or self.recentlyClosed(id)) return;
        self.closed_ids[self.closed_pos] = id;
        self.closed_pos = (self.closed_pos + 1) % self.closed_ids.len;
    }

    fn recentlyClosed(self: *const Session, id: u32) bool {
        for (self.closed_ids) |seen| {
            if (seen == id and id != 0) return true;
        }
        return false;
    }
};

test "closed stream retention keeps the full protocol history" {
    var ids: [4096]u32 = @splat(0);
    var session = Session{ .conn = undefined, .user = "test", .client_addr = null, .closed_ids = &ids };
    for (1..4097) |id| session.rememberClosed(@intCast(id));
    try std.testing.expect(session.recentlyClosed(1));
    try std.testing.expect(session.recentlyClosed(4096));
    try std.testing.expect(!session.recentlyClosed(0));
}

test "duplicate closed ids do not evict other tombstones" {
    var ids: [4]u32 = @splat(0);
    var session = Session{ .conn = undefined, .user = "test", .client_addr = null, .closed_ids = &ids };
    for (1..5) |id| session.rememberClosed(@intCast(id));
    for (0..8) |_| session.rememberClosed(4);
    session.rememberClosed(5);
    try std.testing.expect(!session.recentlyClosed(1));
    try std.testing.expect(session.recentlyClosed(2));
    try std.testing.expect(session.recentlyClosed(3));
    try std.testing.expect(session.recentlyClosed(4));
    try std.testing.expect(session.recentlyClosed(5));
}

test "backend queue accommodates the granted window and PROXY header" {
    try std.testing.expect(backend_queue_limit >= frame.initial_stream_window + 52);
    try std.testing.expect(ws.max_message >= frame.max_payload + frame.header_size);
}

// ── the relay ─────────────────────────────────────────────────────────────────

pub fn signalMask() posix.sigset_t {
    var mask = posix.sigemptyset();
    posix.sigaddset(&mask, .TERM);
    posix.sigaddset(&mask, .INT);
    posix.sigaddset(&mask, .HUP);
    return mask;
}

pub const Relay = struct {
    allocator: std.mem.Allocator,
    /// Borrowed from main; the DNS refresh thread is joined by deinit.
    io: std.Io,
    opts: Options,
    backend_dns: ?*dns_cache.Cache = null,
    backend_dns_id: usize = 0,
    caps: []UserCapability,
    cap_prefixes: credential_index.PrefixIndex = .{},
    bridge_path: []u8,
    websocket_path: []u8,
    site: public_site.Site = .{},
    carrier_tokens: tokens.Store = .{},

    epoll_fd: posix.fd_t,
    /// Exercise re-arm failure without issuing an invalid syscall in tests.
    fail_next_add_fd_for_test: if (builtin.is_test) bool else void = if (builtin.is_test) false else {},
    fail_next_mod_fd_for_test: if (builtin.is_test) bool else void = if (builtin.is_test) false else {},
    listen_fd: posix.fd_t,
    signal_fd: posix.fd_t,

    conns: std.AutoHashMapUnmanaged(posix.fd_t, *Conn) = .empty,
    pending_close: std.ArrayList(posix.fd_t) = .empty,
    /// Closed connections whose memory is released at the top of the next loop
    /// iteration, together with their fd. See `closeConn`.
    pending_free: std.ArrayList(*Conn) = .empty,
    batch_fds: std.ArrayList(posix.fd_t) = .empty,
    /// Reused snapshot of connection fds, so timers can close connections without
    /// mutating the map they are walking.
    tick_scratch: std.ArrayList(posix.fd_t) = .empty,
    /// While set, the listener's read interest is disarmed after fd exhaustion.
    accept_resume_ms: i64 = 0,
    session_count: u32 = 0,
    http_count: u32 = 0,

    bytes_out: u64 = 0,
    buffered_bytes: usize = 0,
    streams_refused: u64 = 0,
    accepts_refused: u64 = 0,
    /// Soft backpressure before the hard budget enforced at every buffer mutation.
    throttled: bool = false,
    stop: bool = false,
    read_buf: [read_buf_size]u8 = undefined,
    /// Borrowed only during a dispatch, timer visit or deferred batch flush.
    io_budget: ?*queue_io.IoBudget = null,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, opts: Options, cfg: *const config.Config) !Relay {
        const caps = try buildCapabilities(allocator, cfg, opts.domain, opts.base_path);
        errdefer allocator.free(caps);
        var cap_prefixes = try buildCapabilityIndex(allocator, io, caps);
        errdefer cap_prefixes.deinit(allocator);

        const bridge_path = try prefixedPath(allocator, opts.base_path, "/");
        errdefer allocator.free(bridge_path);

        const websocket_path = try prefixedPath(allocator, opts.base_path, opts.ws_path);
        errdefer allocator.free(websocket_path);

        var site = try public_site.Site.load(allocator, io, opts.public_dir);
        errdefer site.deinit(allocator);

        const epoll_fd = try socket_utils.epollCreate();
        errdefer closeFd(epoll_fd);

        const listen_fd = try listen(opts.listen_host, opts.listen_port);
        errdefer closeFd(listen_fd);

        const mask = signalMask();
        const signal_fd = try posix.signalfd(-1, &mask, linux.SFD.CLOEXEC | linux.SFD.NONBLOCK);
        errdefer closeFd(signal_fd);
        const cache = try dns_cache.Cache.create(allocator, io);
        errdefer cache.destroy();
        const spec = cfg.web.backend;
        const colon = if (spec) |value| std.mem.findScalarLast(u8, value, ':') orelse return error.InvalidBackend else 0;
        const host = if (spec) |value| std.mem.trim(u8, value[0..colon], "[] ") else "127.0.0.1";
        const port = if (spec) |value| try std.fmt.parseInt(u16, value[colon + 1 ..], 10) else cfg.port;
        const addresses = try net_helpers.getAddressList(allocator, io, host, port);
        defer addresses.deinit();
        const dns_id = try cache.add(host, port, net_helpers.AddressCandidates.init(addresses.addrs));
        try cache.start();

        return .{
            .allocator = allocator,
            .io = io,
            .opts = opts,
            .backend_dns = cache,
            .backend_dns_id = dns_id,
            .caps = caps,
            .cap_prefixes = cap_prefixes,
            .bridge_path = bridge_path,
            .websocket_path = websocket_path,
            .site = site,
            .epoll_fd = epoll_fd,
            .listen_fd = listen_fd,
            .signal_fd = signal_fd,
        };
    }

    pub fn deinit(self: *Relay) void {
        if (self.backend_dns) |cache| cache.destroy();
        var it = self.conns.valueIterator();
        while (it.next()) |conn_ptr| {
            const conn = conn_ptr.*;
            // Sessions and their streams hang off the websocket connection, so they have
            // to be released here too — closeConn is not what runs on this path.
            if (conn.kind == .websocket) {
                if (conn.session) |session| {
                    var streams = session.streams.valueIterator();
                    while (streams.next()) |stream_ptr| self.allocator.destroy(stream_ptr.*);
                    session.streams.deinit(self.allocator);
                    self.allocator.free(session.closed_ids);
                    self.allocator.destroy(session);
                }
            }
            closeFd(conn.fd);
            self.destroyConn(conn);
        }
        self.conns.deinit(self.allocator);
        for (self.pending_close.items) |fd| closeFd(fd);
        self.pending_close.deinit(self.allocator);
        for (self.pending_free.items) |conn| self.destroyConn(conn);
        self.pending_free.deinit(self.allocator);
        self.batch_fds.deinit(self.allocator);
        self.tick_scratch.deinit(self.allocator);
        closeFd(self.signal_fd);
        closeFd(self.listen_fd);
        closeFd(self.epoll_fd);
        self.allocator.free(self.caps);
        self.cap_prefixes.deinit(self.allocator);
        self.allocator.free(self.bridge_path);
        self.allocator.free(self.websocket_path);
        self.site.deinit(self.allocator);
        self.carrier_tokens.deinit(self.allocator);
    }

    pub fn run(self: *Relay) !void {
        try self.addFd(self.listen_fd, true, false);
        try self.addFd(self.signal_fd, true, false);
        var backend_buf: [64]u8 = undefined;
        log.info("web relay listening on {s}:{d} for https://{s}{s} (ws {s}, backend {s})", .{
            self.opts.listen_host,
            self.opts.listen_port,
            self.opts.domain,
            self.bridge_path,
            self.websocket_path,
            socket_utils.formatAddress(self.opts.backend, &backend_buf),
        });

        var events: [128]linux.epoll_event = undefined;
        var last_tick_ms = nowMs();
        while (!self.stop) {
            self.drainPendingCloses();

            const rc = linux.epoll_wait(self.epoll_fd, events[0..].ptr, @intCast(events.len), event_loop_wait_ms);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                else => |err| return posix.unexpectedErrno(err),
            }
            const n: usize = @intCast(rc);
            for (events[0..n]) |ev| {
                const fd = ev.data.fd;
                if (fd == self.signal_fd) {
                    var info: linux.signalfd_siginfo = undefined;
                    const size = posix.read(fd, std.mem.asBytes(&info)) catch continue;
                    if (size == @sizeOf(linux.signalfd_siginfo)) {
                        if (info.signo == @backingInt(posix.SIG.HUP)) {
                            log.info("SIGHUP received; relay configuration changes require a restart", .{});
                        } else self.stop = true;
                    }
                    continue;
                }
                if (fd == self.listen_fd) {
                    try self.acceptNew();
                    continue;
                }
                const conn = self.conns.get(fd) orelse continue;
                self.dispatch(conn, ev.events);
            }
            self.flushBatches();

            const now = nowMs();
            if (now - last_tick_ms >= event_loop_wait_ms) {
                last_tick_ms = now;
                self.tick(now);
                self.flushBatches();
            }
        }
        log.info("web relay shutting down", .{});
    }

    // ── epoll plumbing ────────────────────────────────────────────────────────

    /// RDHUP is subscribed to only while we actually want to read. A connection parked
    /// by flow control avoids repeated half-close hints. An established backend with
    /// unmaskable HUP is removed entirely by sync() until reads can resume.
    fn addFd(self: *Relay, fd: posix.fd_t, want_in: bool, want_out: bool) !void {
        if (builtin.is_test) {
            if (self.fail_next_add_fd_for_test) {
                self.fail_next_add_fd_for_test = false;
                return error.SystemResources;
            }
        }
        var flags: u32 = linux.EPOLL.ERR | linux.EPOLL.HUP;
        if (want_in) flags |= linux.EPOLL.IN | linux.EPOLL.RDHUP;
        if (want_out) flags |= linux.EPOLL.OUT;
        var ev = linux.epoll_event{ .events = flags, .data = .{ .fd = fd } };
        const rc = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_ADD, fd, &ev);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            else => |err| return posix.unexpectedErrno(err),
        }
    }

    fn modFd(self: *Relay, fd: posix.fd_t, want_in: bool, want_out: bool) !void {
        if (builtin.is_test) {
            if (self.fail_next_mod_fd_for_test) {
                self.fail_next_mod_fd_for_test = false;
                return error.SystemResources;
            }
            // In-memory queue fixtures have no kernel interest set.
            if (self.epoll_fd < 0 or fd < 0) return;
        }
        var flags: u32 = linux.EPOLL.ERR | linux.EPOLL.HUP;
        if (want_in) flags |= linux.EPOLL.IN | linux.EPOLL.RDHUP;
        if (want_out) flags |= linux.EPOLL.OUT;
        var ev = linux.epoll_event{ .events = flags, .data = .{ .fd = fd } };
        const rc = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_MOD, fd, &ev);
        if (linux.errno(rc) != .SUCCESS) return posix.unexpectedErrno(linux.errno(rc));
    }

    fn delFd(self: *Relay, fd: posix.fd_t) void {
        var ev = linux.epoll_event{ .events = 0, .data = .{ .fd = fd } };
        _ = linux.epoll_ctl(self.epoll_fd, linux.EPOLL.CTL_DEL, fd, &ev);
    }

    /// Close is deferred to the top of the next loop iteration: the kernel recycles fd
    /// numbers eagerly, and a number reused inside one event batch would misattribute a
    /// stale hangup to a fresh connection.
    fn deferClose(self: *Relay, fd: posix.fd_t) void {
        self.pending_close.appendAssumeCapacity(fd);
    }

    fn drainPendingCloses(self: *Relay) void {
        for (self.pending_close.items) |fd| closeFd(fd);
        self.pending_close.clearRetainingCapacity();
        for (self.pending_free.items) |conn| self.destroyConn(conn);
        self.pending_free.clearRetainingCapacity();
    }

    /// A connection is alive exactly while its fd is still mapped. Callers hold the fd,
    /// not the pointer, precisely so this stays true after a re-entrant close.
    fn alive(self: *const Relay, fd: posix.fd_t) bool {
        return self.conns.contains(fd);
    }

    // ── accept ────────────────────────────────────────────────────────────────

    fn acceptNew(self: *Relay) !void {
        var accepted: usize = 0;
        while (accepted < accept_batch_limit) : (accepted += 1) {
            const result = socket_utils.acceptClient(self.listen_fd) catch |err| switch (err) {
                error.ConnectionAborted, error.ConnectionResetByPeer => continue,
                error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded, error.SystemResources => {
                    // Level-triggered epoll would re-notify immediately and spin the loop
                    // at 100% CPU, so disarm the listener and come back on a timer — the
                    // same pause the data plane applies for the same reason.
                    log.warn("accept failed ({any}); pausing accepts for {d}ms", .{ err, accept_backoff_ms });
                    try self.modFd(self.listen_fd, false, false);
                    self.accept_resume_ms = nowMs() + accept_backoff_ms;
                    return;
                },
                else => {
                    log.warn("accept failed: {any}", .{err});
                    return;
                },
            } orelse return;

            // Includes upgraded carriers and slack for cover-site traffic.
            const http_cap = config.Config.Web.httpConnectionLimit(self.opts.max_sessions);
            if (self.http_count >= http_cap) {
                var oldest: ?*Conn = null;
                var peers = self.conns.valueIterator();
                while (peers.next()) |candidate| {
                    const idle = candidate.*;
                    if (idle.kind != .http or idle.in.items.len != 0 or !idle.out.isEmpty()) continue;
                    if (oldest == null or idle.deadline_ms < oldest.?.deadline_ms) oldest = idle;
                }
                if (oldest) |idle| self.closeConn(idle, "idle HTTP connection evicted for capacity");
            }
            if (self.http_count >= http_cap) {
                self.accepts_refused +|= 1;
                closeFd(result.fd);
                continue;
            }
            socket_utils.setTcpNoDelay(result.fd);
            const conn = self.createConn(result.fd, .http, result.addr) catch {
                closeFd(result.fd);
                continue;
            };
            conn.deadline_ms = nowMs() + http_head_timeout_ms;
            self.http_count += 1;
            self.sync(conn, true, false);
        }
    }

    fn createConn(self: *Relay, fd: posix.fd_t, kind: ConnKind, peer: Address) !*Conn {
        // Reserve teardown storage before publishing an fd into an event batch.
        const capacity = self.conns.count() + self.pending_close.items.len + 1;
        try self.pending_close.ensureTotalCapacity(self.allocator, capacity);
        try self.pending_free.ensureTotalCapacity(self.allocator, capacity);
        // A timer pass must see every live fd even when allocations start failing.
        try self.tick_scratch.ensureTotalCapacity(self.allocator, self.conns.count() + 1);
        const conn = try self.allocator.create(Conn);
        errdefer self.allocator.destroy(conn);
        conn.* = .{
            .fd = fd,
            .kind = kind,
            .peer = peer,
            .out = .{ .allocator = self.allocator },
        };
        try self.conns.put(self.allocator, fd, conn);
        errdefer _ = self.conns.remove(fd);
        try self.addFd(fd, false, false);
        return conn;
    }

    fn destroyConn(self: *Relay, conn: *Conn) void {
        self.buffered_bytes -= conn.accounted_bytes;
        conn.out.deinit();
        conn.in.deinit(self.allocator);
        conn.msg.deinit(self.allocator);
        conn.batch.deinit(self.allocator);
        self.allocator.destroy(conn);
    }

    fn queueBytes(queue: *const MessageQueue) usize {
        return queue.retainedBytes();
    }

    fn connBytes(conn: *const Conn) usize {
        return conn.in.capacity + conn.msg.capacity + conn.batch.capacity + queueBytes(&conn.out);
    }

    fn accountConn(self: *Relay, conn: *Conn) void {
        const current = connBytes(conn);
        self.buffered_bytes = self.buffered_bytes - conn.accounted_bytes + current;
        conn.accounted_bytes = current;
    }

    fn canBuffer(self: *const Relay, extra: usize) bool {
        return extra <= self.opts.max_buffer_bytes -| self.buffered_bytes;
    }

    fn reserveByteList(self: *Relay, list: *std.ArrayList(u8), additional: usize, capacity_limit: usize) !void {
        const needed = std.math.add(usize, list.items.len, additional) catch return error.BufferBudgetExceeded;
        if (needed > capacity_limit) return error.BufferBudgetExceeded;
        if (needed <= list.capacity) return;
        if (!self.canBuffer(needed - list.capacity)) return error.BufferBudgetExceeded;
        // 1.5x growth for small lists; no more than one read of spare capacity.
        const step = @min(@max(list.capacity / 2, 256), read_buf_size);
        const preferred = @min(capacity_limit, @max(needed, list.capacity +| step));
        const target = if (self.canBuffer(preferred - list.capacity)) preferred else needed;
        list.ensureTotalCapacityPrecise(self.allocator, target) catch |err| {
            if (target == needed) return err;
            // Optional slack must not turn an otherwise possible allocation into OOM.
            try list.ensureTotalCapacityPrecise(self.allocator, needed);
        };
    }

    fn reserveQueueGrowth(self: *Relay, conn: *Conn, additional: usize) !void {
        if (additional == 0) return;
        const queue = &conn.out;
        const reservation = queue.planAppend(additional) catch return error.BufferBudgetExceeded;
        if (!self.canBuffer(reservation.retained_growth)) return error.BufferBudgetExceeded;
        try queue.reserveAppend(reservation);
    }

    fn releaseEmptyQueue(conn: *Conn) void {
        if (!conn.out.isEmpty()) return;
        const allocator = conn.out.allocator;
        conn.out.deinit();
        conn.out = .{ .allocator = allocator };
    }

    fn reclaimIdleBuffers(self: *Relay, conn: *Conn, aggressive: bool) void {
        const keep: usize = if (aggressive) 0 else read_buf_size;
        if (conn.in.items.len == 0 and conn.in.capacity > keep) conn.in.clearAndFree(self.allocator);
        if (conn.msg.items.len == 0 and conn.msg.capacity > keep) conn.msg.clearAndFree(self.allocator);
        if (conn.batch.items.len == 0 and conn.batch.capacity > keep) conn.batch.clearAndFree(self.allocator);
        if (aggressive and conn.out.isEmpty()) releaseEmptyQueue(conn);
        self.accountConn(conn);
    }

    fn writePair(self: *Relay, conn: *Conn, first: []const u8, second: []const u8) !bool {
        const total = std.math.add(usize, first.len, second.len) catch return error.BufferBudgetExceeded;
        defer self.accountConn(conn);
        if (total == 0) return !conn.connecting;
        // Preflight the entire possible suffix before emitting any bytes, without
        // allocating queue metadata for the common fully successful write.
        const reservation = conn.out.planAppend(total) catch return error.BufferBudgetExceeded;
        if (!self.canBuffer(reservation.retained_growth)) return error.BufferBudgetExceeded;
        // Until SO_ERROR confirms the connection, keep every byte available for retry.
        if (conn.connecting or !conn.out.isEmpty()) {
            try conn.out.reserveAppend(reservation);
            try conn.out.appendCopy(first);
            try conn.out.appendCopy(second);
            return false;
        }
        const written = try queue_io.writeMsgPair(conn.fd, first, second, &self.bytes_out, self.io_budget);
        if (written == total) {
            releaseEmptyQueue(conn);
            return true;
        }
        try self.reserveQueueGrowth(conn, total - written);
        if (written < first.len) {
            try conn.out.appendCopy(first[written..]);
            try conn.out.appendCopy(second);
        } else {
            try conn.out.appendCopy(second[written - first.len ..]);
        }
        return false;
    }

    fn appendInput(self: *Relay, conn: *Conn, data: []const u8, fragmented: bool) !void {
        defer self.accountConn(conn);
        const buffer = if (fragmented) &conn.msg else &conn.in;
        const capacity_limit = if (fragmented)
            ws.max_message
        else if (conn.kind == .http)
            http.max_head_bytes + read_buf_size
        else
            ws.max_message + ws.max_server_header + 4 + read_buf_size;
        try self.reserveByteList(buffer, data.len, capacity_limit);
        buffer.appendSliceAssumeCapacity(data);
    }

    fn flushBatch(self: *Relay, conn: *Conn) !void {
        if (conn.batch.items.len == 0) return;
        var header: [ws.max_server_header]u8 = undefined;
        const framing = try ws.writeHeader(&header, true, .binary, conn.batch.items.len);
        // Transfer already-accounted batch bytes to the socket queue.
        defer self.accountConn(conn);
        errdefer {
            conn.batch.clearRetainingCapacity();
            conn.batch_frames = 0;
        }
        _ = try self.writePair(conn, framing, conn.batch.items);
        conn.batch.clearRetainingCapacity();
        conn.batch_frames = 0;
        // Let the caller tear down the carrier before appending another frame.
        try self.updateInterests(conn, !conn.close_after_flush, !conn.out.isEmpty());
    }

    fn flushBatches(self: *Relay) void {
        for (self.batch_fds.items) |fd| {
            const conn = self.conns.get(fd) orelse continue;
            var budget: queue_io.IoBudget = .{};
            self.io_budget = &budget;
            defer self.io_budget = null;
            conn.batch_pending = false;
            self.flushBatch(conn) catch |err| self.closeConnError(conn, "carrier batch write failed", err);
        }
        self.batch_fds.clearRetainingCapacity();
    }

    fn closeConnError(self: *Relay, conn: *Conn, reason: []const u8, err: anyerror) void {
        log.debug("{s}: err={any} kind={s} input={d} fragments={d} batch={d} queued={d} retained={d}/{d}", .{
            reason,               err,                @tagName(conn.kind), conn.in.items.len,          conn.msg.items.len,
            conn.batch.items.len, conn.out.total_len, self.buffered_bytes, self.opts.max_buffer_bytes,
        });
        self.closeConn(conn, reason);
    }

    fn closeConn(self: *Relay, conn: *Conn, reason: []const u8) void {
        const fd = conn.fd;
        if (self.conns.fetchRemove(fd) == null) return;
        self.delFd(fd);
        self.deferClose(fd);
        if (conn.kind == .backend and runtime_io.logEnabled(.debug, .web)) {
            const active = conn.read_debug.window.since_ms != null or conn.read_debug.carrier.since_ms != null;
            conn.read_debug.finish(if (active) nowMs() else 0);
        }

        switch (conn.kind) {
            .http => self.http_count -|= 1,
            .websocket => {
                self.http_count -|= 1;
                if (conn.session) |session| {
                    conn.session = null;
                    self.destroySession(session);
                }
            },
            .backend => {
                if (conn.stream) |stream| {
                    conn.stream = null;
                    stream.conn = null;
                    self.closeStream(stream, true);
                }
            },
        }
        if (conn.kind == .backend) {
            log.debug("closed backend conn: {s} fd={d} rx={d} passes={d} stall_window={d} stall_carrier={d} window={d} want_in={} window_episodes={d} window_ms={d} carrier_episodes={d} carrier_ms={d}", .{
                reason,
                fd,
                conn.rx_bytes,
                conn.rx_passes,
                conn.stall_window,
                conn.stall_carrier,
                conn.last_window,
                conn.want_in,
                conn.read_debug.window.episodes,
                conn.read_debug.window.completed_ms,
                conn.read_debug.carrier.episodes,
                conn.read_debug.carrier.completed_ms,
            });
        } else {
            log.debug("closed {s} conn: {s}", .{ @tagName(conn.kind), reason });
        }
        // The object outlives this call by one loop iteration. Closing is re-entrant
        // (a websocket close tears down its streams, which closes their backends, which
        // can try to notify the websocket), so every caller that still holds `conn` on
        // return would otherwise be reading freed memory. Freeing on the same schedule
        // as the fd keeps `alive(fd)` an honest liveness check for all of them.
        self.pending_free.appendAssumeCapacity(conn);
    }

    /// Recompute epoll interest, writing it out only when it changed.
    fn sync(self: *Relay, conn: *Conn, want_in: bool, want_out: bool) void {
        self.updateInterests(conn, want_in, want_out) catch |err| {
            self.closeConnError(conn, "epoll interest update failed", err);
        };
    }

    fn updateInterests(self: *Relay, conn: *Conn, want_in: bool, want_out: bool) !void {
        // HUP is unmaskable. Park an undrained backend while flow control blocks
        // reads, then re-add it when WINDOW or a carrier drain permits progress.
        if (conn.backend_hup and !want_in and !want_out) {
            if (!conn.hup_parked) self.delFd(conn.fd);
            conn.hup_parked = true;
            conn.want_in = false;
            conn.want_out = false;
            return;
        }
        if (conn.hup_parked) {
            try self.addFd(conn.fd, want_in, want_out);
            conn.hup_parked = false;
            conn.want_in = want_in;
            conn.want_out = want_out;
            return;
        }
        if (conn.want_in == want_in and conn.want_out == want_out) return;
        try self.modFd(conn.fd, want_in, want_out);
        conn.want_in = want_in;
        conn.want_out = want_out;
    }

    fn backendReadState(self: *const Relay, conn: *const Conn) BackendReadState {
        if (conn.connecting) return .{};
        const stream = conn.stream orelse return .{};
        if (stream.session.conn.close_after_flush) return .{};
        const window = stream.send_window == 0;
        const carrier = stream.session.conn.out.total_len >= carrier_high_water;
        return .{ .readable = !self.throttled and !window and !carrier, .window_blocked = window, .carrier_blocked = carrier };
    }

    fn debugBackendReadAt(self: *Relay, conn: *Conn, state: BackendReadState, now: i64) void {
        if (!runtime_io.logEnabled(.debug, .web)) return;
        if (!conn.read_debug.observe(state.window_blocked, state.carrier_blocked, now)) return;
        const stream = conn.stream;
        log.debug("backend read flow: fd={d} carrier_fd={d} stream={d} readable={} throttled={} window_paused={} window_episodes={d} window_ms={d} carrier_paused={} carrier_episodes={d} carrier_ms={d} window={d} carrier_out={d} rx={d}", .{
            conn.fd,                                             if (stream) |s| s.session.conn.fd else -1, if (stream) |s| s.id else 0,
            state.readable,                                      self.throttled,                            state.window_blocked,
            conn.read_debug.window.episodes,                     conn.read_debug.window.totalMs(now),       state.carrier_blocked,
            conn.read_debug.carrier.episodes,                    conn.read_debug.carrier.totalMs(now),      if (stream) |s| s.send_window else 0,
            if (stream) |s| s.session.conn.out.total_len else 0, conn.rx_bytes,
        });
    }

    fn syncConn(self: *Relay, conn: *Conn) void {
        switch (conn.kind) {
            .http => self.sync(conn, conn.httpCanRead(), !conn.out.isEmpty()),
            .websocket => self.sync(conn, !conn.close_after_flush, !conn.out.isEmpty()),
            .backend => {
                const state = self.backendReadState(conn);
                // No clocks or counter updates on the info/warn data path, and no
                // repeated log for every sync of an already parked backend.
                if (runtime_io.logEnabled(.debug, .web) and
                    conn.read_debug.changed(state.window_blocked, state.carrier_blocked))
                {
                    self.debugBackendReadAt(conn, state, nowMs());
                }
                self.sync(conn, state.readable, conn.connecting or !conn.out.isEmpty());
            },
        }
    }

    // ── event dispatch ────────────────────────────────────────────────────────

    fn dispatch(self: *Relay, conn: *Conn, events: u32) void {
        var budget: queue_io.IoBudget = .{};
        self.dispatchWithBudget(conn, events, &budget);
    }

    fn dispatchWithBudget(self: *Relay, conn: *Conn, events: u32, budget: *queue_io.IoBudget) void {
        std.debug.assert(self.io_budget == null);
        self.io_budget = budget;
        defer self.io_budget = null;
        const fd = conn.fd;
        const fatal = (events & (linux.EPOLL.ERR | linux.EPOLL.HUP)) != 0;
        // A failed/prematurely closed connect must not enter the read/flush path:
        // doing so can discard the queued preamble before trying another address.
        if (conn.connecting and (fatal or (events & linux.EPOLL.RDHUP) != 0)) {
            if (!self.retryBackend(conn)) self.closeConn(conn, "backend connect failed");
            return;
        }
        if (conn.kind == .backend and (events & linux.EPOLL.ERR) == 0 and (events & linux.EPOLL.HUP) != 0) conn.backend_hup = true;
        if ((events & linux.EPOLL.OUT) != 0) {
            self.onWritable(conn);
            if (!self.alive(fd)) return;
        }
        if ((events & (linux.EPOLL.IN | linux.EPOLL.RDHUP)) != 0 or conn.backend_hup) {
            self.onReadable(conn);
            if (!self.alive(fd)) return;
        }
        if (fatal and ((events & linux.EPOLL.ERR) != 0 or conn.kind != .backend)) {
            self.closeConn(conn, "socket error or hangup");
            return;
        }
        self.syncConn(conn);
    }

    fn onWritable(self: *Relay, conn: *Conn) void {
        defer self.accountConn(conn);
        if (conn.kind == .backend and conn.connecting) {
            socket_utils.checkSocketConnectError(conn.fd) catch |err| {
                log.debug("backend connect failed: {any}", .{err});
                if (!self.retryBackend(conn)) self.closeConn(conn, "backend connect failed");
                return;
            };
            conn.connecting = false;
            conn.deadline_ms = 0;
            socket_utils.configureRelaySocket(conn.fd);
        }
        const fd = conn.fd;
        const before = conn.out.total_len;
        const drained = queue_io.flushQueue(conn.fd, &conn.out, &self.bytes_out, self.io_budget) catch {
            self.closeConn(conn, "write failed");
            return;
        };
        if (drained) releaseEmptyQueue(conn);
        if (conn.kind == .backend) {
            self.creditDrain(conn, before);
            if (!self.alive(fd)) return;
        }
        if (drained and conn.close_after_flush) {
            self.closeConn(conn, "flushed and closing");
            return;
        }
        if (conn.kind == .http) {
            if (conn.out.total_len < before) conn.deadline_ms = nowMs() + http_idle_timeout_ms;
            if (before > http_high_water and conn.httpCanRead() and conn.in.items.len != 0) {
                // Complete requests from the last read have no epoll event of their own.
                self.accountConn(conn);
                self.processHttpBuffer(conn);
                if (!self.alive(fd)) return;
            }
        }
        // A carrier that was above the high-water mark parked every backend feeding it.
        // Nothing else would ever wake them, because their own sockets are quiet.
        if (conn.kind == .websocket and before >= carrier_high_water and conn.out.total_len < carrier_high_water) {
            if (conn.session) |session| {
                if (!self.resumeBackends(session)) return;
            }
        }
        self.syncConn(conn);
    }

    /// Re-arm read interest on every backend of a session whose carrier just drained.
    fn resumeBackends(self: *Relay, session: *Session) bool {
        const carrier_fd = session.conn.fd;
        var it = session.streams.valueIterator();
        while (it.next()) |stream_ptr| {
            if (stream_ptr.*.conn) |backend| self.syncConn(backend);
            // A failed re-arm can fail its CLOSE notification too, destroying
            // the session and its iterator. Only Conn/fd teardown is deferred.
            if (!self.alive(carrier_fd)) return false;
        }
        return true;
    }

    fn onReadable(self: *Relay, conn: *Conn) void {
        switch (conn.kind) {
            .http => self.onHttpReadable(conn),
            .websocket => self.onWsReadable(conn),
            .backend => self.onBackendReadable(conn),
        }
    }

    // ── HTTP ──────────────────────────────────────────────────────────────────

    fn onHttpReadable(self: *Relay, conn: *Conn) void {
        if (!conn.httpCanRead()) return;
        const n = queue_io.readFd(conn.fd, &self.read_buf, self.io_budget) catch |err| {
            if (err == error.WouldBlock) return;
            self.closeConn(conn, "http read error");
            return;
        };
        if (n == 0) {
            if (conn.out.isEmpty()) {
                self.closeConn(conn, "client closed");
            } else {
                conn.close_after_flush = true;
            }
            return;
        }
        self.appendInput(conn, self.read_buf[0..n], false) catch |err| {
            self.closeConnError(conn, "HTTP input buffer failed", err);
            return;
        };
        self.processHttpBuffer(conn);
    }

    fn processHttpBuffer(self: *Relay, conn: *Conn) void {
        const fd = conn.fd;
        var used: usize = 0;
        defer if (used > 0 and self.alive(fd)) {
            dropFront(&conn.in, used);
            self.accountConn(conn);
        };
        while (conn.httpCanRead() and http.headEnd(conn.in.items[used..]) != null) {
            const request = http.parse(conn.in.items[used..]) catch |err| {
                self.respondStatus(conn, if (err == error.HeadTooLarge) "431 Request Header Fields Too Large" else "400 Bad Request");
                return;
            };
            // The request borrows conn.in until serve() finishes. Advance a cursor;
            // compact once at the end, or before handing the remainder to WebSocket.
            const consumed = request.head_len;
            self.serve(conn, &request);
            if (!self.alive(fd)) return;
            used += consumed;
            if (conn.kind != .http) {
                // Upgraded. Anything pipelined behind the request head is already the
                // WebSocket stream, and no further readiness event will announce it.
                dropFront(&conn.in, used);
                used = 0;
                self.accountConn(conn);
                if (conn.in.items.len > 0) self.processWsBuffer(conn);
                return;
            }
            conn.deadline_ms = nowMs() + http_idle_timeout_ms;
        }
        if (conn.httpCanRead() and conn.in.items.len - used >= http.max_head_bytes) {
            self.respondStatus(conn, "431 Request Header Fields Too Large");
        }
    }

    fn serve(self: *Relay, conn: *Conn, request: *const http.Request) void {
        if (!request.hasValidHostField()) {
            self.respondStatus(conn, "400 Bad Request");
            return;
        }
        const keep = request.keepAlive();
        if (std.mem.eql(u8, request.path(), "/metrics") and metricsRequestAllowed(conn.peer, request)) {
            var metrics_buf: [2048]u8 = undefined;
            const body = self.renderMetrics(&metrics_buf) catch {
                self.respondStatus(conn, "500 Internal Server Error");
                return;
            };
            self.respondPage(conn, "200 OK", "Content-Type: text/plain; version=0.0.4\r\nCache-Control: no-store\r\n", body, keep, request.method == .head);
            return;
        }
        if (http.bridgeValue(request, self.bridge_path, self.opts.domain)) |presented| {
            if (self.matchCapability(presented)) |user| {
                self.serveBridge(conn, request, user);
                return;
            }
        }

        if (http.carrierToken(request, self.websocket_path, self.opts.domain)) |token| {
            if (self.carrier_tokens.acquire(token, conn.fd, nowMs())) |user| {
                const fd = conn.fd;
                self.upgrade(conn, request, user, token[0..43].*);
                if (!self.alive(fd) or conn.kind != .websocket) {
                    self.carrier_tokens.release(token, fd, false);
                }
                return;
            }
        }

        // A real permanent capability presented through any malformed navigation
        // fails closed. A random lookalike remains ordinary public traffic so it does
        // not become a proxy-presence oracle.
        if (self.hasPresentedCapability(request)) {
            self.respondEmpty(conn, "404 Not Found", keep);
            return;
        }
        self.servePublic(conn, request);
    }

    fn serveBridge(self: *Relay, conn: *Conn, request: *const http.Request, user: []const u8) void {
        const limit = @min(@as(usize, self.opts.max_sessions) * 4 + 32, 4096);
        const token = self.carrier_tokens.issue(self.allocator, self.io, user, nowMs(), limit) catch {
            self.respondStatus(conn, "503 Service Unavailable");
            return;
        };
        var nonce_bytes: [18]u8 = undefined;
        crypto.randomBytes(&nonce_bytes);
        var nonce: [24]u8 = undefined;
        _ = std.base64.url_safe_no_pad.Encoder.encode(&nonce, &nonce_bytes);
        const body = page.renderSessionBridge(self.allocator, self.websocket_path, &token, &nonce) catch {
            self.respondStatus(conn, "500 Internal Server Error");
            return;
        };
        defer self.allocator.free(body);

        var header_buf: [1536]u8 = undefined;
        const headers = std.mem.print(&header_buf, "Content-Type: text/html; charset=utf-8\r\n" ++
            "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n" ++
            "X-Content-Type-Options: nosniff\r\nX-DNS-Prefetch-Control: off\r\n" ++
            "Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), clipboard-read=(), clipboard-write=()\r\n" ++
            "Content-Security-Policy: default-src 'none'; script-src 'nonce-{s}'; connect-src 'self' wss://{s}; " ++
            "base-uri 'none'; form-action 'none'; frame-ancestors http://127.0.0.1:*; " ++
            "sandbox allow-scripts allow-same-origin\r\n", .{ nonce, self.opts.domain }) catch {
            self.respondStatus(conn, "500 Internal Server Error");
            return;
        };
        self.respondPage(conn, "200 OK", headers, body, request.keepAlive(), false);
    }

    fn servePublic(self: *Relay, conn: *Conn, request: *const http.Request) void {
        if (self.opts.public_dir == null) {
            self.respondEmpty(conn, "404 Not Found", request.keepAlive());
            return;
        }
        if (request.method == .other) {
            self.respondPage(conn, "405 Method Not Allowed", "Allow: GET, HEAD\r\n", "", false, false);
            return;
        }
        const entry = self.site.find(request.path()) orelse {
            self.respondEmpty(conn, "404 Not Found", request.keepAlive());
            return;
        };
        var headers_buf: [256]u8 = undefined;
        var tag: [66]u8 = undefined;
        tag[0] = '"';
        @memcpy(tag[1..65], &entry.etag);
        tag[65] = '"';
        const headers = std.mem.print(&headers_buf, "Content-Type: {s}\r\nETag: {s}\r\n" ++
            "Cache-Control: public, max-age=300\r\nX-Content-Type-Options: nosniff\r\n", .{ entry.mime, tag }) catch {
            self.respondStatus(conn, "500 Internal Server Error");
            return;
        };
        const unchanged = publicNotModified(request, &tag);
        self.respondPage(conn, if (unchanged) "304 Not Modified" else "200 OK", headers, entry.body, request.keepAlive(), unchanged or request.method == .head);
    }

    fn hasPresentedCapability(self: *Relay, request: *const http.Request) bool {
        return self.hasPresentedCapabilityCounted(request, null);
    }

    fn hasPresentedCapabilityCounted(self: *Relay, request: *const http.Request, comparisons: ?*usize) bool {
        const q = std.mem.findScalar(u8, request.target, '?') orelse return false;
        var pairs = std.mem.splitScalar(u8, request.target[q + 1 ..], '&');
        var found = false;
        while (pairs.next()) |pair| {
            const eq = std.mem.findScalar(u8, pair, '=') orelse continue;
            const key = pair[0..eq];
            if (!std.mem.eql(u8, key, "bridge") and !std.mem.eql(u8, key, "b")) continue;
            if (self.matchCapabilityCounted(pair[eq + 1 ..], comparisons) != null) found = true;
        }
        return found;
    }

    fn renderMetrics(self: *const Relay, buffer: []u8) ![]const u8 {
        var streams: usize = 0;
        var it = self.conns.valueIterator();
        while (it.next()) |conn| {
            if (conn.*.session) |session| streams += session.streams.count();
        }
        return std.mem.print(buffer, "# TYPE mtproto_web_sessions gauge\nmtproto_web_sessions {d}\n" ++
            "# TYPE mtproto_web_streams gauge\nmtproto_web_streams {d}\n" ++
            "# TYPE mtproto_web_streams_refused_total counter\nmtproto_web_streams_refused_total {d}\n" ++
            "# TYPE mtproto_web_accept_refused_total counter\nmtproto_web_accept_refused_total {d}\n" ++
            "# TYPE mtproto_web_throttled gauge\nmtproto_web_throttled {d}\n" ++
            "# TYPE mtproto_web_buffered_bytes gauge\nmtproto_web_buffered_bytes {d}\n" ++
            "# TYPE mtproto_web_bytes_out_total counter\nmtproto_web_bytes_out_total {d}\n", .{ self.session_count, streams, self.streams_refused, self.accepts_refused, @intFromBool(self.throttled), self.buffered_bytes, self.bytes_out });
    }

    /// Unknown 64-bit prefixes never scan the user snapshot. After a prefix hit,
    /// compare the whole set with the existing constant-time authentication.
    fn matchCapability(self: *Relay, presented: []const u8) ?[]const u8 {
        return self.matchCapabilityCounted(presented, null);
    }

    /// Optional counter measures full comparisons in deterministic regressions.
    fn matchCapabilityCounted(self: *Relay, presented: []const u8, comparisons: ?*usize) ?[]const u8 {
        if (!self.cap_prefixes.contains(presented)) return null;
        var found: ?[]const u8 = null;
        for (self.caps) |cap| {
            if (comparisons) |count| count.* += 1;
            if (capability.matches(presented, cap.value)) found = cap.user;
        }
        return found;
    }

    fn respondPage(
        self: *Relay,
        conn: *Conn,
        status: []const u8,
        headers: []const u8,
        body: []const u8,
        keep_alive: bool,
        head_only: bool,
    ) void {
        var head_buf: [2048]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&head_buf);
        var date_buf: [40]u8 = undefined;
        const seconds = std.Io.Clock.real.now(self.io).toSeconds();
        const date = httpDate(&date_buf, @intCast(@max(0, seconds))) catch "Thu, 01 Jan 1970 00:00:00 GMT";
        writer.print("HTTP/1.1 {s}\r\nDate: {s}\r\n{s}Content-Length: {d}\r\nConnection: {s}\r\n\r\n", .{
            status,
            date,
            headers,
            body.len,
            if (keep_alive) "keep-alive" else "close",
        }) catch {
            self.closeConn(conn, "response too large");
            return;
        };
        conn.close_after_flush = !keep_alive;
        const payload = if (head_only) "" else body;
        const drained = self.writePair(conn, writer.buffered(), payload) catch |err| {
            self.closeConnError(conn, "response write failed", err);
            return;
        };
        // A short response usually leaves nothing queued, so no EPOLLOUT would ever
        // arrive to run the close — the connection would just sit until it timed out.
        if (drained and conn.close_after_flush) {
            self.closeConn(conn, "response sent");
            return;
        }
        self.syncConn(conn);
    }

    fn respondStatus(self: *Relay, conn: *Conn, status: []const u8) void {
        self.respondEmpty(conn, status, false);
    }

    fn respondEmpty(self: *Relay, conn: *Conn, status: []const u8, keep_alive: bool) void {
        self.respondPage(conn, status, "", "", keep_alive, false);
    }

    // ── WebSocket upgrade ─────────────────────────────────────────────────────

    fn upgrade(self: *Relay, conn: *Conn, request: *const http.Request, user: []const u8, token: tokens.Token) void {
        if (self.session_count >= self.opts.max_sessions) {
            self.respondStatus(conn, "503 Service Unavailable");
            return;
        }
        if (request.headerCount("sec-websocket-key") != 1) {
            self.respondStatus(conn, "400 Bad Request");
            return;
        }
        const key = request.header("sec-websocket-key") orelse {
            self.respondStatus(conn, "400 Bad Request");
            return;
        };
        if (!ws.validKey(key)) {
            self.respondStatus(conn, "400 Bad Request");
            return;
        }
        if (!self.originAllowed(request)) {
            log.debug("rejecting websocket upgrade with unexpected origin", .{});
            self.respondEmpty(conn, "404 Not Found", false);
            return;
        }

        const accept = ws.acceptKey(key);
        var head_buf: [256]u8 = undefined;
        const head = std.mem.print(&head_buf, "HTTP/1.1 101 Switching Protocols\r\n" ++
            "Upgrade: websocket\r\n" ++
            "Connection: Upgrade\r\n" ++
            "Sec-WebSocket-Accept: {s}\r\n" ++
            "Sec-WebSocket-Protocol: tproxy-v1.{s}\r\n\r\n", .{ accept, token }) catch {
            self.closeConn(conn, "upgrade response too large");
            return;
        };

        const session = self.allocator.create(Session) catch {
            self.closeConn(conn, "out of memory");
            return;
        };
        const now = nowMs();
        session.* = .{
            .conn = conn,
            .user = user,
            .client_addr = self.clientAddress(conn, request),
            .carrier_token = token,
            .last_rx_ms = now,
            .last_ping_ms = now,
        };
        session.closed_ids = self.allocator.alloc(u32, closed_history) catch {
            self.allocator.destroy(session);
            self.closeConn(conn, "out of memory");
            return;
        };
        @memset(session.closed_ids, 0);

        conn.kind = .websocket;
        conn.session = session;
        conn.close_after_flush = false;
        conn.deadline_ms = now + session_hello_timeout_ms;
        self.session_count += 1;

        _ = self.writePair(conn, head, "") catch |err| {
            self.closeConnError(conn, "upgrade write failed", err);
            return;
        };
        // Whether the real client address survived the masking hop is the one thing an
        // operator cannot see from outside, and it decides what Telegram is told about
        // this user — so say it, without ever logging the address itself.
        const client_known = if (session.client_addr) |addr| !trusted_peers.isLoopback(addr) else false;
        log.info("web session opened for user {s} (client address: {s})", .{
            user,
            if (client_known) "real" else "loopback — Telegram will see this user as 127.0.0.1",
        });
        self.syncConn(conn);
    }

    fn originAllowed(self: *const Relay, request: *const http.Request) bool {
        if (!self.opts.check_origin) return true;
        if (request.headerCount("origin") > 1) return false;
        const origin = request.header("origin") orelse return true;
        var expected: [capability.max_host_len + 16]u8 = undefined;
        const want = std.mem.print(&expected, "https://{s}", .{self.opts.domain}) catch return false;
        return std.mem.eql(u8, origin, want);
    }

    /// The address to announce to the proxy.
    ///
    /// Behind a TLS terminator the socket peer is the terminator, so a forwarded-for
    /// header is the only source of the real client. Only its right-most entry is read,
    /// because that is the one our own hop wrote. Repeated fields form one list,
    /// so read its last header line. This HTTP trust is intentionally independent of
    /// the data plane's relay privilege.
    ///
    /// In the bundled Caddy topology the data plane prefixes the WEB masking hop with
    /// PROXY v2, Caddy derives X-Forwarded-For from that trusted address, and this parser
    /// restores it before the relay opens backend streams.
    fn clientAddress(self: *Relay, conn: *Conn, request: *const http.Request) ?Address {
        if (self.opts.trust_forwarded_for and self.opts.client_ip_header.len > 0 and self.trustsHttpPeer(conn.peer)) {
            if (request.lastHeader(self.opts.client_ip_header)) |value| {
                if (http.forwardedForClient(value)) |text| {
                    if (Address.parse(text, 0)) |addr| {
                        if (!trusted_peers.isLoopback(addr)) return addr;
                    } else |_| {}
                }
            }
        }
        return conn.peer;
    }

    fn trustsHttpPeer(self: *const Relay, peer: Address) bool {
        if (trusted_peers.isLoopback(peer)) return true;
        for (self.opts.trusted_http_sources) |text| {
            const source = Address.parse(std.mem.trim(u8, text, " \t"), 0) catch continue;
            if (trusted_peers.sameHost(source, peer)) return true;
        }
        return false;
    }

    fn destroySession(self: *Relay, session: *Session) void {
        if (session.tearing_down) return;
        session.tearing_down = true;
        if (session.carrier_token) |token| {
            self.carrier_tokens.release(&token, session.conn.fd, session.welcomed);
            session.carrier_token = null;
        }
        var it = session.streams.valueIterator();
        while (it.next()) |stream_ptr| {
            const stream = stream_ptr.*;
            if (stream.conn) |backend| {
                backend.stream = null;
                self.closeConn(backend, "session closed");
            }
            self.allocator.destroy(stream);
        }
        session.streams.deinit(self.allocator);
        self.allocator.free(session.closed_ids);
        self.session_count -|= 1;
        if (runtime_io.logEnabled(.info, .web)) {
            const avg_frame = if (session.data_frames > 0) session.data_bytes / session.data_frames else 0;
            log.info("web session closed for user {s} (peak {d}/{d} streams, {d} refused, {d} KiB in {d} frames, avg {d} B)", .{
                session.user,
                session.streams_high_water,
                self.opts.max_streams,
                session.streams_refused,
                session.data_bytes / 1024,
                session.data_frames,
                avg_frame,
            });
        }
        self.allocator.destroy(session);
    }

    // ── WebSocket frames ──────────────────────────────────────────────────────

    fn onWsReadable(self: *Relay, conn: *Conn) void {
        const n = queue_io.readFd(conn.fd, &self.read_buf, self.io_budget) catch |err| {
            if (err == error.WouldBlock) return;
            self.closeConn(conn, "websocket read error");
            return;
        };
        if (n == 0) {
            self.closeConn(conn, "websocket closed by peer");
            return;
        }
        self.appendInput(conn, self.read_buf[0..n], false) catch |err| {
            self.closeConnError(conn, "WebSocket input buffer failed", err);
            return;
        };
        if (conn.session) |session| session.last_rx_ms = nowMs();
        self.processWsBuffer(conn);
    }

    /// Parse and dispatch every complete WebSocket frame buffered in `conn.in`.
    ///
    /// Frames are consumed with a cursor and the buffer is compacted **once**, when the
    /// pass ends. `dropFront` memmoves the whole remainder, so compacting per frame made
    /// this O(n²) in the size of one read: a peer packing a 64 KiB read with minimal
    /// 6-byte frames (a masked zero-length PONG costs it nothing and is answered by
    /// nothing) moved ~340 MiB per pass and pinned the relay's single thread, stalling
    /// every other WEB session on the box.
    fn processWsBuffer(self: *Relay, conn: *Conn) void {
        if (conn.close_after_flush) return;
        const fd = conn.fd;
        var used: usize = 0;
        // Only a still-mapped connection may be touched: a frame handler can close this
        // one, and then `conn` is queued for release and its buffer is no longer ours.
        defer if (self.alive(fd)) {
            dropFront(&conn.in, used);
            self.accountConn(conn);
        };
        while (true) {
            const rest = conn.in.items[used..];
            const parsed = ws.parseHeader(rest) catch |err| {
                self.failCarrier(conn, if (err == error.TooBig) ws.close_message_too_big else ws.close_protocol_error, "bad websocket frame");
                return;
            };
            const header = switch (parsed) {
                .incomplete => return,
                .header => |h| h,
            };
            if (rest.len < header.totalLen()) {
                return;
            }
            const payload = rest[header.header_len..header.totalLen()];
            ws.unmask(payload, header.mask, 0);
            // Counted before dispatch: the handler may return through the `defer` above.
            used += header.totalLen();
            self.handleWsFrame(conn, header, payload);
            if (!self.alive(fd) or conn.close_after_flush) return;
        }
    }

    fn handleWsFrame(self: *Relay, conn: *Conn, header: ws.Header, payload: []u8) void {
        switch (header.opcode) {
            .close => {
                self.failCarrier(conn, ws.closeReplyCode(payload), "websocket close from client");
                return;
            },
            .ping => {
                // A client that pings faster than it reads would otherwise grow this
                // queue at line rate; it has nothing to gain from that.
                if (conn.out.total_len + payload.len + ws.max_server_header > carrier_queue_limit) {
                    self.closeConn(conn, "pong queue limit exceeded");
                    return;
                }
                var head: [ws.max_server_header]u8 = undefined;
                const framing = ws.writeHeader(&head, true, .pong, payload.len) catch return;
                _ = self.writePair(conn, framing, payload) catch |err| {
                    self.closeConnError(conn, "pong write failed", err);
                    return;
                };
                self.syncConn(conn);
                return;
            },
            .pong => return,
            .text => {
                // The bridge page only ever sends binary carrier messages.
                self.failCarrier(conn, ws.close_unsupported_data, "unexpected text frame");
                return;
            },
            .binary, .continuation => {},
            _ => {
                self.failCarrier(conn, ws.close_protocol_error, "unknown opcode");
                return;
            },
        }

        if (header.opcode == .binary and conn.msg_active) {
            self.failCarrier(conn, ws.close_protocol_error, "interleaved message");
            return;
        }
        if (header.opcode == .continuation and !conn.msg_active) {
            self.failCarrier(conn, ws.close_protocol_error, "continuation without start");
            return;
        }

        if (header.fin and !conn.msg_active) {
            self.handleCarrierMessage(conn, payload);
            return;
        }
        if (conn.msg.items.len + payload.len > ws.max_message) {
            self.failCarrier(conn, ws.close_message_too_big, "fragmented message too large");
            return;
        }
        self.appendInput(conn, payload, true) catch |err| {
            self.closeConnError(conn, "WebSocket fragment buffer failed", err);
            return;
        };
        conn.msg_active = !header.fin;
        if (!header.fin) return;
        const fd = conn.fd;
        self.handleCarrierMessage(conn, conn.msg.items);
        if (!self.alive(fd)) return;
        conn.msg.clearRetainingCapacity();
        self.accountConn(conn);
    }

    /// One carrier message holds one or more complete relay frames — an empty message or
    /// a trailing partial frame is a protocol error, exactly as it is on the client side.
    fn handleCarrierMessage(self: *Relay, conn: *Conn, message: []const u8) void {
        const fd = conn.fd;
        const session = conn.session orelse return;
        self.validateCarrierMessage(session, message) catch {
            self.failCarrier(conn, ws.close_protocol_error, "invalid relay frame batch");
            return;
        };
        var it = frame.Iterator.init(message);
        while (true) {
            const maybe = it.next() catch unreachable;
            const f = maybe orelse break;
            self.applyRelayFrame(session, f) catch |err| {
                log.debug("relay protocol error: {any}", .{err});
                // `error.CarrierClosed` means sendFrame already dropped the carrier —
                // and destroySession freed `session` with it. Only a still-live carrier
                // gets the BYE.
                if (!self.alive(fd)) return;
                self.byeAndClose(session);
                return;
            };
            // failCarrier may have condemned the carrier without closing it yet (it
            // still has a CLOSE frame to flush); nothing after that point is useful.
            if (!self.alive(fd) or conn.close_after_flush) return;
        }
        std.debug.assert(it.rest().len == 0);
    }

    const ProtocolError = error{Protocol};
    /// Returned by `sendFrame` once the carrier is gone, so callers stop touching it.
    const CarrierError = error{CarrierClosed};

    const ValidationState = struct {
        id: u32 = 0,
        recv_window: u32 = 0,
        exists: bool = false,
        closed: bool = false,
    };
    fn validationLessThan(_: void, a: ValidationState, b: ValidationState) bool {
        if (builtin.is_test) validation_comparisons_for_test += 1;
        return a.id < b.id;
    }

    fn validationState(states: []ValidationState, id: u32) ?*ValidationState {
        var low: usize = 0;
        var high = states.len;
        while (low < high) {
            const mid = low + (high - low) / 2;
            if (builtin.is_test) validation_comparisons_for_test += 1;
            if (states[mid].id == id) return &states[mid];
            if (states[mid].id < id) low = mid + 1 else high = mid;
        }
        return null;
    }

    fn validateClientFrameShape(welcomed: bool, f: frame.Frame) ProtocolError!void {
        if (f.stream_id == 0) {
            switch (f.type) {
                .hello => if (welcomed or f.payload.len != 1 or f.payload[0] != 1) return error.Protocol,
                .pong => if (!welcomed or f.payload.len > frame.max_ping_payload) return error.Protocol,
                else => return error.Protocol,
            }
            return;
        }
        switch (f.type) {
            .open, .close => if (f.payload.len != 0) return error.Protocol,
            .data => if (f.payload.len == 0) return error.Protocol,
            .window => _ = frame.readWindow(f.payload) orelse return error.Protocol,
            else => return error.Protocol,
        }
    }

    /// Validate shape, count and every per-stream transition before a batch mutates
    /// live state. Only batch IDs are sorted, with bounded O(n log n) work and
    /// no client-selected hash collisions or message-path allocation.
    fn validateCarrierMessage(self: *Relay, session: *const Session, message: []const u8) ProtocolError!void {
        _ = self;
        if (message.len == 0) return error.Protocol;

        if (!session.welcomed) {
            const parsed = frame.parseOne(message) catch return error.Protocol;
            const only = switch (parsed) {
                .incomplete => return error.Protocol,
                .frame => |value| value,
            };
            if (only.consumed != message.len or only.value.type != .hello) return error.Protocol;
            try validateClientFrameShape(false, only.value);
            return;
        }

        var count: usize = 0;
        var states: [frame.max_batch_frames]ValidationState = undefined;
        var stream_count: usize = 0;
        var shapes = frame.Iterator.init(message);
        while (true) {
            const maybe = shapes.next() catch return error.Protocol;
            const value = maybe orelse break;
            if (count == frame.max_batch_frames) return error.Protocol;
            count += 1;
            try validateClientFrameShape(true, value);
            if (value.stream_id != 0) {
                states[stream_count] = .{ .id = value.stream_id };
                stream_count += 1;
            }
        }
        if (count == 0 or shapes.rest().len != 0) return error.Protocol;

        // Control-only messages do not touch stream state or closed history.
        if (stream_count == 0) return;
        std.sort.heap(ValidationState, states[0..stream_count], {}, validationLessThan);
        var unique: usize = 0;
        for (states[0..stream_count]) |state| {
            if (unique != 0 and states[unique - 1].id == state.id) continue;
            states[unique] = state;
            unique += 1;
        }
        const active_states = states[0..unique];
        var needs_closed_history = false;
        for (active_states) |*state| {
            if (session.streams.get(state.id)) |stream| {
                state.exists = true;
                state.recv_window = stream.recv_window;
            } else {
                needs_closed_history = true;
            }
        }
        // Scan bounded history once, searching only the sorted batch IDs.
        // Live IDs cannot be tombstoned: only unknown IDs need this lookup.
        if (needs_closed_history) {
            for (session.closed_ids) |id| {
                if (id == 0) continue;
                if (validationState(active_states, id)) |state| state.closed = true;
            }
        }

        var semantics = frame.Iterator.init(message);
        while ((semantics.next() catch unreachable)) |value| {
            if (value.stream_id == 0) continue;
            const state = validationState(active_states, value.stream_id) orelse unreachable;
            switch (value.type) {
                .open => {
                    if (state.exists or state.closed) return error.Protocol;
                    state.exists = true;
                    state.recv_window = frame.initial_stream_window;
                },
                .data => {
                    if (state.closed) continue;
                    if (!state.exists or value.payload.len > state.recv_window) return error.Protocol;
                    state.recv_window -= @intCast(value.payload.len);
                },
                .window => {
                    if (state.closed) continue;
                    if (!state.exists) return error.Protocol;
                },
                .close => {
                    if (state.closed) continue;
                    if (!state.exists) return error.Protocol;
                    state.exists = false;
                    state.closed = true;
                },
                else => unreachable,
            }
        }
    }

    /// Apply a frame only after the complete carrier message has passed preflight.
    fn applyRelayFrame(self: *Relay, session: *Session, f: frame.Frame) !void {
        if (f.stream_id == 0) {
            switch (f.type) {
                .hello => {
                    const conn = session.conn;
                    if (conn.deadlineExpired(nowMs())) {
                        self.closeConn(conn, "carrier HELLO timed out");
                        return error.CarrierClosed;
                    }
                    conn.deadline_ms = 0;
                    session.welcomed = true;
                    // WELCOME must arrive alone: the client parses the first carrier
                    // message and requires exactly one WELCOME frame in it.
                    try self.sendFrame(session, .welcome, 0, "");
                },
                .pong => {
                    // Any inbound frame updates last_rx_ms; a late PONG remains valid.
                },
                else => return error.Protocol,
            }
            return;
        }

        const entry = session.streams.get(f.stream_id) orelse {
            // Preflight already proved each non-OPEN targeted a known stream.
            // A prior frame can close/refuse it or evict its old tombstone.
            if (f.type == .open) try self.openStream(session, f.stream_id);
            return;
        };

        switch (f.type) {
            .open => return error.Protocol,
            .data => {
                if (f.payload.len == 0) return error.Protocol;
                if (f.payload.len > entry.recv_window) return error.Protocol;
                entry.recv_window -= @intCast(f.payload.len);
                self.writeToBackend(entry, f.payload);
            },
            .window => {
                const amount = frame.readWindow(f.payload) orelse return error.Protocol;
                entry.send_window = @intCast(@min(
                    @as(u64, entry.send_window) + amount,
                    @as(u64, std.math.maxInt(u32)),
                ));
                if (entry.conn) |backend| self.syncConn(backend);
            },
            .close => {
                if (f.payload.len != 0) return error.Protocol;
                self.closeStream(entry, false);
            },
            else => return error.Protocol,
        }
    }

    fn sendFrame(self: *Relay, session: *Session, kind: frame.FrameType, stream_id: u32, payload: []const u8) !void {
        const conn = session.conn;
        if (conn.close_after_flush) return error.CarrierClosed;
        if (kind != .welcome and kind != .bye) {
            if (conn.batch.items.len + frame.header_size + payload.len > page.native_batch_bytes or conn.batch_frames >= frame.max_batch_frames) {
                self.flushBatch(conn) catch |err| {
                    self.closeConnError(conn, "carrier batch write failed", err);
                    return error.CarrierClosed;
                };
            }
            if (conn.out.total_len + conn.batch.items.len + frame.header_size + payload.len > carrier_queue_limit) {
                self.closeConn(conn, "carrier buffer budget exceeded");
                return error.CarrierClosed;
            }
            if (!conn.batch_pending) {
                self.batch_fds.append(self.allocator, conn.fd) catch {
                    self.closeConn(conn, "out of memory");
                    return error.CarrierClosed;
                };
                conn.batch_pending = true;
            }
            var relay_header: [frame.header_size]u8 = undefined;
            frame.writeHeader(&relay_header, kind, stream_id, @intCast(payload.len));
            self.reserveByteList(&conn.batch, relay_header.len + payload.len, ws.max_message) catch |err| {
                self.closeConnError(conn, "carrier batch reserve failed", err);
                return error.CarrierClosed;
            };
            conn.batch.appendSliceAssumeCapacity(&relay_header);
            conn.batch.appendSliceAssumeCapacity(payload);
            conn.batch_frames += 1;
            self.accountConn(conn);
            return;
        }
        self.flushBatch(conn) catch |err| {
            self.closeConnError(conn, "carrier batch write failed", err);
            return error.CarrierClosed;
        };
        var head: [ws.max_server_header + frame.header_size]u8 = undefined;
        const total = frame.header_size + payload.len;
        const framing = ws.writeHeader(head[0..ws.max_server_header], true, .binary, total) catch return error.Protocol;
        frame.writeHeader(head[framing.len..][0..frame.header_size], kind, stream_id, @intCast(payload.len));
        const prefix = head[0 .. framing.len + frame.header_size];
        if (conn.out.total_len + prefix.len + payload.len > carrier_queue_limit) {
            // The client is not draining. Everything past this point would be memory we
            // can never hand over, so drop the carrier and let it reconnect.
            self.closeConn(conn, "carrier queue limit exceeded");
            return error.CarrierClosed;
        }
        _ = self.writePair(conn, prefix, payload) catch |err| {
            self.closeConnError(conn, "carrier write failed", err);
            return error.CarrierClosed;
        };
        self.syncConn(conn);
    }

    /// Send BYE and drop the carrier. The client fails its live streams and retries with
    /// a fresh WebView after its own backoff.
    fn byeAndClose(self: *Relay, session: *Session) void {
        const conn = session.conn;
        const fd = conn.fd;
        self.sendFrame(session, .bye, 0, "") catch {};
        if (!self.alive(fd)) return;
        self.failCarrier(conn, ws.close_normal, "relay closed the carrier");
    }

    fn failCarrier(self: *Relay, conn: *Conn, code: u16, reason: []const u8) void {
        // Discard unsent logical frames before the terminal WebSocket CLOSE.
        conn.batch.clearRetainingCapacity();
        conn.batch_frames = 0;
        self.accountConn(conn);
        var buf: [8]u8 = undefined;
        if (ws.closeFrame(&buf, code)) |close_frame| {
            _ = self.writePair(conn, close_frame, "") catch {};
        } else |_| {}
        conn.close_after_flush = true;
        log.debug("carrier failing: {s}", .{reason});
        if (conn.out.isEmpty()) {
            self.closeConn(conn, reason);
            return;
        }
        self.syncConn(conn);
    }

    // ── streams ───────────────────────────────────────────────────────────────

    fn openStream(self: *Relay, session: *Session, id: u32) !void {
        if (id == 0 or id > frame.max_stream_id) return error.Protocol;
        if (session.streams.count() >= self.opts.max_streams) {
            // Refuse this one socket rather than the whole carrier: the client treats a
            // CLOSE as an ordinary connection failure and retries, whereas a protocol
            // error would drop every other stream with it. It does mean the client sees
            // an unexplained failure, so make the cause visible here.
            session.streams_refused +|= 1;
            self.streams_refused +|= 1;
            if (session.streams_refused == 1) {
                log.warn("user {s}: refused a stream over the [web].max_streams cap of {d}; " ++
                    "the client will retry it as a failed connection. Raise max_streams if this repeats.", .{
                    session.user,
                    self.opts.max_streams,
                });
            }
            session.rememberClosed(id);
            self.sendFrame(session, .close, id, "") catch {};
            return;
        }

        const stream = self.allocator.create(Stream) catch return error.Protocol;
        stream.* = .{ .id = id, .session = session };
        session.streams.put(self.allocator, id, stream) catch {
            self.allocator.destroy(stream);
            return error.Protocol;
        };
        const live: u32 = @intCast(session.streams.count());
        if (live > session.streams_high_water) session.streams_high_water = live;

        const candidates = if (self.backend_dns) |cache| cache.snapshot(self.backend_dns_id) else net_helpers.AddressCandidates.init(&.{self.opts.backend});
        var next: usize = 0;
        const dialed_fd = dialCandidate(candidates, &next) catch |err| {
            log.debug("backend dial failed: {any}", .{err});
            self.closeStream(stream, true);
            return;
        };
        const conn = self.createConn(dialed_fd, .backend, candidates.addresses[next - 1]) catch {
            closeFd(dialed_fd);
            self.closeStream(stream, true);
            return;
        };
        conn.stream = stream;
        conn.connecting = true;
        conn.backend_candidates = candidates;
        conn.backend_next = next;
        conn.deadline_ms = nowMs() + backend_connect_timeout_ms;
        stream.conn = conn;

        const backend_fd = conn.fd;
        self.sendProxyHeader(stream, session);
        if (!self.alive(backend_fd)) return;
        self.syncConn(conn);
    }

    fn dialCandidate(candidates: net_helpers.AddressCandidates, next: *usize) !posix.fd_t {
        while (next.* < candidates.len) {
            const address = candidates.addresses[next.*];
            next.* += 1;
            return dialBackend(address) catch continue;
        }
        return error.BackendAddressesExhausted;
    }

    fn retryBackend(self: *Relay, conn: *Conn) bool {
        const fd = dialCandidate(conn.backend_candidates, &conn.backend_next) catch return false;
        // Preserve the old fd until the event batch ends; preserve the connection's queue.
        self.pending_close.ensureTotalCapacity(self.allocator, self.conns.count() + self.pending_close.items.len + 1) catch {
            closeFd(fd);
            return false;
        };
        self.conns.put(self.allocator, fd, conn) catch {
            closeFd(fd);
            return false;
        };
        self.addFd(fd, false, true) catch {
            _ = self.conns.remove(fd);
            closeFd(fd);
            return false;
        };
        const old_fd = conn.fd;
        self.delFd(old_fd);
        _ = self.conns.remove(old_fd);
        self.deferClose(old_fd);
        conn.fd = fd;
        conn.peer = conn.backend_candidates.addresses[conn.backend_next - 1];
        conn.want_in = false;
        conn.want_out = true;
        conn.deadline_ms = nowMs() + backend_connect_timeout_ms;
        return true;
    }

    fn dialBackend(address: Address) !posix.fd_t {
        const family: u32 = if (net_helpers.isIpv6(address)) posix.AF.INET6 else posix.AF.INET;
        const flags = posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC;
        const rc = posix.system.socket(family, flags, posix.IPPROTO.TCP);
        const fd: posix.fd_t = switch (posix.errno(rc)) {
            .SUCCESS => @intCast(rc),
            else => return error.SocketFailed,
        };
        errdefer closeFd(fd);
        var storage: posix.sockaddr.storage = undefined;
        const len = addressToSockaddr(address, &storage);
        socket_utils.connectSockaddr(fd, @ptrCast(&storage), len) catch |err| {
            if (err != error.WouldBlock) return err;
        };
        return fd;
    }

    /// Announce the real browser address to the proxy. Without this every relayed user
    /// arrives from 127.0.0.1, which collapses the proxy's per-IP flood guard onto one
    /// key and makes Telegram see one client IP for everybody.
    fn sendProxyHeader(self: *Relay, stream: *Stream, session: *Session) void {
        const conn = stream.conn orelse return;
        var buf: [64]u8 = undefined;
        // Freeze the first dialed peer from this stream's DNS snapshot with
        // the queued preamble. Only the source is authoritative on retry.
        const header = proxy_protocol.buildV2(&buf, session.client_addr, conn.peer);
        const before = conn.out.total_len;
        _ = self.writePair(conn, header, "") catch |err| {
            self.closeConnError(conn, "proxy header write failed", err);
            return;
        };
        // Only the part that landed in the queue can later look like a drain, so only
        // that part may be discounted from the client's credit. A header written inline
        // never shows up in the drain accounting and must not be charged at all.
        stream.grant_debt += conn.out.total_len - before;
    }

    fn writeToBackend(self: *Relay, stream: *Stream, data: []const u8) void {
        const conn = stream.conn orelse {
            // The backend is gone but the client has not seen CLOSE yet; drop the bytes,
            // exactly as the client's own TCP path drops undelivered data on a close.
            return;
        };
        if (conn.out.total_len + data.len > backend_queue_limit) {
            // The loopback backend is not draining. Fail this one stream; the client
            // reconnects it, and the other streams on this carrier are unaffected.
            log.debug("stream {d}: backend queue limit exceeded", .{stream.id});
            self.closeStream(stream, true);
            return;
        }
        const fd = conn.fd;
        const before = conn.out.total_len;
        _ = self.writePair(conn, data, "") catch |err| {
            self.closeConnError(conn, "backend write failed", err);
            return;
        };
        self.creditDrainWith(conn, before + data.len);
        if (!self.alive(fd)) return;
        self.syncConn(conn);
    }

    /// Replenish client credit for bytes that actually left for the backend.
    fn creditDrain(self: *Relay, conn: *Conn, before: usize) void {
        self.creditDrainWith(conn, before);
    }

    fn creditDrainWith(self: *Relay, conn: *Conn, owed_before: usize) void {
        const stream = conn.stream orelse return;
        const after = conn.out.total_len;
        if (owed_before <= after) return;
        var written = owed_before - after;
        if (stream.grant_debt > 0) {
            const paid = @min(stream.grant_debt, written);
            stream.grant_debt -= paid;
            written -= paid;
        }
        if (written == 0) return;
        self.grantWindow(stream, @intCast(written));
    }

    fn grantWindow(self: *Relay, stream: *Stream, amount: u32) void {
        const headroom = frame.initial_stream_window - stream.recv_window - stream.pending_grant;
        const grant = @min(amount, headroom);
        if (grant == 0) return;
        stream.pending_grant += grant;
        // Over budget the grant is recorded but not announced: the client keeps waiting
        // on credit until the queues drain, and the accounting above guarantees the
        // credit is released — never lost — once the throttle lifts.
        if (self.throttled) {
            stream.session.needs_window_flush = true;
            return;
        }
        if (stream.pending_grant >= window_flush_bytes) {
            self.flushWindow(stream);
        } else {
            stream.session.needs_window_flush = true;
        }
    }

    fn flushWindow(self: *Relay, stream: *Stream) void {
        if (stream.pending_grant == 0 or stream.session.conn.close_after_flush) return;
        const amount = stream.pending_grant;
        stream.pending_grant = 0;
        // Commit before sendFrame: failure tears down the carrier and can free
        // this stream. No live carrier can retain credit from a failed send.
        stream.recv_window += amount;
        const payload = frame.windowPayload(amount);
        self.sendFrame(stream.session, .window, stream.id, &payload) catch {};
    }

    fn closeStream(self: *Relay, stream: *Stream, notify_client: bool) void {
        const session = stream.session;
        if (session.streams.fetchRemove(stream.id) == null) return;
        session.rememberClosed(stream.id);
        if (stream.conn) |backend| {
            backend.stream = null;
            stream.conn = null;
            self.closeConn(backend, "stream closed");
        }
        if (notify_client and !session.tearing_down) {
            self.sendFrame(session, .close, stream.id, "") catch {};
        }
        self.allocator.destroy(stream);
    }

    fn onBackendReadable(self: *Relay, conn: *Conn) void {
        const fd = conn.fd;
        const stream = conn.stream orelse {
            self.closeConn(conn, "orphan backend");
            return;
        };
        if (conn.connecting) return;
        const session = stream.session;
        conn.rx_passes +|= 1;
        if (session.conn.close_after_flush or self.throttled) return;
        conn.last_window = stream.send_window;
        while (true) {
            const budget = @min(@as(usize, stream.send_window), data_frame_size);
            if (budget == 0) {
                conn.stall_window +|= 1;
                return;
            }
            if (session.conn.out.total_len >= carrier_high_water) {
                conn.stall_carrier +|= 1;
                return;
            }

            // Coalesce whatever the socket already holds into ONE frame rather than
            // emitting a frame per read. The native bridge can then group several
            // complete DATA frames in one crossing. Reads are non-blocking: neither
            // this coalescing nor event-pass batching waits for additional bytes.
            var filled: usize = 0;
            var hit_eof = false;
            var read_failed = false;
            while (filled < budget) {
                const n = queue_io.readFd(conn.fd, self.read_buf[filled..budget], self.io_budget) catch |err| {
                    if (err != error.WouldBlock) read_failed = true;
                    break;
                };
                if (n == 0) {
                    hit_eof = true;
                    break;
                }
                filled += n;
            }

            if (filled > 0) {
                conn.rx_bytes +|= filled;
                stream.send_window -= @intCast(filled);
                session.data_frames +|= 1;
                session.data_bytes +|= filled;
                // Deliver before acting on EOF: bytes read alongside a graceful close are
                // still the client's.
                self.sendFrame(session, .data, stream.id, self.read_buf[0..filled]) catch return;
                if (!self.alive(fd)) return;
            }
            if (read_failed) {
                self.closeConn(conn, "backend read error");
                return;
            }
            if (hit_eof) {
                self.closeConn(conn, "backend closed");
                return;
            }
            if (filled < budget) return; // socket drained
        }
    }

    // ── timers ────────────────────────────────────────────────────────────────

    fn tick(self: *Relay, now: i64) void {
        if (self.accept_resume_ms != 0 and now >= self.accept_resume_ms) {
            if (self.modFd(self.listen_fd, true, false)) {
                self.accept_resume_ms = 0;
                log.info("resuming accepts", .{});
            } else |err| {
                self.accept_resume_ms = now + accept_backoff_ms;
                log.warn("cannot resume accepts: {any}, retrying", .{err});
            }
        }

        // Snapshot the fds first: anything below can close a connection (a failed
        // WINDOW or PING write), and that mutates the very map an iterator would be
        // walking. The scratch list is reused so a 50 ms tick allocates nothing.
        self.tick_scratch.clearRetainingCapacity();
        var queued: usize = 0;
        const throttle_at = self.opts.max_buffer_bytes -| (2 * read_buf_size);
        const reclaim_all_idle = self.buffered_bytes >= throttle_at;
        var it = self.conns.iterator();
        while (it.next()) |entry| {
            const conn = entry.value_ptr.*;
            self.reclaimIdleBuffers(conn, reclaim_all_idle);
            queued += conn.accounted_bytes;
            self.tick_scratch.appendAssumeCapacity(entry.key_ptr.*);
        }
        const was_throttled = self.throttled;
        self.throttled = queued >= throttle_at;
        if (self.throttled != was_throttled) {
            log.warn("relay {s} at {d} KiB queued (budget {d} KiB)", .{
                if (self.throttled) "throttling" else "resuming",
                queued / 1024,
                self.opts.max_buffer_bytes / 1024,
            });
        }

        for (self.tick_scratch.items) |fd| {
            const conn = self.conns.get(fd) orelse continue;
            var budget: queue_io.IoBudget = .{};
            self.io_budget = &budget;
            defer self.io_budget = null;
            if (conn.deadlineExpired(now)) {
                if (conn.connecting and self.retryBackend(conn)) continue;
                self.closeConn(conn, if (conn.kind == .websocket) "carrier HELLO timed out" else "timed out");
                continue;
            }
            if (conn.kind == .backend and runtime_io.logEnabled(.debug, .web)) {
                self.debugBackendReadAt(conn, self.backendReadState(conn), now);
            }
            if (conn.kind != .websocket) continue;
            const session = conn.session orelse continue;

            if (now - session.last_rx_ms >= session_silence_timeout_ms) {
                self.closeConn(conn, "carrier silent");
                continue;
            }
            if (was_throttled and !self.throttled and !self.resumeBackends(session)) continue;
            // Grants recorded while throttled are announced only once the budget allows.
            if (session.needs_window_flush and !self.throttled) {
                session.needs_window_flush = false;
                var streams = session.streams.valueIterator();
                while (streams.next()) |stream_ptr| {
                    self.flushWindow(stream_ptr.*);
                    if (!self.alive(fd)) break;
                }
                if (!self.alive(fd)) continue;
            }
            if (!session.welcomed) continue;
            // Probe only a QUIET carrier, and never let the probe itself be lethal.
            //
            // A PING shares one FIFO with bulk DATA, and the client processes that queue
            // serially across its WebView bridge — so during a download the probe can sit
            // behind megabytes and be answered long after the interval. Killing on a
            // single unanswered probe tore down perfectly healthy carriers mid-transfer,
            // which the client saw as a dead connection and retried, restarting every
            // download from zero. Any inbound frame already proves the carrier is alive
            // (`last_rx_ms`), and a genuinely half-open socket produces none at all, so
            // `session_silence_timeout_ms` above governs adopted carriers.
            const quiet_for = now - session.last_rx_ms;
            if (quiet_for >= ping_interval_ms and now - session.last_ping_ms >= ping_interval_ms) {
                session.last_ping_ms = now;
                crypto.randomBytes(&session.ping_payload);
                self.sendFrame(session, .ping, 0, &session.ping_payload) catch {};
            }
        }
    }
};

// ── helpers ───────────────────────────────────────────────────────────────────

fn httpDate(buffer: []u8, seconds: u64) ![]const u8 {
    const epoch = std.time.epoch.EpochSeconds{ .secs = seconds };
    const day = epoch.getEpochDay();
    const year = day.calculateYearDay();
    const month = year.calculateMonthDay();
    const time = epoch.getDaySeconds();
    const weekdays = [_][]const u8{ "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    const months = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    return std.mem.print(buffer, "{s}, {d:0>2} {s} {d} {d:0>2}:{d:0>2}:{d:0>2} GMT", .{ weekdays[(day.day + 4) % 7], @as(u8, month.day_index) + 1, months[month.month.numeric() - 1], year.year, time.getHoursIntoDay(), time.getMinutesIntoHour(), time.getSecondsIntoMinute() });
}

test "HTTP Date uses IMF-fixdate in UTC" {
    var buffer: [40]u8 = undefined;
    try std.testing.expectEqualStrings("Thu, 01 Jan 1970 00:00:00 GMT", try httpDate(&buffer, 0));
    try std.testing.expectEqualStrings("Sun, 06 Nov 1994 08:49:37 GMT", try httpDate(&buffer, 784111777));
}

/// Only a direct loopback scrape, never a request forwarded by the public terminator.
fn metricsRequestAllowed(peer: Address, request: *const http.Request) bool {
    if (!trusted_peers.isLoopback(peer) or (request.method != .get and request.method != .head)) return false;
    if (request.header("x-forwarded-for") != null or request.header("forwarded") != null or request.header("origin") != null) return false;
    const host = request.header("host") orelse return false;
    return std.mem.eql(u8, host, "127.0.0.1") or std.mem.startsWith(u8, host, "127.0.0.1:") or std.mem.eql(u8, host, "[::1]") or std.mem.startsWith(u8, host, "[::1]:");
}

/// Test-only witness: HTTP/WebSocket pipelines compact once per protocol pass.
var compactions_for_test: usize = 0;
var validation_comparisons_for_test: usize = 0;

fn testRelay(allocator: std.mem.Allocator, limit: usize) Relay {
    var options: Options = undefined;
    options.max_buffer_bytes = limit;
    return .{
        .allocator = allocator,
        .io = std.testing.io,
        .opts = options,
        .caps = &.{},
        .bridge_path = "",
        .websocket_path = "",
        .epoll_fd = -1,
        .listen_fd = -1,
        .signal_fd = -1,
    };
}

fn expectQueuedBodylessStatus(conn: *const Conn, status: []const u8) !void {
    var iovecs: [2]posix.iovec_const = undefined;
    const count = conn.out.prepareIovecs(iovecs[0..]);
    try std.testing.expectEqual(@as(usize, 1), count);
    const response = iovecs[0].base[0..iovecs[0].len];
    var prefix_buf: [96]u8 = undefined;
    const prefix = try std.mem.print(&prefix_buf, "HTTP/1.1 {s}\r\n", .{status});
    try std.testing.expect(std.mem.startsWith(u8, response, prefix));
    try std.testing.expect(std.mem.find(u8, response, "Content-Length: 0\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, response, "\r\n\r\n"));
}

test "debug read waits count episodes and overlapping durations without per-sync reports" {
    var debug: BackendReadDebug = .{};
    try std.testing.expect(!debug.observe(false, false, 0));
    try std.testing.expect(debug.observe(true, false, 0));
    try std.testing.expect(!debug.observe(true, false, 100));
    try std.testing.expectEqual(@as(u64, 100), debug.window.totalMs(100));
    try std.testing.expect(debug.observe(true, true, 250));
    try std.testing.expect(!debug.observe(true, true, 5_249));
    try std.testing.expect(debug.observe(true, true, 5_250));
    try std.testing.expectEqual(@as(u32, 1), debug.window.episodes);
    try std.testing.expectEqual(@as(u32, 1), debug.carrier.episodes);
    try std.testing.expectEqual(@as(u64, 5_250), debug.window.totalMs(5_250));
    try std.testing.expectEqual(@as(u64, 5_000), debug.carrier.totalMs(5_250));
    try std.testing.expect(debug.observe(false, true, 5_300));
    debug.finish(5_600); // Closing a still-parked backend retains the active interval.
    try std.testing.expectEqual(@as(u64, 5_300), debug.window.totalMs(10_000));
    try std.testing.expectEqual(@as(u64, 5_350), debug.carrier.totalMs(10_000));
    try std.testing.expect(!debug.changed(false, false));
    try std.testing.expect(debug.observe(true, false, 6_000));
    try std.testing.expectEqual(@as(u32, 2), debug.window.episodes);
    debug.finish(6_200);
    try std.testing.expectEqual(@as(u64, 5_500), debug.window.completed_ms);

    var saturated = ReadPause{ .episodes = std.math.maxInt(u32), .completed_ms = std.math.maxInt(u64) - 1 };
    saturated.observe(true, 10);
    try std.testing.expectEqual(std.math.maxInt(u64) - 1, saturated.totalMs(9));
    saturated.observe(false, 20);
    try std.testing.expectEqual(std.math.maxInt(u32), saturated.episodes);
    try std.testing.expectEqual(std.math.maxInt(u64), saturated.completed_ms);
}

test "backend read eligibility keeps WINDOW carrier and global pressure distinct" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 4096);
    var carrier = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    var session = Session{ .conn = &carrier, .user = "test", .client_addr = null };
    var stream = Stream{ .id = 1, .session = &session };
    var backend = Conn{ .fd = -1, .kind = .backend, .peer = carrier.peer, .stream = &stream, .out = .{ .allocator = allocator } };
    try std.testing.expect(relay.backendReadState(&backend).readable);
    stream.send_window = 0;
    carrier.out.total_len = carrier_high_water;
    try std.testing.expectEqual(BackendReadState{ .window_blocked = true, .carrier_blocked = true }, relay.backendReadState(&backend));
    stream.send_window = 1;
    carrier.out.total_len -= 1;
    relay.throttled = true;
    try std.testing.expectEqual(BackendReadState{}, relay.backendReadState(&backend));
    relay.throttled = false;
    try std.testing.expect(relay.backendReadState(&backend).readable);
    backend.connecting = true;
    try std.testing.expectEqual(BackendReadState{}, relay.backendReadState(&backend));
    backend.connecting = false;
    carrier.close_after_flush = true;
    try std.testing.expectEqual(BackendReadState{}, relay.backendReadState(&backend));

    if (!runtime_io.logEnabled(.debug, .web)) {
        relay.debugBackendReadAt(&backend, .{ .window_blocked = true, .carrier_blocked = true }, 100);
        try std.testing.expectEqual(@as(u32, 0), backend.read_debug.window.episodes);
        try std.testing.expectEqual(@as(u32, 0), backend.read_debug.carrier.episodes);
    }
}

test "failed epoll MOD preserves interest state and reschedules listener recovery" {
    var relay = testRelay(std.testing.allocator, 1024 * 1024);
    defer relay.tick_scratch.deinit(relay.allocator);
    var conn = Conn{ .fd = -1, .kind = .http, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = relay.allocator } };
    relay.fail_next_mod_fd_for_test = true;
    try std.testing.expectError(error.SystemResources, relay.updateInterests(&conn, true, true));
    try std.testing.expect(!conn.want_in and !conn.want_out);
    relay.accept_resume_ms = 1;
    relay.fail_next_mod_fd_for_test = true;
    relay.tick(1);
    try std.testing.expectEqual(1 + accept_backoff_ms, relay.accept_resume_ms);
    relay.tick(relay.accept_resume_ms);
    try std.testing.expectEqual(@as(i64, 0), relay.accept_resume_ms);
}

test "backend resume stops when re-arm and CLOSE allocation failures destroy the session" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    for ([_]bool{ false, true }) |via_tick| {
        for ([_]usize{ 1, 3 }) |stream_count| {
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
            const allocator = failing.allocator();
            var relay = testRelay(allocator, 1024 * 1024);
            relay.opts.max_streams = 32;
            defer relay.conns.deinit(allocator);
            defer relay.pending_close.deinit(allocator);
            defer relay.pending_free.deinit(allocator);
            defer relay.tick_scratch.deinit(allocator);
            defer relay.batch_fds.deinit(allocator);
            try relay.pending_close.ensureTotalCapacity(allocator, stream_count + 1);
            try relay.pending_free.ensureTotalCapacity(allocator, stream_count + 1);
            try relay.tick_scratch.ensureTotalCapacity(allocator, stream_count + 1);
            try relay.conns.ensureTotalCapacity(allocator, @intCast(stream_count + 1));
            const carrier = try allocator.create(Conn);
            carrier.* = .{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
            relay.conns.putAssumeCapacity(carrier.fd, carrier);
            defer {
                if (relay.alive(-1)) relay.closeConn(carrier, "test cleanup");
                relay.drainPendingCloses();
            }
            const session = try allocator.create(Session);
            session.* = .{ .conn = carrier, .user = "alice", .client_addr = null, .welcomed = true, .last_rx_ms = 1000 };
            carrier.session = session;
            relay.session_count = 1;
            relay.http_count = 1;
            try session.streams.ensureTotalCapacity(allocator, @intCast(stream_count));
            for (0..stream_count) |i| {
                const stream = try allocator.create(Stream);
                const backend = allocator.create(Conn) catch |err| {
                    allocator.destroy(stream);
                    return err;
                };
                stream.* = .{ .id = @intCast(i + 1), .session = session, .conn = backend };
                backend.* = .{
                    .fd = -2 - @as(posix.fd_t, @intCast(i)),
                    .kind = .backend,
                    .peer = carrier.peer,
                    .out = .{ .allocator = allocator },
                    .stream = stream,
                    .backend_hup = true,
                    .hup_parked = true,
                };
                session.streams.putAssumeCapacity(stream.id, stream);
                relay.conns.putAssumeCapacity(backend.fd, backend);
            }
            // Inject a re-arm failure before the syscall; the resulting CLOSE
            // cannot allocate its batch entry and tears down the entire carrier.
            relay.fail_next_add_fd_for_test = true;
            failing.fail_index = failing.alloc_index;
            if (via_tick) {
                relay.throttled = true;
                relay.tick(1000);
            } else {
                try std.testing.expect(!relay.resumeBackends(session));
            }
            try std.testing.expect(!relay.fail_next_add_fd_for_test);
            try std.testing.expect(failing.has_induced_failure);
            try std.testing.expectEqual(@as(u32, 0), relay.conns.count());
            try std.testing.expectEqual(@as(u32, 0), relay.session_count);
            try std.testing.expectEqual(stream_count + 1, relay.pending_free.items.len);
        }
    }
}

test "backend diagnostic counters saturate without disrupting backpressure" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 4096);
    var carrier = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    var session = Session{ .conn = &carrier, .user = "alice", .client_addr = null };
    var stream = Stream{ .id = 1, .session = &session, .send_window = 0 };
    const max = std.math.maxInt(u32);
    var backend = Conn{
        .fd = -1,
        .kind = .backend,
        .peer = carrier.peer,
        .out = .{ .allocator = allocator },
        .stream = &stream,
        .rx_passes = max - 1,
        .stall_window = max - 1,
        .stall_carrier = max - 1,
    };
    relay.onBackendReadable(&backend);
    relay.onBackendReadable(&backend);
    try std.testing.expectEqual(@as(u32, max), backend.rx_passes);
    try std.testing.expectEqual(@as(u32, max), backend.stall_window);
    try std.testing.expectEqual(@as(u32, 0), backend.last_window);

    stream.send_window = 1;
    carrier.out.total_len = carrier_high_water;
    relay.onBackendReadable(&backend);
    relay.onBackendReadable(&backend);
    try std.testing.expectEqual(@as(u32, max), backend.stall_carrier);
    try std.testing.expectEqual(@as(u32, 1), backend.last_window);
    try std.testing.expectEqual(@as(u32, 1), stream.send_window);
}

test "WEB dispatch yields bulk input while interactive WINDOW and control traffic progress" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var pairs: [3][2]posix.fd_t = undefined;
    var created: usize = 0;
    defer for (pairs[0..created]) |pair| {
        closeFd(pair[0]);
        closeFd(pair[1]);
    };
    for (&pairs) |*pair| {
        const rc = linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0, pair);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        created += 1;
    }
    var relay = testRelay(allocator, 1024 * 1024);
    relay.epoll_fd = try socket_utils.epollCreate();
    defer closeFd(relay.epoll_fd);
    defer relay.conns.deinit(allocator);
    defer relay.batch_fds.deinit(allocator);
    const peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0);
    var carrier = Conn{ .fd = pairs[2][0], .kind = .websocket, .peer = peer, .out = .{ .allocator = allocator } };
    defer carrier.out.deinit();
    defer carrier.in.deinit(allocator);
    defer carrier.batch.deinit(allocator);
    var session = Session{ .conn = &carrier, .user = "test", .client_addr = null, .welcomed = true };
    defer session.streams.deinit(allocator);
    carrier.session = &session;
    var bulk = Conn{ .fd = pairs[0][0], .kind = .backend, .peer = peer, .out = .{ .allocator = allocator } };
    var interactive = Conn{ .fd = pairs[1][0], .kind = .backend, .peer = peer, .out = .{ .allocator = allocator } };
    defer bulk.out.deinit();
    defer interactive.out.deinit();
    var bulk_stream = Stream{ .id = 1, .session = &session, .conn = &bulk };
    var interactive_stream = Stream{ .id = 3, .session = &session, .conn = &interactive };
    bulk.stream = &bulk_stream;
    interactive.stream = &interactive_stream;
    try session.streams.put(allocator, 1, &bulk_stream);
    try session.streams.put(allocator, 3, &interactive_stream);
    for ([_]*Conn{ &bulk, &interactive, &carrier }) |conn| {
        try relay.conns.put(allocator, conn.fd, conn);
        try relay.addFd(conn.fd, false, false);
        relay.syncConn(conn);
    }
    const payload: [16 * 1024]u8 = @splat(0xa5);
    var setup_bytes: u64 = 0;
    try std.testing.expectEqual(@as(usize, payload.len), try queue_io.writeMsgPair(pairs[0][1], &payload, "", &setup_bytes, null));
    try std.testing.expectEqual(@as(usize, 2), try queue_io.writeMsgPair(pairs[1][1], "hi", "", &setup_bytes, null));
    var bulk_budget = queue_io.IoBudget{ .bytes_remaining = 4096, .operations_remaining = 4 };
    relay.dispatchWithBudget(&bulk, linux.EPOLL.IN, &bulk_budget);
    try std.testing.expectEqual(@as(u64, 4096), bulk.rx_bytes);
    try std.testing.expectEqual(@as(usize, 0), bulk_budget.bytes_remaining);
    relay.dispatch(&interactive, linux.EPOLL.IN);
    try std.testing.expectEqual(@as(u64, 2), interactive.rx_bytes);
    try std.testing.expectEqual(@as(u64, 2), session.data_frames);
    var events: [3]linux.epoll_event = undefined;
    const ready = linux.epoll_wait(relay.epoll_fd, &events, events.len, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(ready));
    var bulk_ready = false;
    for (events[0..ready]) |event| if (event.data.fd == bulk.fd and (event.events & linux.EPOLL.IN) != 0) {
        bulk_ready = true;
    };
    try std.testing.expect(bulk_ready); // unread bytes remain level-triggered

    // One masked binary WINDOW followed by a masked WebSocket PING, both mask=0.
    var incoming: [25]u8 = undefined;
    @memcpy(incoming[0..6], &[_]u8{ 0x82, 0x8c, 0, 0, 0, 0 });
    frame.writeHeader(incoming[6..14], .window, 1, 4);
    const grant = frame.windowPayload(4096);
    @memcpy(incoming[14..18], &grant);
    @memcpy(incoming[18..], &[_]u8{ 0x89, 0x81, 0, 0, 0, 0, 'p' });
    try std.testing.expectEqual(@as(usize, incoming.len), try queue_io.writeMsgPair(pairs[2][1], &incoming, "", &setup_bytes, null));
    var control_budget = queue_io.IoBudget{ .operations_remaining = 1 };
    relay.dispatchWithBudget(&carrier, linux.EPOLL.IN, &control_budget);
    try std.testing.expectEqual(frame.initial_stream_window, bulk_stream.send_window);
    try std.testing.expectEqual(@as(usize, 0), control_budget.operations_remaining);
    try std.testing.expectEqual(@as(usize, 0), carrier.in.items.len);
    try std.testing.expectEqual(@as(usize, 3), carrier.out.total_len); // PONG owned until next OUT
    try std.testing.expectEqual(@as(u64, 0), relay.bytes_out);
    const batch = try allocator.dupe(u8, carrier.batch.items);
    defer allocator.free(batch);
    relay.flushBatches();
    var flush_budget = queue_io.IoBudget{ .bytes_remaining = 9, .operations_remaining = 1 };
    relay.dispatchWithBudget(&carrier, linux.EPOLL.OUT, &flush_budget);
    try std.testing.expectEqual(@as(u64, 9), relay.bytes_out);
    try std.testing.expect(carrier.out.total_len > 0);
    var received: [8192]u8 = undefined;
    const prefix = try posix.read(pairs[2][1], &received);
    try std.testing.expectEqual(@as(usize, 9), prefix);
    relay.dispatch(&carrier, linux.EPOLL.OUT);
    const tail = try posix.read(pairs[2][1], received[prefix..]);
    var header: [ws.max_server_header]u8 = undefined;
    const framing = try ws.writeHeader(&header, true, .binary, batch.len);
    try std.testing.expectEqual(@as(usize, 3) + framing.len + batch.len, prefix + tail);
    try std.testing.expectEqualSlices(u8, &.{ 0x8a, 1, 'p' }, received[0..3]);
    try std.testing.expectEqualSlices(u8, framing, received[3..][0..framing.len]);
    try std.testing.expectEqualSlices(u8, batch, received[3 + framing.len .. prefix + tail]);
    try std.testing.expect(carrier.out.isEmpty());
    var next_budget = queue_io.IoBudget{ .bytes_remaining = 4096 };
    relay.dispatchWithBudget(&bulk, linux.EPOLL.IN, &next_budget);
    try std.testing.expectEqual(@as(u64, 8192), bulk.rx_bytes);
    try std.testing.expect(relay.io_budget == null);
}

test "WEB budgeted backend HUP parks under zero window and resumes unread bytes" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var fds: [2]posix.fd_t = undefined;
    const rc = linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0, &fds);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    defer closeFd(fds[0]);
    defer if (fds[1] >= 0) closeFd(fds[1]);
    var relay = testRelay(allocator, 1024 * 1024);
    relay.epoll_fd = try socket_utils.epollCreate();
    defer closeFd(relay.epoll_fd);
    defer relay.conns.deinit(allocator);
    defer relay.batch_fds.deinit(allocator);
    const peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0);
    var carrier = Conn{ .fd = -1, .kind = .websocket, .peer = peer, .out = .{ .allocator = allocator } };
    defer carrier.batch.deinit(allocator);
    var session = Session{ .conn = &carrier, .user = "test", .client_addr = null, .welcomed = true };
    defer session.streams.deinit(allocator);
    var backend = Conn{ .fd = fds[0], .kind = .backend, .peer = peer, .out = .{ .allocator = allocator } };
    defer backend.out.deinit();
    var stream = Stream{ .id = 1, .session = &session, .conn = &backend };
    backend.stream = &stream;
    try session.streams.put(allocator, 1, &stream);
    try relay.conns.put(allocator, backend.fd, &backend);
    try relay.addFd(backend.fd, false, false);
    relay.syncConn(&backend);
    const payload: [16 * 1024]u8 = @splat(0xa5);
    var setup_bytes: u64 = 0;
    try std.testing.expectEqual(@as(usize, payload.len), try queue_io.writeMsgPair(fds[1], &payload, "", &setup_bytes, null));
    closeFd(fds[1]);
    fds[1] = -1;
    var event: [1]linux.epoll_event = undefined;
    const ready = linux.epoll_wait(relay.epoll_fd, &event, 1, 0);
    try std.testing.expectEqual(@as(usize, 1), ready);
    try std.testing.expect(event[0].events & linux.EPOLL.HUP != 0);
    var budget = queue_io.IoBudget{ .bytes_remaining = 2048 };
    relay.dispatchWithBudget(&backend, event[0].events, &budget);
    try std.testing.expectEqual(@as(u64, 2048), backend.rx_bytes);
    try std.testing.expect(relay.alive(backend.fd));
    stream.send_window = 0;
    relay.syncConn(&backend);
    try std.testing.expect(backend.hup_parked);
    try std.testing.expectEqual(@as(usize, 0), linux.epoll_wait(relay.epoll_fd, &event, 1, 0));
    const grant = frame.windowPayload(1024);
    try relay.applyRelayFrame(&session, .{ .type = .window, .stream_id = 1, .payload = &grant });
    try std.testing.expect(!backend.hup_parked);
    try std.testing.expectEqual(@as(usize, 1), linux.epoll_wait(relay.epoll_fd, &event, 1, 0));
    budget = .{ .bytes_remaining = 1024 };
    relay.dispatchWithBudget(&backend, event[0].events, &budget);
    try std.testing.expectEqual(@as(u64, 3072), backend.rx_bytes);
    try std.testing.expect(backend.hup_parked);
    try std.testing.expect(relay.alive(backend.fd));
}

test "WEB byte lists amortize small appends and charge chosen capacity" {
    var counting = std.testing.FailingAllocator.init(std.testing.allocator, .{ .resize_fail_index = 0 });
    const allocator = counting.allocator();
    var relay = testRelay(allocator, 4 * 1024 * 1024);
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    defer conn.msg.deinit(allocator);
    for (0..64 * 1024) |_| try relay.appendInput(&conn, "x", true);
    try std.testing.expect(counting.allocations < 32);
    try std.testing.expectEqual(conn.msg.capacity, relay.buffered_bytes);
    try std.testing.expect(conn.msg.capacity <= conn.msg.items.len + read_buf_size);
    for (conn.msg.items) |byte| try std.testing.expectEqual(@as(u8, 'x'), byte);
    const capacity = conn.msg.capacity;
    try std.testing.expectError(error.BufferBudgetExceeded, relay.reserveByteList(&conn.msg, ws.max_message, ws.max_message));
    try std.testing.expectEqual(capacity, conn.msg.capacity);
}

test "WEB optional byte-list slack falls back to exact growth on allocator pressure" {
    var storage: [4096]u8 = undefined;
    var fixed = std.heap.FixedBufferAllocator.init(&storage);
    const allocator = fixed.allocator();
    var relay = testRelay(allocator, 16 * 1024);
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    defer conn.msg.deinit(allocator);
    const first: [3000]u8 = @splat(0xa5);
    try relay.appendInput(&conn, &first, true);
    try relay.appendInput(&conn, &(@as([100]u8, @splat(0x5a))), true);
    try std.testing.expectEqual(@as(usize, 3100), conn.msg.capacity);
    try std.testing.expectEqual(conn.msg.capacity, relay.buffered_bytes);
    try std.testing.expectEqualSlices(u8, &first, conn.msg.items[0..3000]);
    for (conn.msg.items[3000..]) |byte| try std.testing.expectEqual(@as(u8, 0x5a), byte);
}

test "aggregate budget includes retained input and fragment capacity" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 8);
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    defer conn.in.deinit(allocator);
    defer conn.msg.deinit(allocator);
    try relay.appendInput(&conn, "12345", false);
    try relay.appendInput(&conn, "678", true);
    try std.testing.expectEqual(@as(usize, 8), relay.buffered_bytes);
    try std.testing.expectError(error.BufferBudgetExceeded, relay.appendInput(&conn, "9", false));
    dropFront(&conn.in, 3);
    conn.msg.clearRetainingCapacity();
    relay.accountConn(&conn);
    try relay.appendInput(&conn, "abc", true);
    try std.testing.expectEqual(@as(usize, 8), relay.buffered_bytes);
}

test "native DATA batches survive whole and fragmented WebSocket messages" {
    const allocator = std.testing.allocator;
    const data_len = 64 * 1024;
    const data_frames = 20;
    const data_bytes = data_frames * (frame.header_size + data_len);
    const batch = try allocator.alloc(u8, data_bytes + frame.header_size + 4);
    defer allocator.free(batch);
    @memset(batch, 0x5a);
    for (0..data_frames) |i| {
        frame.writeHeader(batch[i * (frame.header_size + data_len) ..][0..frame.header_size], .data, 7, data_len);
    }
    _ = try frame.serialize(batch[data_bytes..], .window, 8, &frame.windowPayload(1));

    for ([_]bool{ false, true }) |fragmented| {
        var relay = testRelay(allocator, 8 * 1024 * 1024);
        defer relay.conns.deinit(allocator);
        var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator }, .want_out = true };
        defer conn.in.deinit(allocator);
        defer conn.msg.deinit(allocator);
        defer conn.out.deinit();
        var closed_ids = [_]u32{7};
        var session = Session{ .conn = &conn, .user = "test", .client_addr = null, .welcomed = true, .closed_ids = &closed_ids };
        defer session.streams.deinit(allocator);
        var neighbor = Stream{ .id = 8, .session = &session };
        try session.streams.put(allocator, neighbor.id, &neighbor);
        conn.session = &session;
        try relay.conns.put(allocator, conn.fd, &conn);
        try conn.out.appendCopy("x"); // Keep a regression failure off the fake fd.
        relay.accountConn(&conn);

        // Late DATA is legal; the final WINDOW witnesses complete batch delivery.
        // Fragment in the middle of a relay frame to exercise actual reassembly.
        const parts = if (fragmented)
            [_][]const u8{ batch[0..frame.max_payload], batch[frame.max_payload..] }
        else
            [_][]const u8{ batch, "" };
        for (parts, 0..) |part, i| {
            if (part.len == 0) continue;
            var head: [ws.max_server_header + 4]u8 = @splat(0);
            const encoded = try ws.writeHeader(&head, !fragmented or i == 1, if (i == 0) .binary else .continuation, part.len);
            head[1] |= 0x80; // Four zero mask bytes leave the payload unchanged.
            try relay.appendInput(&conn, head[0 .. encoded.len + 4], false);
            try relay.appendInput(&conn, part, false);
        }
        relay.processWsBuffer(&conn);
        try std.testing.expect(!conn.close_after_flush);
        try std.testing.expect(!conn.msg_active);
        try std.testing.expectEqual(@as(usize, 0), conn.in.items.len);
        try std.testing.expectEqual(@as(usize, 0), conn.msg.items.len);
        try std.testing.expectEqual(frame.initial_stream_window + 1, neighbor.send_window);
        try std.testing.expectEqual(conn.in.capacity + conn.msg.capacity + conn.out.retainedBytes(), relay.buffered_bytes);
    }
}

test "fragment storage retains the two MiB cap and charges its full capacity" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 4 * 1024 * 1024);
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    defer conn.msg.deinit(allocator);
    const payload = try allocator.alloc(u8, 2 * 1024 * 1024);
    defer allocator.free(payload);
    @memset(payload, 0);
    try relay.appendInput(&conn, payload, true);
    try std.testing.expectEqual(payload.len, conn.msg.capacity);
    try std.testing.expectEqual(conn.msg.capacity, relay.buffered_bytes);
    try std.testing.expectError(error.BufferBudgetExceeded, relay.appendInput(&conn, "x", true));
    try std.testing.expectEqual(payload.len, conn.msg.items.len);
    try std.testing.expectEqual(payload.len, conn.msg.capacity);
    try std.testing.expectEqual(conn.msg.capacity, relay.buffered_bytes);
}

fn publicNotModified(request: *const http.Request, etag: []const u8) bool {
    var matched = false;
    for (request.headers()) |field| {
        if (!std.ascii.eqlIgnoreCase(field.name, "if-none-match")) continue;
        var rest = field.value;
        if (std.mem.eql(u8, rest, "*")) return request.headerCount("if-none-match") == 1;
        // RFC 9110 §13.1.2 uses weak comparison. Commas inside opaque tags
        // are data, so consume each quoted tag before looking for a separator.
        while (rest.len > 0) {
            rest = std.mem.trimStart(u8, rest, " \t,");
            if (rest.len == 0) break;
            if (std.mem.startsWith(u8, rest, "W/")) rest = rest[2..];
            if (rest.len == 0 or rest[0] != '"') return false;
            const end = std.mem.findScalarPos(u8, rest, 1, '"') orelse return false;
            for (rest[1..end]) |c| if (c < 0x21 or c == 0x7f) return false;
            if (std.mem.eql(u8, rest[0 .. end + 1], etag)) matched = true;
            rest = std.mem.trimStart(u8, rest[end + 1 ..], " \t");
            if (rest.len > 0 and rest[0] != ',') return false;
        }
    }
    return matched;
}

test "aggregate budget charges retained byte-list capacity and rejects growth before allocation" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 8);
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    defer conn.in.deinit(allocator);
    try relay.appendInput(&conn, "12345678", false);
    dropFront(&conn.in, conn.in.items.len);
    relay.accountConn(&conn);
    try std.testing.expectEqual(@as(usize, 8), relay.buffered_bytes);
    try relay.appendInput(&conn, "1", false);
    const capacity = conn.in.capacity;
    try std.testing.expectError(error.BufferBudgetExceeded, relay.appendInput(&conn, "23456789", false));
    try std.testing.expectEqual(capacity, conn.in.capacity);
}

test "WEB full writes allocate no queue metadata and reject budget before writing" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    var fds: [2]posix.fd_t = undefined;
    const rc = linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0, &fds);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    defer closeFd(fds[0]);
    defer closeFd(fds[1]);
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var relay = testRelay(failing.allocator(), 64 * 1024);
    var conn = Conn{ .fd = fds[0], .kind = .backend, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = failing.allocator() } };
    defer conn.out.deinit();
    var received: [16]u8 = undefined;
    for (0..16) |_| {
        try std.testing.expect(try relay.writePair(&conn, "head", "payload"));
        const n = try posix.read(fds[1], &received);
        try std.testing.expectEqualStrings("headpayload", received[0..n]);
    }
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(@as(usize, 0), relay.buffered_bytes);
    try std.testing.expectEqual(@as(u64, 16 * 11), relay.bytes_out);
    relay.opts.max_buffer_bytes = 0;
    try std.testing.expectError(error.BufferBudgetExceeded, relay.writePair(&conn, "head", "payload"));
    try std.testing.expectError(error.WouldBlock, posix.read(fds[1], &received));
}

test "WEB partial pair writes retain only an owned ordered suffix" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    for ([_]usize{ 32, 32 * 1024 }) |prefix_len| {
        var fds: [2]posix.fd_t = undefined;
        const rc = linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0, &fds);
        try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        defer closeFd(fds[0]);
        defer closeFd(fds[1]);
        const send_size: c_int = 4096;
        try posix.setsockopt(fds[0], linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&send_size));
        var relay = testRelay(allocator, 256 * 1024);
        var conn = Conn{ .fd = fds[0], .kind = .backend, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
        defer conn.out.deinit();
        var input: [64 * 1024]u8 = undefined;
        @memset(input[0..prefix_len], 0x11);
        @memset(input[prefix_len..], 0x22);
        try std.testing.expect(!try relay.writePair(&conn, input[0..prefix_len], input[prefix_len..]));
        const written: usize = @intCast(relay.bytes_out);
        try std.testing.expect(written > 0 and written < input.len);
        try std.testing.expectEqual(input.len - written, conn.out.total_len);
        @memset(&input, 0xaa); // The unsent suffix must not borrow this storage.
        var iovecs: [64]posix.iovec_const = undefined;
        const count = conn.out.prepareIovecs(&iovecs);
        var offset = written;
        for (iovecs[0..count]) |iov| {
            for (iov.base[0..iov.len]) |byte| {
                try std.testing.expectEqual(@as(u8, if (offset < prefix_len) 0x11 else 0x22), byte);
                offset += 1;
            }
        }
        try std.testing.expectEqual(input.len, offset);
        try std.testing.expectEqual(conn.out.retainedBytes(), relay.buffered_bytes);
    }
}

test "aggregate budget charges retained message queue blocks and reserves before growth" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 2 * message_queue.block_allocation_bytes);
    var conn = Conn{ .fd = -1, .kind = .backend, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator }, .connecting = true };
    defer conn.out.deinit();
    _ = try relay.writePair(&conn, "x", "");
    try std.testing.expect(relay.buffered_bytes >= message_queue.block_allocation_bytes);
    try conn.out.consume(1);
    relay.accountConn(&conn);
    try std.testing.expect(relay.buffered_bytes >= message_queue.block_allocation_bytes);

    var tight = testRelay(allocator, message_queue.block_allocation_bytes - 1);
    var rejected = Conn{ .fd = -1, .kind = .backend, .peer = conn.peer, .out = .{ .allocator = allocator }, .connecting = true };
    defer rejected.out.deinit();
    try std.testing.expectError(error.BufferBudgetExceeded, tight.writePair(&rejected, "x", ""));
    try std.testing.expectEqual(@as(usize, 0), rejected.out.blocks.capacity);
    try std.testing.expectEqual(@as(usize, 0), rejected.out.free.capacity);
}

test "an empty output queue releases blocks freelist and pointer capacity" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 4096);
    var conn = Conn{ .fd = -1, .kind = .backend, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    defer conn.out.deinit();
    try conn.out.appendCopy("x");
    relay.accountConn(&conn);
    try std.testing.expect(relay.buffered_bytes > 0);
    try conn.out.consume(1);
    Relay.releaseEmptyQueue(&conn);
    relay.accountConn(&conn);
    try std.testing.expectEqual(@as(usize, 0), relay.buffered_bytes);
    try std.testing.expectEqual(@as(usize, 0), conn.out.blocks.capacity);
    try std.testing.expectEqual(@as(usize, 0), conn.out.free.capacity);
}

test "batch flush reserves retained queue growth before a partial write" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, std.math.maxInt(usize));
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator }, .want_in = true, .want_out = true };
    defer conn.out.deinit();
    defer conn.batch.deinit(allocator);
    try conn.out.appendCopy("x");
    try conn.batch.ensureTotalCapacityPrecise(allocator, 3000);
    conn.batch.appendNTimesAssumeCapacity(0, 3000);
    conn.batch_frames = 1;
    relay.accountConn(&conn);
    relay.opts.max_buffer_bytes = relay.buffered_bytes;

    try std.testing.expectError(error.BufferBudgetExceeded, relay.flushBatch(&conn));
    try std.testing.expect(relay.buffered_bytes <= relay.opts.max_buffer_bytes);
    try std.testing.expectEqual(@as(usize, 1), conn.out.total_len);
}

test "admission reserves the timer snapshot before allocator exhaustion" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    var relay = testRelay(allocator, 1024 * 1024);
    relay.epoll_fd = try socket_utils.epollCreate();
    defer closeFd(relay.epoll_fd);
    defer relay.conns.deinit(allocator);
    defer relay.pending_close.deinit(allocator);
    defer relay.pending_free.deinit(allocator);
    defer relay.tick_scratch.deinit(allocator);
    const fd = try listen("127.0.0.1", 0);
    const conn = relay.createConn(fd, .http, net_helpers.ip4(.{ 127, 0, 0, 1 }, 0)) catch |err| {
        closeFd(fd);
        return err;
    };
    defer {
        if (relay.alive(fd)) relay.closeConn(conn, "test cleanup");
        relay.drainPendingCloses();
    }
    conn.deadline_ms = 42;
    failing.fail_index = failing.alloc_index;
    relay.tick(42);
    try std.testing.expect(!relay.alive(fd));
    try std.testing.expect(!failing.has_induced_failure);
}

test "idle retained buffers are reclaimed so throttled window grants resume" {
    const allocator = std.testing.allocator;
    const limit = 512 * 1024;
    var relay = testRelay(allocator, limit);
    defer relay.conns.deinit(allocator);
    defer relay.tick_scratch.deinit(allocator);
    defer relay.batch_fds.deinit(allocator);
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    defer conn.msg.deinit(allocator);
    defer conn.batch.deinit(allocator);
    var session = Session{ .conn = &conn, .user = "test", .client_addr = null, .needs_window_flush = true };
    defer session.streams.deinit(allocator);
    var stream = Stream{ .id = 7, .session = &session, .recv_window = frame.initial_stream_window - 1024, .pending_grant = 1024 };
    try session.streams.put(allocator, stream.id, &stream);
    conn.session = &session;
    try relay.conns.put(allocator, conn.fd, &conn);
    try relay.tick_scratch.ensureTotalCapacity(allocator, 1);
    try conn.msg.ensureTotalCapacityPrecise(allocator, 400 * 1024);
    relay.accountConn(&conn);
    relay.throttled = true;

    relay.tick(1);

    try std.testing.expect(!relay.throttled);
    try std.testing.expectEqual(@as(usize, 0), conn.msg.capacity);
    try std.testing.expectEqual(@as(u32, 0), stream.pending_grant);
    try std.testing.expectEqual(frame.initial_stream_window, stream.recv_window);
    try std.testing.expect(!session.needs_window_flush);
    try std.testing.expectEqual(@as(usize, 1), conn.batch_frames);
}

test "HELLO must be the only frame in its carrier message" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024 * 1024);
    defer relay.conns.deinit(allocator);
    defer relay.batch_fds.deinit(allocator);
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator }, .want_out = true };
    defer conn.out.deinit();
    defer conn.batch.deinit(allocator);
    var session = Session{ .conn = &conn, .user = "test", .client_addr = null };
    conn.session = &session;
    try relay.conns.put(allocator, conn.fd, &conn);
    try conn.out.appendCopy("x");
    var payload: [17]u8 = undefined;
    _ = try frame.serialize(payload[0..9], .hello, 0, &.{1});
    _ = try frame.serialize(payload[9..], .pong, 0, "");
    relay.handleCarrierMessage(&conn, &payload);
    try std.testing.expect(!session.welcomed);
    try std.testing.expect(conn.close_after_flush);
}

test "carrier activity does not extend the HELLO deadline" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024 * 1024);
    relay.opts.max_streams = 1;
    defer relay.conns.deinit(allocator);
    defer relay.pending_close.deinit(allocator);
    defer relay.pending_free.deinit(allocator);
    defer relay.tick_scratch.deinit(allocator);
    try relay.conns.ensureTotalCapacity(allocator, 1);
    try relay.pending_close.ensureTotalCapacity(allocator, 1);
    try relay.pending_free.ensureTotalCapacity(allocator, 1);
    try relay.tick_scratch.ensureTotalCapacity(allocator, 1);

    const conn = try allocator.create(Conn);
    const deadline = 100 + session_hello_timeout_ms;
    conn.* = .{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator }, .deadline_ms = deadline };
    relay.conns.putAssumeCapacity(conn.fd, conn);
    defer {
        if (relay.alive(-1)) relay.closeConn(conn, "test cleanup");
        relay.drainPendingCloses();
    }
    const session = try allocator.create(Session);
    session.* = .{ .conn = conn, .user = "test", .client_addr = null, .last_rx_ms = deadline - 1 };
    conn.session = session;
    relay.session_count = 1;
    relay.tick(deadline - 1);
    try std.testing.expect(relay.alive(-1));
    relay.tick(deadline);
    try std.testing.expect(!relay.alive(-1));
    try std.testing.expectEqual(@as(u32, 0), relay.session_count);
}

test "carrier validates the entire batch before applying its first frame" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024 * 1024);
    defer relay.conns.deinit(allocator);
    defer relay.batch_fds.deinit(allocator);
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator }, .want_out = true };
    defer conn.out.deinit();
    defer conn.batch.deinit(allocator);
    var session = Session{ .conn = &conn, .user = "test", .client_addr = null, .welcomed = true };
    var stream = Stream{ .id = 7, .session = &session };
    defer session.streams.deinit(allocator);
    try session.streams.put(allocator, stream.id, &stream);
    conn.session = &session;
    try relay.conns.put(allocator, conn.fd, &conn);
    try conn.out.appendCopy("x");
    var payload: [20]u8 = undefined;
    _ = try frame.serialize(payload[0..11], .data, stream.id, "abc");
    _ = try frame.serialize(payload[11..], .ping, 0, &.{1});
    relay.handleCarrierMessage(&conn, &payload);
    try std.testing.expectEqual(frame.initial_stream_window, stream.recv_window);
    try std.testing.expect(conn.close_after_flush);
}

test "late frames stay valid after another close evicts their tombstone within the same batch" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024 * 1024);
    defer relay.conns.deinit(allocator);
    defer relay.batch_fds.deinit(allocator);
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator }, .want_out = true };
    defer conn.out.deinit();
    defer conn.batch.deinit(allocator);
    var ids = [_]u32{ 7, 6 };
    var session = Session{ .conn = &conn, .user = "test", .client_addr = null, .welcomed = true, .closed_ids = &ids };
    defer session.streams.deinit(allocator);
    conn.session = &session;
    try relay.conns.put(allocator, conn.fd, &conn);
    try conn.out.appendCopy("queued output");
    var neighbor = Stream{ .id = 8, .session = &session };
    try session.streams.put(allocator, neighbor.id, &neighbor);

    var rejected: [frame.header_size]u8 = undefined;
    frame.writeHeader(&rejected, .open, 7, 0);
    try std.testing.expectError(error.Protocol, relay.validateCarrierMessage(&session, &rejected));

    const closing_id = 9;
    const closing = try allocator.create(Stream);
    var closing_owned = true;
    defer if (closing_owned) allocator.destroy(closing);
    closing.* = .{ .id = closing_id, .session = &session };
    try session.streams.put(allocator, closing_id, closing);
    var message: [4 * frame.header_size + 8]u8 = undefined;
    const late_window = frame.windowPayload(1);
    const frames = [_]frame.Frame{
        .{ .type = .close, .stream_id = closing_id, .payload = "" },
        .{ .type = .data, .stream_id = 7, .payload = "late" },
        .{ .type = .window, .stream_id = 7, .payload = &late_window },
        .{ .type = .close, .stream_id = 7, .payload = "" },
    };
    var used: usize = 0;
    for (frames) |item| used += (try frame.serialize(message[used..], item.type, item.stream_id, item.payload)).len;
    relay.handleCarrierMessage(&conn, message[0..used]);
    closing_owned = session.streams.contains(closing_id);
    try std.testing.expect(!closing_owned);
    try std.testing.expect(!session.recentlyClosed(7));
    try std.testing.expect(!conn.close_after_flush);
    try std.testing.expectEqual(@as(?*Stream, &neighbor), session.streams.get(8));
    frame.writeHeader(&rejected, .close, 7, 0);
    try std.testing.expectError(error.Protocol, relay.validateCarrierMessage(&session, &rejected));
}

test "active-only carrier batches skip closed history without skipping transitions" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024);
    var session = Session{ .conn = undefined, .user = "test", .client_addr = null, .welcomed = true };
    defer session.streams.deinit(allocator);
    var stream = Stream{ .id = 7, .session = &session };
    try session.streams.put(allocator, stream.id, &stream);
    var message: [3 * frame.header_size + 5]u8 = undefined;
    _ = try frame.serialize(message[0..9], .data, stream.id, "x");
    _ = try frame.serialize(message[9..21], .window, stream.id, &frame.windowPayload(1));
    _ = try frame.serialize(message[21..], .close, stream.id, "");
    validation_comparisons_for_test = 0;
    try relay.validateCarrierMessage(&session, &message);
    const without_history = validation_comparisons_for_test;
    var ids: [closed_history]u32 = undefined;
    for (&ids, 0..) |*id, i| id.* = @intCast(i + 100);
    session.closed_ids = &ids;
    validation_comparisons_for_test = 0;
    try relay.validateCarrierMessage(&session, &message);
    try std.testing.expectEqual(without_history, validation_comparisons_for_test);
    try std.testing.expectEqual(frame.initial_stream_window, stream.recv_window);
    var close_then_open: [2 * frame.header_size]u8 = undefined;
    _ = try frame.serialize(close_then_open[0..frame.header_size], .close, stream.id, "");
    _ = try frame.serialize(close_then_open[frame.header_size..], .open, stream.id, "");
    try std.testing.expectError(error.Protocol, relay.validateCarrierMessage(&session, &close_then_open));
    _ = try frame.serialize(message[0..frame.header_size], .close, ids[0], "");
    validation_comparisons_for_test = 0;
    try relay.validateCarrierMessage(&session, message[0..frame.header_size]);
    try std.testing.expect(validation_comparisons_for_test > without_history);
    _ = try frame.serialize(message[0..frame.header_size], .close, 99, "");
    try std.testing.expectError(error.Protocol, relay.validateCarrierMessage(&session, message[0..frame.header_size]));
}

test "validation work stays bounded for IDs colliding in the old table" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var relay = testRelay(failing.allocator(), 1024);
    var ids: [closed_history]u32 = undefined;
    for (&ids, 0..) |*id, i| id.* = @intCast((i % 1024) * 16384 + i / 1024 + 1);
    var session = Session{ .conn = undefined, .user = "test", .client_addr = null, .welcomed = true, .closed_ids = &ids };
    var message: [frame.max_batch_frames * frame.header_size]u8 = undefined;
    frame.writeHeader(message[0..frame.header_size], .pong, 0, 0);
    validation_comparisons_for_test = 0;
    try relay.validateCarrierMessage(&session, message[0..frame.header_size]);
    try std.testing.expectEqual(@as(usize, 0), validation_comparisons_for_test);

    frame.writeHeader(message[0..frame.header_size], .close, ids[0], 0);
    validation_comparisons_for_test = 0;
    try relay.validateCarrierMessage(&session, message[0..frame.header_size]);
    try std.testing.expect(validation_comparisons_for_test <= closed_history + 2);

    for (ids, 0..) |id, i| frame.writeHeader(message[i * frame.header_size ..][0..frame.header_size], .close, id, 0);
    validation_comparisons_for_test = 0;
    try relay.validateCarrierMessage(&session, &message);
    try std.testing.expect(validation_comparisons_for_test < 8 * frame.max_batch_frames * 13);
    try std.testing.expect(!failing.has_induced_failure);
    // No preflight mutation, including when a later frame invalidates a batch.
    frame.writeHeader(message[frame.header_size..][0..frame.header_size], .open, ids[0], 0);
    try std.testing.expectError(error.Protocol, relay.validateCarrierMessage(&session, message[0 .. 2 * frame.header_size]));
    try std.testing.expect(session.recentlyClosed(ids[0]));
    try std.testing.expectEqual(@as(usize, 0), session.streams.count());
}

test "client relay frame shapes are strict for every type and scope" {
    const good_window = frame.windowPayload(1);
    try Relay.validateClientFrameShape(true, .{ .type = .pong, .stream_id = 0, .payload = "ok" });
    try Relay.validateClientFrameShape(true, .{ .type = .open, .stream_id = 1, .payload = "" });
    try Relay.validateClientFrameShape(true, .{ .type = .data, .stream_id = 1, .payload = "x" });
    try Relay.validateClientFrameShape(true, .{ .type = .window, .stream_id = 1, .payload = &good_window });
    try Relay.validateClientFrameShape(true, .{ .type = .close, .stream_id = 1, .payload = "" });

    const too_long_pong: [frame.max_ping_payload + 1]u8 = @splat(0);
    const bad = [_]frame.Frame{
        .{ .type = .ping, .stream_id = 0, .payload = "" },
        .{ .type = .bye, .stream_id = 0, .payload = "" },
        .{ .type = .pong, .stream_id = 0, .payload = &too_long_pong },
        .{ .type = .hello, .stream_id = 0, .payload = &.{1} },
        .{ .type = .open, .stream_id = 1, .payload = "x" },
        .{ .type = .data, .stream_id = 1, .payload = "" },
        .{ .type = .window, .stream_id = 1, .payload = &.{ 0, 0, 0, 0 } },
        .{ .type = .close, .stream_id = 1, .payload = "x" },
        .{ .type = .pong, .stream_id = 1, .payload = "" },
        .{ .type = .open, .stream_id = 0, .payload = "" },
    };
    for (bad) |value| try std.testing.expectError(error.Protocol, Relay.validateClientFrameShape(true, value));
}

test "carrier rejects more than the maximum inbound frame count" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024 * 1024);
    defer relay.conns.deinit(allocator);
    defer relay.batch_fds.deinit(allocator);
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator }, .want_out = true };
    defer conn.out.deinit();
    defer conn.batch.deinit(allocator);
    var session = Session{ .conn = &conn, .user = "test", .client_addr = null, .welcomed = true };
    conn.session = &session;
    try relay.conns.put(allocator, conn.fd, &conn);
    try conn.out.appendCopy("x");
    const count = frame.max_batch_frames + 1;
    var payload: [count * frame.header_size]u8 = undefined;
    for (0..count) |i| frame.writeHeader(payload[i * frame.header_size ..][0..frame.header_size], .pong, 0, 0);
    relay.handleCarrierMessage(&conn, &payload);
    try std.testing.expect(conn.close_after_flush);
}

test "relay groups full DATA frames and flushes the residual batch in the same event pass" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 4 * 1024 * 1024);
    defer relay.conns.deinit(allocator);
    defer relay.batch_fds.deinit(allocator);
    // Connecting queues output without socket syscalls. Pre-set the unchanged
    // carrier interests so the test needs neither a real fd nor epoll registration.
    var conn = Conn{
        .fd = -1,
        .kind = .websocket,
        .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0),
        .out = .{ .allocator = allocator },
        .connecting = true,
        .want_in = true,
        .want_out = true,
    };
    defer conn.batch.deinit(allocator);
    defer conn.out.deinit();
    try relay.conns.put(allocator, conn.fd, &conn);
    var session = Session{ .conn = &conn, .user = "test", .client_addr = null };
    try relay.sendFrame(&session, .welcome, 0, "");
    const welcome_bytes = conn.out.total_len;
    var data: [data_frame_size]u8 = undefined;
    for (0..3) |i| {
        @memset(&data, @as(u8, @intCast(0x31 + i)));
        try relay.sendFrame(&session, .data, @intCast(7 + i), &data);
    }
    const grant = frame.windowPayload(4096);
    try relay.sendFrame(&session, .window, 7, &grant);
    try relay.sendFrame(&session, .close, 7, "");
    try std.testing.expectEqual(welcome_bytes, conn.out.total_len);
    try std.testing.expectEqual(@as(usize, 5), conn.batch_frames);
    const first_batch_bytes = conn.batch.items.len;
    try std.testing.expect(first_batch_bytes <= page.native_batch_bytes);
    @memset(&data, 0x34);
    try relay.sendFrame(&session, .data, 10, &data);
    @memset(&data, 0xaa); // Queued/batched bytes must own their input.
    try std.testing.expectEqual(@as(usize, 1), conn.batch_frames);
    try std.testing.expect(conn.out.total_len > welcome_bytes);
    relay.flushBatches();
    try std.testing.expectEqual(@as(usize, 0), conn.batch.items.len);
    try std.testing.expectEqual(@as(usize, 0), relay.batch_fds.items.len);
    try std.testing.expect(!conn.batch_pending);
    try relay.sendFrame(&session, .bye, 0, "");

    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(allocator);
    while (!conn.out.isEmpty()) {
        var iovecs: [16]posix.iovec_const = undefined;
        const count = conn.out.prepareIovecs(&iovecs);
        try std.testing.expect(count > 0);
        var consumed: usize = 0;
        for (iovecs[0..count]) |iov| {
            try wire.appendSlice(allocator, iov.base[0..iov.len]);
            consumed += iov.len;
        }
        try conn.out.consume(consumed);
    }
    const kinds = [_]frame.FrameType{ .welcome, .data, .data, .data, .window, .close, .data, .bye };
    const ids = [_]u32{ 0, 7, 8, 9, 7, 7, 10, 0 };
    var offset: usize = 0;
    var frame_index: usize = 0;
    var data_index: u8 = 0;
    for ([_]usize{ frame.header_size, first_batch_bytes, frame.header_size + data_frame_size, frame.header_size }) |payload_len| {
        const header_len: usize = if (payload_len <= 125) 2 else 10;
        try std.testing.expect(offset + header_len + payload_len <= wire.items.len);
        const message = wire.items[offset..][0 .. header_len + payload_len];
        try std.testing.expectEqual(@as(u8, 0x82), message[0]);
        try std.testing.expectEqual(@as(u8, if (header_len == 2) @intCast(payload_len) else 127), message[1]);
        if (header_len == 10) try std.testing.expectEqual(@as(u64, payload_len), std.mem.readInt(u64, message[2..10], .big));
        try std.testing.expect(payload_len <= page.native_batch_bytes);
        var frames = frame.Iterator.init(message[header_len..]);
        while (try frames.next()) |item| {
            try std.testing.expect(frame_index < kinds.len);
            try std.testing.expectEqual(kinds[frame_index], item.type);
            try std.testing.expectEqual(ids[frame_index], item.stream_id);
            if (item.type == .data) {
                try std.testing.expectEqual(data_frame_size, item.payload.len);
                try std.testing.expect(std.mem.allEqual(u8, item.payload, 0x31 + data_index));
                data_index += 1;
            } else if (item.type == .window) {
                try std.testing.expectEqualSlices(u8, &grant, item.payload);
            } else try std.testing.expectEqual(@as(usize, 0), item.payload.len);
            frame_index += 1;
        }
        offset += message.len;
    }
    try std.testing.expectEqual(wire.items.len, offset);
    try std.testing.expectEqual(kinds.len, frame_index);
}

test "production emitter batches exact DATA and WINDOW bytes and refuses condemned carriers" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024);
    defer relay.batch_fds.deinit(allocator);
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    defer conn.batch.deinit(allocator);
    var session = Session{ .conn = &conn, .user = "test", .client_addr = null };
    try relay.sendFrame(&session, .data, 7, "abc");
    const grant = frame.windowPayload(4096);
    try relay.sendFrame(&session, .window, 7, &grant);
    try std.testing.expectEqualSlices(u8, &.{ 2, 0, 0, 7, 0, 0, 0, 3, 'a', 'b', 'c', 4, 0, 0, 7, 0, 0, 0, 4, 0, 0, 16, 0 }, conn.batch.items);
    try std.testing.expectEqual(@as(usize, 2), conn.batch_frames);
    try std.testing.expectEqual(@as(usize, 1), relay.batch_fds.items.len);
    try std.testing.expect(conn.batch.capacity > conn.batch.items.len);
    try std.testing.expectEqual(conn.batch.capacity, conn.accounted_bytes);
    try std.testing.expectEqual(conn.accounted_bytes, relay.buffered_bytes);
    conn.close_after_flush = true;
    try std.testing.expectError(error.CarrierClosed, relay.sendFrame(&session, .data, 7, "ignored"));
    try std.testing.expectEqual(@as(usize, 2), conn.batch_frames);
    conn.batch.clearRetainingCapacity();
    relay.accountConn(&conn);
    try std.testing.expectEqual(conn.batch.capacity, relay.buffered_bytes);
    relay.reclaimIdleBuffers(&conn, true);
    try std.testing.expectEqual(@as(usize, 0), conn.batch.capacity);
    try std.testing.expectEqual(@as(usize, 0), relay.buffered_bytes);
}

test "backend credit excludes PROXY header debt and grants only drained client bytes" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024);
    var carrier = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    var session = Session{ .conn = &carrier, .user = "test", .client_addr = null };
    var stream = Stream{ .id = 1, .session = &session, .recv_window = frame.initial_stream_window - 100, .grant_debt = 4 };
    var backend = Conn{ .fd = -1, .kind = .backend, .peer = carrier.peer, .stream = &stream, .out = .{ .allocator = allocator } };
    defer backend.out.deinit();
    try backend.out.appendCopy("0123456789");
    relay.creditDrainWith(&backend, 14);
    try std.testing.expectEqual(@as(usize, 0), stream.grant_debt);
    try std.testing.expectEqual(@as(u32, 0), stream.pending_grant);
    relay.creditDrainWith(&backend, 110);
    try std.testing.expectEqual(frame.initial_stream_window - 100, stream.recv_window);
    try std.testing.expectEqual(@as(u32, 100), stream.pending_grant);
    try std.testing.expect(session.needs_window_flush);
    relay.creditDrainWith(&backend, 10); // no new bytes drained
    try std.testing.expectEqual(@as(u32, 100), stream.pending_grant);
}

test "unannounced WINDOW grants neither authorize DATA nor accumulate past the window" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024 * 1024);
    defer relay.batch_fds.deinit(allocator);
    var carrier = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    defer carrier.batch.deinit(allocator);
    var session = Session{ .conn = &carrier, .user = "test", .client_addr = null, .welcomed = true };
    defer session.streams.deinit(allocator);
    var stream = Stream{ .id = 7, .session = &session, .recv_window = 1 };
    try session.streams.put(allocator, stream.id, &stream);
    relay.throttled = true;
    for (0..2048) |_| relay.grantWindow(&stream, frame.initial_stream_window);
    try std.testing.expectEqual(@as(u32, 1), stream.recv_window);
    try std.testing.expectEqual(frame.initial_stream_window - 1, stream.pending_grant);
    try std.testing.expect(session.needs_window_flush);
    var message: [frame.header_size + 2]u8 = undefined;
    _ = try frame.serialize(&message, .data, stream.id, "ab");
    try std.testing.expectError(error.Protocol, relay.validateCarrierMessage(&session, &message));
    relay.throttled = false;
    relay.flushWindow(&stream);
    try std.testing.expectEqual(frame.initial_stream_window, stream.recv_window);
    try std.testing.expectEqual(@as(u32, 0), stream.pending_grant);
    var frames = frame.Iterator.init(carrier.batch.items);
    const grant = (try frames.next()).?;
    try std.testing.expectEqual(frame.FrameType.window, grant.type);
    try std.testing.expectEqual(frame.initial_stream_window - 1, frame.readWindow(grant.payload).?);
    try std.testing.expect((try frames.next()) == null);
    try relay.validateCarrierMessage(&session, &message);
}

test "metrics accepts direct loopback requests and rejects public or forwarded requests" {
    const request = try http.parse("GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:8081\r\n\r\n");
    try std.testing.expect(metricsRequestAllowed(net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), &request));
    try std.testing.expect(!metricsRequestAllowed(net_helpers.ip4(.{ 203, 0, 113, 7 }, 0), &request));
    const forwarded = try http.parse("GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n");
    try std.testing.expect(!metricsRequestAllowed(net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), &forwarded));
    var relay = testRelay(std.testing.allocator, 1024);
    relay.session_count = 3;
    relay.streams_refused = 7;
    var buffer: [2048]u8 = undefined;
    const metrics = try relay.renderMetrics(&buffer);
    try std.testing.expect(std.mem.find(u8, metrics, "mtproto_web_sessions 3\n") != null);
    try std.testing.expect(std.mem.find(u8, metrics, "mtproto_web_streams_refused_total 7\n") != null);
}

test "missing, empty or repeated HTTP/1.1 Host is rejected before routing" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024 * 1024);
    for ([_][]const u8{
        "GET /metrics HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: \r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\nhOSt: b\r\n\r\n",
    }) |raw| {
        var conn = Conn{ .fd = -1, .kind = .http, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator }, .connecting = true };
        defer conn.out.deinit();
        const request = try http.parse(raw);
        relay.serve(&conn, &request);
        try expectQueuedBodylessStatus(&conn, "400 Bad Request");
        try std.testing.expect(conn.close_after_flush);
    }
}

test "no public directory keeps unsupported methods on the bodyless 404 default" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024 * 1024);
    relay.opts.public_dir = null;
    const requests = [_][]const u8{
        "POST / HTTP/1.1\r\nHost: relay.example.com\r\nContent-Length: 0\r\n\r\n",
        "OPTIONS / HTTP/1.1\r\nHost: relay.example.com\r\n\r\n",
        "PUT /asset.css HTTP/1.1\r\nHost: relay.example.com\r\nContent-Length: 0\r\n\r\n",
    };
    for (requests) |raw| {
        const request = try http.parse(raw);
        var conn = Conn{
            .fd = -1,
            .kind = .http,
            .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0),
            .out = .{ .allocator = allocator },
            .connecting = true,
        };
        defer {
            relay.buffered_bytes -= conn.accounted_bytes;
            conn.out.deinit();
        }
        relay.servePublic(&conn, &request);
        try expectQueuedBodylessStatus(&conn, "404 Not Found");
    }

    relay.opts.public_dir = "/configured";
    const request = try http.parse("POST / HTTP/1.1\r\nHost: relay.example.com\r\nContent-Length: 0\r\n\r\n");
    var conn = Conn{
        .fd = -1,
        .kind = .http,
        .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0),
        .out = .{ .allocator = allocator },
        .connecting = true,
    };
    defer {
        relay.buffered_bytes -= conn.accounted_bytes;
        conn.out.deinit();
    }
    relay.servePublic(&conn, &request);
    try expectQueuedBodylessStatus(&conn, "405 Method Not Allowed");
    var parts: [1]posix.iovec_const = undefined;
    try std.testing.expectEqual(@as(usize, 1), conn.out.prepareIovecs(&parts));
    try std.testing.expect(std.mem.find(u8, parts[0].base[0..parts[0].len], "\r\nAllow: GET, HEAD\r\n") != null);
}

test "public If-None-Match compares weakly across lists and repeated lines" {
    const exact = try http.parse("GET /asset.css HTTP/1.1\r\nHost: relay.example.com\r\nIf-None-Match: \"abc\"\r\n\r\n");
    const wildcard = try http.parse("GET /asset.css HTTP/1.1\r\nHost: relay.example.com\r\nIf-None-Match: *\r\n\r\n");
    const weak = try http.parse("GET /asset.css HTTP/1.1\r\nHost: relay.example.com\r\nIf-None-Match: W/\"abc\"\r\n\r\n");
    const different = try http.parse("GET /asset.css HTTP/1.1\r\nHost: relay.example.com\r\nIf-None-Match: \"def\"\r\n\r\n");
    try std.testing.expect(publicNotModified(&exact, "\"abc\""));
    try std.testing.expect(publicNotModified(&wildcard, "\"abc\""));
    try std.testing.expect(publicNotModified(&weak, "\"abc\""));
    const list = try http.parse("HEAD / HTTP/1.1\r\nHost: h\r\nIf-None-Match: \"old\"\r\nIf-None-Match: \"x,y\", W/\"abc\"\r\n\r\n");
    try std.testing.expect(publicNotModified(&list, "\"abc\""));
    try std.testing.expect(publicNotModified(&list, "\"x,y\""));
    try std.testing.expect(!publicNotModified(&list, "\"ABC\""));
    const invalid = try http.parse("GET / HTTP/1.1\r\nHost: h\r\nIf-None-Match: \"abc\"extra\r\n\r\n");
    try std.testing.expect(!publicNotModified(&invalid, "\"abc\""));
    try std.testing.expect(!publicNotModified(&different, "\"abc\""));
}

test "a queued websocket CLOSE stops the rest of the same read batch" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 8192);
    defer relay.conns.deinit(allocator);
    var conn = Conn{ .fd = -1, .kind = .websocket, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator } };
    conn.want_out = true; // epoll interest is already correct; no OS call in this unit test
    defer conn.in.deinit(allocator);
    defer conn.out.deinit();
    try relay.conns.put(allocator, conn.fd, &conn);
    try conn.out.appendCopy("x"); // prevent an inline write on the fake fd
    const close = [_]u8{ 0x88, 0x80, 1, 2, 3, 4 };
    try conn.in.appendSlice(allocator, &close);
    try conn.in.appendSlice(allocator, &close);
    relay.accountConn(&conn);
    relay.processWsBuffer(&conn);
    try std.testing.expect(conn.close_after_flush);
    try std.testing.expectEqual(@as(usize, 5), conn.out.total_len);
    try std.testing.expectEqualSlices(u8, &close, conn.in.items);
}

fn dropFront(list: *std.ArrayList(u8), n: usize) void {
    if (n == 0) return;
    if (builtin.is_test) compactions_for_test += 1;
    std.debug.assert(n <= list.items.len);
    const rest = list.items.len - n;
    if (rest > 0) @memmove(list.items[0..rest], list.items[n..]);
    list.shrinkRetainingCapacity(rest);
}

fn listen(host: []const u8, port: u16) !posix.fd_t {
    const addr = Address.parse(host, port) catch |err| {
        log.err("[web].host must be an IP literal, got '{s}': {any}", .{ host, err });
        return err;
    };
    const server = net_helpers.listen(addr, 128, false) catch |err| {
        log.err("Cannot bind WEB relay to {s}:{d}: {any}; check [web].host/port and other listeners", .{ host, port, err });
        return err;
    };
    return server.socket.handle;
}

fn addressToSockaddr(addr: Address, storage: *posix.sockaddr.storage) posix.socklen_t {
    switch (addr) {
        .ip4 => |v4| {
            const sa: *posix.sockaddr.in = @ptrCast(@alignCast(storage));
            sa.* = .{
                .family = posix.AF.INET,
                .port = std.mem.nativeToBig(u16, v4.port),
                .addr = std.mem.readInt(u32, &v4.bytes, std.lang.Endian.native),
                .zero = @as([8]u8, @splat(0)),
            };
            return @sizeOf(posix.sockaddr.in);
        },
        .ip6 => |v6| {
            const sa: *posix.sockaddr.in6 = @ptrCast(@alignCast(storage));
            sa.* = .{
                .family = posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, v6.port),
                .flowinfo = v6.flow,
                .addr = v6.bytes,
                .scope_id = v6.interface.index,
            };
            return @sizeOf(posix.sockaddr.in6);
        },
    }
}

// ── tests ─────────────────────────────────────────────────────────────────────

test "WEB listener starts nonblocking and an empty accept queue yields" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    const listener = try net_helpers.listen(net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), 8, false);
    const fd = listener.socket.handle;
    defer closeFd(fd);
    const flags = linux.fcntl(fd, posix.F.GETFL, 0);
    try std.testing.expect(linux.errno(flags) == .SUCCESS);
    try std.testing.expect(flags & (@as(usize, 1) << @bitOffsetOf(posix.O, "NONBLOCK")) != 0);
    try std.testing.expect(try socket_utils.acceptClient(fd) == null);
}

test "backend retry freezes candidates and preserves queued bytes while retiring stale fd" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const listener = try net_helpers.listen(net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), 8, false);
    defer closeFd(listener.socket.handle);
    const target = try socket_utils.localSocketAddress(listener.socket.handle);
    var relay = Relay{
        .allocator = allocator,
        .io = std.testing.io,
        .opts = undefined,
        .caps = undefined,
        .bridge_path = undefined,
        .websocket_path = undefined,
        .epoll_fd = try socket_utils.epollCreate(),
        .listen_fd = -1,
        .signal_fd = -1,
    };
    // A queued byte owns a complete minimum-page block plus queue indices.
    relay.opts.max_buffer_bytes = 2 * message_queue.block_allocation_bytes;
    defer closeFd(relay.epoll_fd);
    defer relay.conns.deinit(allocator);
    defer relay.pending_close.deinit(allocator);
    defer relay.pending_free.deinit(allocator);
    defer relay.tick_scratch.deinit(allocator);
    defer relay.drainPendingCloses();
    const first = try Relay.dialBackend(target);
    const conn = try relay.createConn(first, .backend, target);
    defer {
        closeFd(conn.fd);
        relay.destroyConn(conn);
    }
    conn.connecting = true;
    conn.backend_candidates = net_helpers.AddressCandidates.init(&.{ target, target, target, target });
    conn.backend_next = 1;
    try std.testing.expect(!try relay.writePair(conn, "PROXY", "payload"));
    try std.testing.expectEqual(@as(usize, 12), conn.out.total_len);
    relay.dispatch(conn, linux.EPOLL.ERR);
    try std.testing.expect(!relay.alive(first));
    try std.testing.expect(relay.alive(conn.fd));
    try std.testing.expectEqual(@as(usize, 1), relay.pending_close.items.len);
    try std.testing.expectEqual(@as(usize, 12), conn.out.total_len);
    try std.testing.expectEqual(@as(u64, 0), relay.bytes_out);
    const second = conn.fd;
    relay.tick(conn.deadline_ms);
    try std.testing.expect(!relay.alive(second));
    try std.testing.expect(relay.alive(conn.fd));
    try std.testing.expectEqual(@as(usize, 2), relay.pending_close.items.len);
    try std.testing.expectEqual(@as(usize, 12), conn.out.total_len);
    const third = conn.fd;
    relay.dispatch(conn, linux.EPOLL.RDHUP);
    try std.testing.expect(!relay.alive(third));
    try std.testing.expect(relay.alive(conn.fd));
    try std.testing.expectEqual(@as(usize, 3), relay.pending_close.items.len);
    try std.testing.expectEqual(@as(usize, 12), conn.out.total_len);
    // A stale event has no mapped connection, and exhausted candidates cannot loop.
    try std.testing.expect(!relay.retryBackend(conn));
    var empty_next: usize = 0;
    try std.testing.expectError(error.BackendAddressesExhausted, Relay.dialCandidate(.{}, &empty_next));
}

fn parseBackendHeader(header: []const u8) !@import("../proxy/web_support.zig").ParseResult {
    const backend = @import("../proxy/web_support.zig");
    for (0..header.len) |end| try std.testing.expect(backend.parseProxyV2(header[0..end]) == .incomplete);
    return backend.parseProxyV2(header);
}

test "queued PROXY destination follows the stream peer after DNS refresh" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024 * 1024);
    relay.opts.backend = net_helpers.ip4(.{ 192, 0, 2, 1 }, 443);
    const peer = net_helpers.ip4(.{ 192, 0, 2, 2 }, 443);
    var conn = Conn{ .fd = -1, .kind = .backend, .peer = peer, .connecting = true, .out = .{ .allocator = allocator } };
    defer conn.out.deinit();
    var carrier = Conn{ .fd = -1, .kind = .websocket, .peer = peer, .out = .{ .allocator = allocator } };
    var session = Session{ .conn = &carrier, .user = "test", .client_addr = net_helpers.ip4(.{ 203, 0, 113, 7 }, 1234) };
    var stream = Stream{ .id = 1, .session = &session, .conn = &conn };
    relay.sendProxyHeader(&stream, &session);
    var parts: [1]posix.iovec_const = undefined;
    try std.testing.expectEqual(@as(usize, 1), conn.out.prepareIovecs(&parts));
    const header = parts[0].base[0..parts[0].len];
    try std.testing.expectEqual(@as(usize, 28), header.len);
    try std.testing.expectEqualSlices(u8, &peer.ip4.bytes, header[20..24]);
    try std.testing.expectEqual(header.len, stream.grant_debt);
}

test "proxy v2 header round-trips through the proxy's own parser" {
    var buf: [64]u8 = undefined;
    const client = net_helpers.ip4(.{ 203, 0, 113, 7 }, 51234);
    const backend = net_helpers.ip4(.{ 127, 0, 0, 1 }, 443);
    const header = proxy_protocol.buildV2(&buf, client, backend);
    try std.testing.expectEqual(@as(usize, 28), header.len);

    switch (try parseBackendHeader(header)) {
        .ok => |res| {
            try std.testing.expectEqual(@as(usize, 28), res.consumed);
            const src = res.src.?;
            try std.testing.expectEqualSlices(u8, &[_]u8{ 203, 0, 113, 7 }, &src.ip4.bytes);
            try std.testing.expectEqual(@as(u16, 51234), src.ip4.port);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "an ipv4-mapped client is reported as ipv4" {
    var buf: [64]u8 = undefined;
    var mapped: [16]u8 = @splat(0);
    mapped[10] = 0xff;
    mapped[11] = 0xff;
    mapped[12] = 198;
    mapped[13] = 51;
    mapped[14] = 100;
    mapped[15] = 9;
    const client = net_helpers.ip6(mapped, 4242, 0, 0);
    const header = proxy_protocol.buildV2(&buf, client, net_helpers.ip4(.{ 127, 0, 0, 1 }, 443));
    try std.testing.expectEqual(@as(u8, 0x11), header[13]);
    switch (try parseBackendHeader(header)) {
        .ok => |res| try std.testing.expectEqualSlices(u8, &[_]u8{ 198, 51, 100, 9 }, &res.src.?.ip4.bytes),
        else => return error.TestUnexpectedResult,
    }
}

test "an ipv6 client survives an ipv4 backend" {
    var buf: [64]u8 = undefined;
    var v6: [16]u8 = @splat(0);
    v6[0] = 0x20;
    v6[1] = 0x01;
    v6[15] = 0x01;
    const header = proxy_protocol.buildV2(&buf, net_helpers.ip6(v6, 1234, 0, 0), net_helpers.ip4(.{ 127, 0, 0, 1 }, 443));
    try std.testing.expectEqual(@as(usize, 52), header.len);
    try std.testing.expectEqual(@as(u8, 0x21), header[13]);
    switch (try parseBackendHeader(header)) {
        .ok => |res| try std.testing.expectEqualSlices(u8, &v6, &res.src.?.ip6.bytes),
        else => return error.TestUnexpectedResult,
    }
}

test "an unknown client becomes a LOCAL header the proxy tolerates" {
    var buf: [64]u8 = undefined;
    const header = proxy_protocol.buildV2(&buf, null, net_helpers.ip4(.{ 127, 0, 0, 1 }, 443));
    try std.testing.expectEqual(@as(usize, 16), header.len);
    switch (try parseBackendHeader(header)) {
        .ok => |res| try std.testing.expectEqual(@as(?Address, null), res.src),
        else => return error.TestUnexpectedResult,
    }
}

test "HTTP pipeline compacts once and keeps an incomplete head and close suffix" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024 * 1024);
    defer relay.conns.deinit(allocator);
    // Queue responses without socket I/O; matching interests avoid epoll changes.
    var conn = Conn{ .fd = 7, .kind = .http, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator }, .connecting = true, .want_in = true, .want_out = true };
    defer conn.in.deinit(allocator);
    defer conn.out.deinit();
    try relay.conns.put(allocator, conn.fd, &conn);
    const request = "HEAD /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    const partial = "HEAD /metrics HTTP/1.1\r\nHost: ";
    for (0..128) |_| try relay.appendInput(&conn, request, false);
    try relay.appendInput(&conn, partial, false);
    compactions_for_test = 0;
    relay.processHttpBuffer(&conn);
    try std.testing.expectEqualStrings(partial, conn.in.items);
    try std.testing.expectEqual(@as(usize, 1), compactions_for_test);
    const response = try allocator.alloc(u8, conn.out.total_len);
    defer allocator.free(response);
    var iovecs: [64]posix.iovec_const = undefined;
    const count = conn.out.prepareIovecs(&iovecs);
    var written: usize = 0;
    for (iovecs[0..count]) |iov| {
        @memcpy(response[written .. written + iov.len], iov.base[0..iov.len]);
        written += iov.len;
    }
    try std.testing.expectEqual(response.len, written);
    try std.testing.expectEqual(@as(usize, 128), std.mem.count(u8, response, "HTTP/1.1 200 OK"));
    try relay.appendInput(&conn, "127.0.0.1\r\n\r\n", false);
    relay.processHttpBuffer(&conn);
    try std.testing.expectEqual(@as(usize, 0), conn.in.items.len);
    conn.want_in = false;
    try relay.appendInput(&conn, "HEAD /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n" ++ request, false);
    compactions_for_test = 0;
    relay.processHttpBuffer(&conn);
    try std.testing.expect(conn.close_after_flush);
    try std.testing.expectEqualStrings(request, conn.in.items);
    try std.testing.expectEqual(@as(usize, 1), compactions_for_test);
}

test "HTTP resumes a buffered request after a large response drains below its watermark" {
    if (builtin.target.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var fds: [2]posix.fd_t = undefined;
    const rc = linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0, &fds);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    defer closeFd(fds[1]);
    var conn_owned = false;
    defer if (!conn_owned) closeFd(fds[0]);
    var relay = testRelay(allocator, 1024 * 1024);
    relay.epoll_fd = try socket_utils.epollCreate();
    defer closeFd(relay.epoll_fd);
    defer relay.conns.deinit(allocator);
    defer relay.pending_close.deinit(allocator);
    defer relay.pending_free.deinit(allocator);
    defer relay.tick_scratch.deinit(allocator);
    const conn = try relay.createConn(fds[0], .http, net_helpers.ip4(.{ 127, 0, 0, 1 }, 0));
    conn_owned = true;
    relay.http_count = 1;
    defer {
        if (relay.alive(fds[0])) relay.closeConn(conn, "test cleanup");
        relay.drainPendingCloses();
    }

    const body = try allocator.alloc(u8, http_high_water + 1);
    defer allocator.free(body);
    @memset(body, 'a');
    var blocked: queue_io.IoBudget = .{ .bytes_remaining = 0 };
    relay.io_budget = &blocked;
    relay.respondPage(conn, "200 OK", "", body, true, false);
    relay.io_budget = null;
    try std.testing.expect(relay.alive(fds[0]));
    const queued = conn.out.total_len;
    try std.testing.expect(queued > http_high_water);
    try std.testing.expect(!conn.want_in and conn.want_out);

    const request = "HEAD /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    try relay.appendInput(conn, request, false);
    relay.processHttpBuffer(conn);
    try std.testing.expect(relay.alive(fds[0]));
    try std.testing.expectEqualStrings(request, conn.in.items);
    try std.testing.expectEqual(queued, conn.out.total_len);

    var flush_budget: queue_io.IoBudget = .{ .bytes_remaining = 1024 };
    relay.dispatchWithBudget(conn, linux.EPOLL.OUT, &flush_budget);
    try std.testing.expect(relay.alive(fds[0]));
    try std.testing.expect(conn.in.items.len == 0 and conn.want_in);
    try std.testing.expectEqual(@as(u64, 1024), relay.bytes_out);
    try std.testing.expect(conn.out.total_len > queued - 1024);
}

test "HTTP upgrade passes pipelined WebSocket bytes on without another read" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024 * 1024);
    relay.opts.domain = "relay.example.com";
    relay.opts.max_sessions = 2;
    relay.opts.max_streams = 4;
    relay.opts.check_origin = true;
    relay.opts.trust_forwarded_for = false;
    relay.websocket_path = try allocator.dupe(u8, "/api/v1/socket");
    defer allocator.free(relay.websocket_path);
    defer relay.conns.deinit(allocator);
    defer relay.carrier_tokens.deinit(allocator);
    const token = try relay.carrier_tokens.issue(allocator, std.testing.io, "test", nowMs(), 4);
    var conn = Conn{ .fd = 7, .kind = .http, .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0), .out = .{ .allocator = allocator }, .connecting = true, .want_in = true, .want_out = true };
    defer conn.in.deinit(allocator);
    defer conn.out.deinit();
    defer if (conn.session) |session| relay.destroySession(session);
    try relay.conns.put(allocator, conn.fd, &conn);
    const request = try allocator.print("GET /api/v1/socket HTTP/1.1\r\nHost: relay.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: tproxy-v1.{s}\r\n\r\n", .{token});
    defer allocator.free(request);
    const pong = [_]u8{ 0x8a, 0x80, 1, 2, 3, 4 };
    try relay.appendInput(&conn, request, false);
    try relay.appendInput(&conn, &pong, false);
    try relay.appendInput(&conn, pong[0..2], false);
    compactions_for_test = 0;
    relay.processHttpBuffer(&conn);
    try std.testing.expectEqual(ConnKind.websocket, conn.kind);
    try std.testing.expectEqualSlices(u8, pong[0..2], conn.in.items);
    try std.testing.expectEqual(@as(usize, 2), compactions_for_test); // HTTP once, WebSocket once.
    try std.testing.expectEqual(conn.session.?.last_rx_ms + session_hello_timeout_ms, conn.deadline_ms);
    var hello: [frame.header_size + 1]u8 = undefined;
    relay.handleCarrierMessage(&conn, try frame.serialize(&hello, .hello, 0, &.{1}));
    try std.testing.expect(conn.session.?.welcomed);
    try std.testing.expectEqual(@as(i64, 0), conn.deadline_ms);
}

test "a burst of tiny websocket frames compacts the carrier buffer once, not once per frame" {
    const allocator = std.testing.allocator;
    // Only the fields this path touches are real: a pong is answered by nothing, so no
    // socket, session or epoll fd is reached. `alive()` is the connection map alone.
    var relay = Relay{
        .allocator = allocator,
        .io = std.testing.io,
        .opts = undefined,
        .caps = undefined,
        .bridge_path = undefined,
        .websocket_path = undefined,
        .epoll_fd = -1,
        .listen_fd = -1,
        .signal_fd = -1,
    };
    defer relay.conns.deinit(allocator);
    var conn = Conn{
        .fd = 7,
        .kind = .websocket,
        .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0),
        .out = .{ .allocator = allocator },
    };
    defer conn.out.deinit();
    defer conn.in.deinit(allocator);
    try relay.conns.put(allocator, conn.fd, &conn);

    // The cheapest frame a client can send: masked, zero-length, opcode PONG.
    const tiny_pong = [_]u8{ 0x8a, 0x80, 1, 2, 3, 4 };
    for (0..512) |_| try conn.in.appendSlice(allocator, &tiny_pong);

    compactions_for_test = 0;
    relay.processWsBuffer(&conn);
    try std.testing.expectEqual(@as(usize, 0), conn.in.items.len);
    // One memmove for the pass. Per-frame compaction moved the whole remainder every
    // time, which is what let one peer burn a core with a few MB/s of pongs.
    try std.testing.expectEqual(@as(usize, 1), compactions_for_test);

    // The cursor must still leave a trailing partial frame in place for the next read.
    try conn.in.appendSlice(allocator, &tiny_pong);
    try conn.in.appendSlice(allocator, tiny_pong[0..2]);
    compactions_for_test = 0;
    relay.processWsBuffer(&conn);
    try std.testing.expectEqualSlices(u8, tiny_pong[0..2], conn.in.items);
    try std.testing.expectEqual(@as(usize, 1), compactions_for_test);
}

test "dropFront compacts a buffer" {
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(std.testing.allocator);
    try list.appendSlice(std.testing.allocator, "abcdef");
    dropFront(&list, 2);
    try std.testing.expectEqualStrings("cdef", list.items);
    dropFront(&list, 4);
    try std.testing.expectEqual(@as(usize, 0), list.items.len);
}

test "backend spec parsing rejects nonsense" {
    var cfg = config.Config{
        .users = std.StringHashMap([16]u8).init(std.testing.allocator),
        .direct_users = std.StringHashMap(void).init(std.testing.allocator),
        .port = 443,
    };
    defer cfg.deinit(std.testing.allocator);

    const fallback = try resolveBackend(std.testing.allocator, std.testing.io, &cfg);
    try std.testing.expectEqual(@as(u16, 443), fallback.ip4.port);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 127, 0, 0, 1 }, &fallback.ip4.bytes);

    cfg.web.backend = try std.testing.allocator.dupe(u8, "127.0.0.1:8443");
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    const parsed = try resolveBackend(failing.allocator(), std.testing.io, &cfg);
    try std.testing.expectEqual(@as(u16, 8443), parsed.ip4.port);

    const ipv6_spec = try std.testing.allocator.dupe(u8, "[::1]:8444");
    std.testing.allocator.free(cfg.web.backend.?);
    cfg.web.backend = ipv6_spec;
    const parsed_ipv6 = try resolveBackend(failing.allocator(), std.testing.io, &cfg);
    try std.testing.expectEqual(@as(u16, 8444), parsed_ipv6.ip6.port);
    try std.testing.expect(std.mem.allEqual(u8, parsed_ipv6.ip6.bytes[0..15], 0));
    try std.testing.expectEqual(@as(u8, 1), parsed_ipv6.ip6.bytes[15]);

    std.testing.allocator.free(cfg.web.backend.?);
    cfg.web.backend = try std.testing.allocator.dupe(u8, "no-port-here");
    try std.testing.expectError(error.InvalidBackend, resolveBackend(std.testing.allocator, std.testing.io, &cfg));
}

test "options require an enabled section, a domain and at least one user" {
    var buf: [capability.max_host_len]u8 = undefined;
    var cfg = config.Config{
        .users = std.StringHashMap([16]u8).init(std.testing.allocator),
        .direct_users = std.StringHashMap(void).init(std.testing.allocator),
    };
    defer cfg.deinit(std.testing.allocator);

    try std.testing.expectError(error.WebProxyDisabled, Options.fromConfig(&cfg, &buf));
    cfg.web.enabled = true;
    try std.testing.expectError(error.NoUsersConfigured, Options.fromConfig(&cfg, &buf));
    try cfg.users.put(try std.testing.allocator.dupe(u8, "alice"), @as([16]u8, @splat(7)));
    try std.testing.expectError(error.MissingDomain, Options.fromConfig(&cfg, &buf));
    cfg.web.domain = try std.testing.allocator.dupe(u8, "127.0.0.1");
    try std.testing.expectError(error.InvalidDomain, Options.fromConfig(&cfg, &buf));
    std.testing.allocator.free(cfg.web.domain.?);
    cfg.web.domain = try std.testing.allocator.dupe(u8, "Proxy.Example.COM");
    const opts = try Options.fromConfig(&cfg, &buf);
    try std.testing.expectEqualStrings("proxy.example.com", opts.domain);
    try std.testing.expectEqualStrings("", opts.base_path);
    try std.testing.expectEqualStrings("/api/v1/socket", opts.ws_path);
    try std.testing.expectEqualStrings("127.0.0.1", opts.listen_host);

    cfg.web.base_path = try std.testing.allocator.dupe(u8, "relay/Path_1");
    const prefixed = try Options.fromConfig(&cfg, &buf);
    try std.testing.expectEqualStrings("relay/Path_1", prefixed.base_path);
}

test "carrier routes preserve root behavior and require a trailing base slash" {
    const root_bridge = try prefixedPath(std.testing.allocator, "", "/");
    defer std.testing.allocator.free(root_bridge);
    const root_socket = try prefixedPath(std.testing.allocator, "", "/api/v1/socket");
    defer std.testing.allocator.free(root_socket);
    const path_bridge = try prefixedPath(std.testing.allocator, "relay/Path_1", "/");
    defer std.testing.allocator.free(path_bridge);
    const path_socket = try prefixedPath(std.testing.allocator, "relay/Path_1", "/api/v1/socket");
    defer std.testing.allocator.free(path_socket);

    try std.testing.expectEqualStrings("/", root_bridge);
    try std.testing.expectEqualStrings("/api/v1/socket", root_socket);
    try std.testing.expectEqualStrings("/relay/Path_1/", path_bridge);
    try std.testing.expectEqualStrings("/relay/Path_1/api/v1/socket", path_socket);
}

test "capabilities cover both accepted secret encodings for every user" {
    var cfg = config.Config{
        .users = std.StringHashMap([16]u8).init(std.testing.allocator),
        .direct_users = std.StringHashMap(void).init(std.testing.allocator),
    };
    defer cfg.deinit(std.testing.allocator);
    const secret = [_]u8{ 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f };
    try cfg.users.put(try std.testing.allocator.dupe(u8, "alice"), secret);

    const caps = try buildCapabilities(std.testing.allocator, &cfg, "proxy.example.com", "");
    defer std.testing.allocator.free(caps);
    try std.testing.expectEqual(@as(usize, 2), caps.len);

    var saw_padded = false;
    var saw_plain = false;
    for (caps) |cap| {
        try std.testing.expectEqualStrings("alice", cap.user);
        if (std.mem.eql(u8, &cap.value, "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA")) saw_padded = true;
        if (std.mem.eql(u8, &cap.value, "MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk")) saw_plain = true;
    }
    try std.testing.expect(saw_padded and saw_plain);

    const path_caps = try buildCapabilities(std.testing.allocator, &cfg, "proxy.example.com", "dobry-cola-super-app");
    defer std.testing.allocator.free(path_caps);
    var saw_path_padded = false;
    var saw_path_plain = false;
    for (path_caps) |cap| {
        if (std.mem.eql(u8, &cap.value, "TGUkZaevsavLbHvlNWipnRoYxgzZ51ioWvbxgGT3wHo")) saw_path_padded = true;
        if (std.mem.eql(u8, &cap.value, "hHz99Xs93EN1j91G9gpNepXwGNNt5YdAFkEVk_LlqdQ")) saw_path_plain = true;
    }
    try std.testing.expect(saw_path_padded and saw_path_plain);
}

fn testCapabilityValue(first_eight_bytes: u64, remainder: u8) capability.Capability {
    var bytes: [32]u8 = undefined;
    @memset(&bytes, remainder);
    std.mem.writeInt(u64, bytes[0..8], first_eight_bytes, .big);
    var value: capability.Capability = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&value, &bytes);
    return value;
}

test "indexed capabilities retain padded and bare user authentication at root and base path" {
    const allocator = std.testing.allocator;
    var cfg = config.Config{
        .users = std.StringHashMap([16]u8).init(allocator),
        .direct_users = std.StringHashMap(void).init(allocator),
    };
    defer cfg.deinit(allocator);
    for ([_][]const u8{ "alice", "bob", "carol" }, 0..) |user, i| {
        const name = try allocator.dupe(u8, user);
        errdefer allocator.free(name);
        var secret: [16]u8 = undefined;
        @memset(&secret, @intCast(i + 1));
        try cfg.users.put(name, secret);
    }
    for ([_][]const u8{ "", "relay/Path_1" }) |base_path| {
        const caps = try buildCapabilities(allocator, &cfg, "proxy.example.com", base_path);
        defer allocator.free(caps);
        var relay = testRelay(allocator, 1024 * 1024);
        relay.caps = caps;
        relay.cap_prefixes = try buildCapabilityIndex(allocator, std.testing.io, caps);
        defer relay.cap_prefixes.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 6), caps.len);
        for (caps) |cap| {
            var comparisons: usize = 0;
            try std.testing.expectEqualStrings(cap.user, relay.matchCapabilityCounted(&cap.value, &comparisons).?);
            try std.testing.expectEqual(caps.len, comparisons);
        }
    }
}

test "capability prefix collisions require full comparison of the remainder" {
    const allocator = std.testing.allocator;
    var caps = [_]UserCapability{
        .{ .value = testCapabilityValue(0x1234_5678_9abc_def0, 0), .user = "alice" },
        .{ .value = testCapabilityValue(0x1234_5678_9abc_def0, 0xff), .user = "bob" },
    };
    var relay = testRelay(allocator, 1024 * 1024);
    relay.caps = &caps;
    relay.cap_prefixes = try buildCapabilityIndex(allocator, std.testing.io, &caps);
    defer relay.cap_prefixes.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), relay.cap_prefixes.counts.count());
    for (caps) |cap| try std.testing.expectEqualStrings(cap.user, relay.matchCapability(&cap.value).?);
    const wrong = testCapabilityValue(0x1234_5678_9abc_def0, 0x71);
    var comparisons: usize = 0;
    try std.testing.expect(relay.matchCapabilityCounted(&wrong, &comparisons) == null);
    try std.testing.expectEqual(caps.len, comparisons);
}

test "negative capability prefixes perform zero full comparisons for large snapshots and query batches" {
    const allocator = std.testing.allocator;
    const missing: [capability.capability_len]u8 = @splat('A'); // decoded prefix zero
    for ([_]usize{ 1, 100, 1000 }) |users| {
        const caps = try allocator.alloc(UserCapability, users * 2);
        defer allocator.free(caps);
        for (caps, 0..) |*cap, i| cap.* = .{ .value = testCapabilityValue(@intCast(i + 1), 0x71), .user = "user" };
        var relay = testRelay(allocator, 1024 * 1024);
        relay.caps = caps;
        relay.cap_prefixes = try buildCapabilityIndex(allocator, std.testing.io, caps);
        defer relay.cap_prefixes.deinit(allocator);
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
        relay.allocator = failing.allocator();
        var comparisons: usize = 0;
        try std.testing.expect(relay.matchCapabilityCounted(&missing, &comparisons) == null);
        try std.testing.expect(relay.matchCapabilityCounted(missing[0..42], &comparisons) == null);
        try std.testing.expectEqual(@as(usize, 0), comparisons);

        var head: [http.max_head_bytes]u8 = undefined;
        var writer = std.Io.Writer.fixed(&head);
        try writer.writeAll("GET /public?");
        for (0..200) |_| try writer.print("b={s}&", .{missing});
        try writer.print("bridge={s} HTTP/1.1\r\nHost: proxy.example.com\r\n\r\n", .{missing});
        const request = try http.parse(writer.buffered());
        try std.testing.expect(!relay.hasPresentedCapabilityCounted(&request, &comparisons));
        try std.testing.expectEqual(@as(usize, 0), comparisons);
        try std.testing.expect(!failing.has_induced_failure);
    }
}

fn capabilityIndexAllocationTest(allocator: std.mem.Allocator, caps: []const UserCapability) !void {
    var index = try buildCapabilityIndex(allocator, std.testing.io, caps);
    defer index.deinit(allocator);
    for (caps) |cap| try std.testing.expect(index.contains(&cap.value));
}

test "capability index allocation failures clean up the complete startup snapshot" {
    var caps: [96]UserCapability = undefined;
    for (&caps, 0..) |*cap, i| cap.* = .{ .value = testCapabilityValue(@intCast(i + 1), 0), .user = "user" };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, capabilityIndexAllocationTest, .{@as([]const UserCapability, &caps)});
}

test "genuine capabilities in malformed requests fail closed while random values stay public" {
    const text = "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA";
    var value: capability.Capability = undefined;
    @memcpy(value[0..], text);
    var caps = [_]UserCapability{.{ .value = value, .user = "alice" }};
    var relay = testRelay(std.testing.allocator, 1024 * 1024);
    relay.caps = &caps;
    relay.cap_prefixes = try buildCapabilityIndex(std.testing.allocator, std.testing.io, &caps);
    defer relay.cap_prefixes.deinit(std.testing.allocator);

    const extra = try http.parse("GET /?bridge=" ++ text ++ "&x=1 HTTP/1.1\r\nHost: relay.example.com\r\n\r\n");
    const alias = try http.parse("GET /?b=" ++ text ++ " HTTP/1.1\r\nHost: relay.example.com\r\n\r\n");
    const wrong_path = try http.parse("GET /public?bridge=" ++ text ++ " HTTP/1.1\r\nHost: relay.example.com\r\n\r\n");
    const multiple = try http.parse("GET /?bridge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&bridge=" ++ text ++ "&b=bad HTTP/1.1\r\nHost: relay.example.com\r\n\r\n");
    const random = try http.parse("GET /?bridge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&x=1 HTTP/1.1\r\nHost: relay.example.com\r\n\r\n");
    try std.testing.expect(relay.hasPresentedCapability(&extra));
    try std.testing.expect(relay.hasPresentedCapability(&alias));
    try std.testing.expect(relay.hasPresentedCapability(&wrong_path));
    try std.testing.expect(relay.hasPresentedCapability(&multiple));
    try std.testing.expect(http.bridgeValue(&multiple, "/", "relay.example.com") == null);
    try std.testing.expect(!relay.hasPresentedCapability(&random));
}

test "origin checking permits native omission and rejects foreign or duplicate values" {
    var relay = testRelay(std.testing.allocator, 1024 * 1024);
    relay.opts.domain = "relay.example.com";
    relay.opts.check_origin = true;
    const missing = try http.parse("GET / HTTP/1.1\r\nHost: relay.example.com\r\n\r\n");
    const matching = try http.parse("GET / HTTP/1.1\r\nHost: relay.example.com\r\nOrigin: https://relay.example.com\r\n\r\n");
    const foreign = try http.parse("GET / HTTP/1.1\r\nHost: relay.example.com\r\nOrigin: https://evil.example\r\n\r\n");
    const duplicate = try http.parse("GET / HTTP/1.1\r\nHost: relay.example.com\r\nOrigin: https://relay.example.com\r\nOrigin: https://relay.example.com\r\n\r\n");
    try std.testing.expect(relay.originAllowed(&missing));
    try std.testing.expect(relay.originAllowed(&matching));
    try std.testing.expect(!relay.originAllowed(&foreign));
    try std.testing.expect(!relay.originAllowed(&duplicate));
}

test "authenticated websocket key failures return 400 and release the token" {
    const allocator = std.testing.allocator;
    var relay = testRelay(allocator, 1024 * 1024);
    defer relay.carrier_tokens.deinit(allocator);
    defer relay.conns.deinit(allocator);
    relay.opts.domain = "relay.example.com";
    relay.opts.max_sessions = 8;
    relay.opts.check_origin = true;
    relay.opts.public_dir = null;
    relay.bridge_path = try allocator.dupe(u8, "/");
    defer allocator.free(relay.bridge_path);
    relay.websocket_path = try allocator.dupe(u8, "/api/v1/socket");
    defer allocator.free(relay.websocket_path);

    const key_headers = [_][]const u8{
        "",
        "Sec-WebSocket-Key: invalid\r\n",
    };
    for (key_headers, 0..) |key_header, index| {
        const token = try relay.carrier_tokens.issue(allocator, std.testing.io, "alice", nowMs(), 8);
        const raw = try allocator.print("GET /api/v1/socket HTTP/1.1\r\n" ++
            "Host: relay.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" ++
            "Sec-WebSocket-Version: 13\r\n{s}" ++
            "Sec-WebSocket-Protocol: tproxy-v1.{s}\r\n\r\n", .{ key_header, token });
        defer allocator.free(raw);
        const request = try http.parse(raw);
        try std.testing.expect(http.carrierToken(&request, relay.websocket_path, relay.opts.domain) != null);

        const fd: posix.fd_t = @intCast(100 + index);
        var conn = Conn{
            .fd = fd,
            .kind = .http,
            .peer = net_helpers.ip4(.{ 127, 0, 0, 1 }, 0),
            .out = .{ .allocator = allocator },
            .connecting = true,
        };
        try relay.conns.put(allocator, fd, &conn);
        defer {
            _ = relay.conns.remove(fd);
            relay.buffered_bytes -= conn.accounted_bytes;
            conn.out.deinit();
        }
        relay.serve(&conn, &request);
        try expectQueuedBodylessStatus(&conn, "400 Bad Request");
        try std.testing.expectEqual(ConnKind.http, conn.kind);

        const retry_fd: posix.fd_t = @intCast(200 + index);
        try std.testing.expectEqualStrings("alice", relay.carrier_tokens.acquire(&token, retry_fd, nowMs()).?);
        relay.carrier_tokens.release(&token, retry_fd, false);
    }
}

test "only trusted HTTP terminators supply forwarded identity" {
    var relay = testRelay(std.testing.allocator, 1024 * 1024);
    relay.opts.trust_forwarded_for = true;
    relay.opts.client_ip_header = "x-forwarded-for";
    relay.opts.trusted_http_sources = &.{"192.0.2.7"};
    var conn = Conn{ .fd = -1, .kind = .http, .peer = net_helpers.ip4(.{ 192, 0, 2, 7 }, 443), .out = .{ .allocator = std.testing.allocator } };
    const request = try http.parse("GET / HTTP/1.1\r\nHost: relay.example.com\r\nX-Forwarded-For: 9.9.9.9\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n");
    try std.testing.expect(trusted_peers.sameHost(relay.clientAddress(&conn, &request).?, net_helpers.ip4(.{ 203, 0, 113, 9 }, 0)));
    conn.peer = net_helpers.ip4(.{ 192, 0, 2, 8 }, 443);
    try std.testing.expect(trusted_peers.sameHost(relay.clientAddress(&conn, &request).?, conn.peer));

    const data_plane_trust = trusted_peers.TrustedPeers{ .enabled = true };
    try std.testing.expect(!data_plane_trust.contains(net_helpers.ip4(.{ 192, 0, 2, 7 }, 443)));
}
