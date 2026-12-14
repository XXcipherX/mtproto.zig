const std = @import("std");
const builtin = @import("builtin");
const net = @import("../net_helpers.zig");
const posix = std.posix;
const constants = @import("../protocol/constants.zig");
const crypto = @import("../crypto/crypto.zig");
const obfuscation = @import("../protocol/obfuscation.zig");
const middleproxy = @import("../protocol/middleproxy.zig");
const middle_proxy_transport = @import("middle_proxy_transport.zig");
const MessageQueue = @import("message_queue.zig").MessageQueue;
const wedge_recovery = @import("wedge_recovery.zig");
const WedgeTracker = wedge_recovery.WedgeTracker;

pub const tls_header_len = 5;
pub const event_io_byte_budget: usize = 256 * 1024;
pub const event_io_operation_budget: usize = 64;
const client_hello_inline_size: usize = 512;
const upstream_candidates_inline_cap: usize = 4;
pub const no_timer_heap_index = std.math.maxInt(u32);
pub const invalid_fd: posix.fd_t = switch (builtin.target.os.tag) {
    .windows => std.os.windows.INVALID_HANDLE_VALUE,
    else => -1,
};

pub const UpstreamKind = enum {
    none,
    dc,
    mask,
};

pub const ClientTransport = enum {
    fake_tls,
    direct_obfuscated,
};

pub const RelayEofSide = enum(u8) {
    client,
    upstream,
};

pub fn connectionLifetimeMs(created_at_ms: i64, now_ms: i64) u64 {
    if (created_at_ms <= 0 or now_ms <= created_at_ms) return 0;
    return @intCast(now_ms - created_at_ms);
}

pub const MaskCause = enum {
    none,
    non_tls,
    invalid_tls_length,
    oversized_client_hello,
    missing_sni,
    malformed_client_hello,
    fragmented_client_hello,
    sni_mismatch,
    web_carrier,
    web_only,
    invalid_session_id,
    unsupported_key_share,
    unsupported_cipher,
    secret_mismatch,
    timestamp_skew,
    replay,
    validation_error,
};

pub const ConnectionPhase = enum {
    idle,
    reading_web_prefix,
    reading_tls_header,
    reading_direct_obfuscated_handshake,
    reading_client_hello_body,
    writing_server_hello_first,
    desync_wait,
    writing_server_hello_rest,
    reading_mtproto_tls_header,
    reading_mtproto_tls_body,
    connecting_upstream,
    writing_dc_nonce,
    middle_proxy_handshake,
    relaying,
    mask_relaying,
};

pub const MiddleProxyHandshakeStep = middle_proxy_transport.Step;

pub const DynamicRecordSizer = struct {
    current_size: usize,
    records_sent: u32,
    enabled: bool,

    const initial_size: usize = 1369;
    pub const full_size: usize = constants.max_tls_plaintext_size;
    const ramp_record_threshold: u32 = 8;

    pub fn init(enabled: bool) DynamicRecordSizer {
        return .{
            .current_size = if (enabled) initial_size else full_size,
            .records_sent = 0,
            .enabled = enabled,
        };
    }

    pub fn nextRecordSize(self: *DynamicRecordSizer) usize {
        return self.current_size;
    }

    pub fn recordSent(self: *DynamicRecordSizer) void {
        if (!self.enabled or self.current_size == full_size) return;
        self.records_sent +|= 1;
        if (self.current_size == initial_size and self.records_sent >= ramp_record_threshold) {
            self.current_size = full_size;
        }
    }
};

pub const EventIoBudget = struct {
    bytes_remaining: usize = event_io_byte_budget,
    operations_remaining: usize = event_io_operation_budget,

    pub fn exhausted(self: *const EventIoBudget) bool {
        return self.bytes_remaining == 0 or self.operations_remaining == 0;
    }

    pub fn allowedBytes(self: *const EventIoBudget, requested: usize) usize {
        if (self.operations_remaining == 0) return 0;
        return @min(requested, self.bytes_remaining);
    }

    pub fn beginOperation(self: *EventIoBudget) bool {
        if (self.exhausted()) return false;
        self.operations_remaining -= 1;
        return true;
    }

    pub fn recordBytes(self: *EventIoBudget, count: usize) void {
        self.bytes_remaining -= @min(count, self.bytes_remaining);
    }
};

pub const ConnectionSlot = struct {
    index: u32 = 0,
    event_generation: u32 = 0,
    client_event_generation: u32 = 0,
    upstream_event_generation: u32 = 0,
    timer_heap_index: u32 = no_timer_heap_index,
    conn_id: u64 = 0,

    client_fd: posix.fd_t = invalid_fd,
    upstream_fd: posix.fd_t = invalid_fd,
    upstream_kind: UpstreamKind = .none,
    peer_addr: net.Address = undefined,
    /// Fixed from the kernel-reported address at accept time. A PROXY header may
    /// replace `peer_addr`, but can never grant relay trust.
    trusted_peer: bool = false,
    client_transport: ClientTransport = .fake_tls,

    phase: ConnectionPhase = .idle,
    active_reserved: bool = false,
    /// Set after the first client byte reserves a handshake-budget slot.
    /// Silent pre-warmed TCP sessions deliberately do not consume this budget.
    hs_counted: bool = false,
    subnet_key: u64 = 0,
    subnet_hs_counted: bool = false,

    created_at_ms: i64 = 0,
    /// Set when the upstream handshake completes and bidirectional relay starts.
    relay_started_at_ms: i64 = 0,
    first_byte_at_ms: i64 = 0,
    /// Timestamp for the current upstream connect attempt. Reset per candidate.
    upstream_connect_started_ms: i64 = 0,
    /// Fixed deadline for the current upstream connect attempt.
    upstream_connect_deadline_ms: i64 = 0,
    last_activity_ms: i64 = 0,
    idle_timeout_ms: i64 = 0,
    /// Non-secret hash of full real client IP plus access user. Source ports
    /// are deliberately excluded so reconnects share one recovery budget.
    wedge_client_key: u64 = 0,
    /// Advances only when client payload actually produces upstream bytes;
    /// MiddleProxy input fragments that remain buffered do not start a timer.
    wedge_forwarded_c2s_seq: u64 = 0,
    wedge: WedgeTracker = .{},
    desync_deadline_ns: i128 = 0,

    // Initial TLS handshake reassembly
    tls_hdr_buf: [tls_header_len]u8 = undefined,
    tls_hdr_pos: u8 = 0,
    tls_body_len: u16 = 0,
    tls_body_pos: u16 = 0,
    tls_record_type: u8 = 0,

    // Optional binary PROXY-v2 prefix from the trusted WEB relay.
    web_prefix_buf: [256]u8 = undefined,
    web_prefix_pos: u16 = 0,

    client_hello_inline: [client_hello_inline_size]u8 = undefined,
    client_hello_heap: ?[]u8 = null,
    client_hello_len: usize = 0,
    /// Complete record payload bytes so far. Zero on the ordinary single-record path.
    client_hello_fragment_bytes: usize = 0,

    validation_secret: [16]u8 = @splat(0),
    validation_digest: [32]u8 = @splat(0),
    validation_session_id: [32]u8 = @splat(0),
    validation_session_id_len: u8 = 0,
    /// Bounded handshake label, never the identity used for recovery budgets.
    validation_user: [32]u8 = @splat(0),
    validation_user_len: u8 = 0,
    validation_force_direct: bool = false,

    server_hello: ?[]u8 = null,
    server_hello_off: usize = 0,

    // 64-byte MTProto handshake assembly from TLS appdata records
    handshake_buf: [constants.handshake_len]u8 = undefined,
    handshake_pos: u8 = 0,
    pipelined_data: ?[]u8 = null,
    pipelined_len: usize = 0,

    // Obfuscation / relay crypto state
    obf_params: ?obfuscation.ObfuscationParams = null,
    client_encryptor: ?crypto.AesCtr = null,
    client_decryptor: ?crypto.AesCtr = null,
    tg_encryptor: ?crypto.AesCtr = null,
    tg_decryptor: ?crypto.AesCtr = null,
    middle_ctx: ?middleproxy.MiddleProxyContext = null,

    dc_idx: i16 = 0,
    dc_abs: u16 = 0,
    proto_tag: constants.ProtoTag = .intermediate,
    use_fast_mode: bool = false,
    use_middle_proxy: bool = false,
    is_media_path: bool = false,

    upstream_candidates_inline: [upstream_candidates_inline_cap]net.Address = undefined,
    upstream_candidates_heap: ?[]net.Address = null,
    upstream_candidate_count: usize = 0,
    upstream_candidate_next: usize = 0,
    direct_fallback_addr: ?net.Address = null,
    direct_fallback_used: bool = false,
    current_upstream_addr: ?net.Address = null,

    // Relay parsing state (C2S TLS records)
    relay_tls_hdr: [tls_header_len]u8 = undefined,
    relay_tls_hdr_pos: u8 = 0,
    relay_tls_body_len: u16 = 0,
    relay_tls_body_pos: u16 = 0,
    relay_record_type: u8 = 0,

    drs: DynamicRecordSizer = DynamicRecordSizer{
        .current_size = DynamicRecordSizer.full_size,
        .records_sent = 0,
        .enabled = false,
    },
    c2s_bytes: u64 = 0,
    s2c_bytes: u64 = 0,

    // Non-blocking write queues (intrusive page-backed chains)
    client_queue: MessageQueue = .{ .allocator = std.heap.page_allocator },
    upstream_queue: MessageQueue = .{ .allocator = std.heap.page_allocator },

    // Masking: bytes already read from client before deciding to mask
    mask_prebuffer: ?[]u8 = null,
    mask_c2s_bytes: u64 = 0,
    mask_s2c_bytes: u64 = 0,
    mask_cause: MaskCause = .none,
    /// Server time minus authenticated client time for timestamp-skew masking.
    mask_timestamp_skew_s: ?i64 = null,
    mask_send_proxy_header: bool = false,
    /// Long-lived HTTPS/WebSocket carrier for the configured WEB domain. Unlike
    /// probe-cover relays it must not be cut off by mask_relay_max_secs.
    web_carrier: bool = false,

    // Client-independent RPC handshake; fd, route, deadlines and recovery
    // remain owned by this slot's worker.
    mp_transport: middle_proxy_transport.MiddleProxyTransport = .{},
    mp_step_deadline_ms: i64 = 0,
    mp_auth_started_at_ms: i64 = 0,
    mp_secret_version: u64 = 0,
    mp_nat_ip4: ?[4]u8 = null,

    // Current epoll interests
    client_interest_in: bool = false,
    client_interest_out: bool = false,
    client_interest_rdhup: bool = false,
    upstream_interest_in: bool = false,
    upstream_interest_out: bool = false,
    upstream_interest_rdhup: bool = false,
    // HUP is unmaskable; park its fd when queue backpressure prevents reading.
    client_hup: bool = false,
    upstream_hup: bool = false,
    client_registered: bool = false,
    upstream_registered: bool = false,
    event_io_budget: ?*EventIoBudget = null,
    client_read_closed: bool = false,
    upstream_read_closed: bool = false,
    client_write_shutdown: bool = false,
    upstream_write_shutdown: bool = false,
    first_relay_eof: ?RelayEofSide = null,

    /// Call after authentication and trusted PROXY address extraction, while the
    /// complete configured user name is still available in either transport.
    pub fn setValidatedUser(self: *ConnectionSlot, user: []const u8) void {
        self.wedge_client_key = wedge_recovery.wedgeClientIdentityKey(self.peer_addr, user);
        const len = @min(user.len, self.validation_user.len);
        self.validation_user_len = @intCast(len);
        @memcpy(self.validation_user[0..len], user[0..len]);
    }

    /// Record only a complete relay-frame EOF. Duplicate notifications and
    /// non-relay phases must not affect the first observed source.
    pub fn recordRelayReadEof(self: *ConnectionSlot, side: RelayEofSide) bool {
        if (self.phase != .relaying and self.phase != .mask_relaying) return false;
        switch (side) {
            .client => {
                if (self.client_read_closed) return false;
                self.client_read_closed = true;
            },
            .upstream => {
                if (self.upstream_read_closed) return false;
                self.upstream_read_closed = true;
            },
        }
        if (self.first_relay_eof != null) return false;
        self.first_relay_eof = side;
        return true;
    }

    pub fn hasClientPending(self: *const ConnectionSlot) bool {
        return !self.client_queue.isEmpty();
    }

    pub fn hasUpstreamPending(self: *const ConnectionSlot) bool {
        return !self.upstream_queue.isEmpty();
    }

    pub fn handshakeInProgress(self: *const ConnectionSlot) bool {
        return switch (self.phase) {
            .reading_web_prefix,
            .reading_tls_header,
            .reading_direct_obfuscated_handshake,
            .reading_client_hello_body,
            .writing_server_hello_first,
            .desync_wait,
            .writing_server_hello_rest,
            .reading_mtproto_tls_header,
            .reading_mtproto_tls_body,
            .connecting_upstream,
            .writing_dc_nonce,
            .middle_proxy_handshake,
            => true,
            else => false,
        };
    }

    pub fn resetOwnedBuffers(self: *ConnectionSlot, allocator: std.mem.Allocator) void {
        const client_block_pool = self.client_queue.pool;
        const upstream_block_pool = self.upstream_queue.pool;
        self.client_queue.deinit();
        self.upstream_queue.deinit();
        self.client_queue = .{ .allocator = allocator, .pool = client_block_pool };
        self.upstream_queue = .{ .allocator = allocator, .pool = upstream_block_pool };

        self.releaseClientHello(allocator);

        if (self.server_hello) |buf| secureFree(allocator, buf);
        self.server_hello = null;

        if (self.pipelined_data) |buf| secureFree(allocator, buf);
        self.pipelined_data = null;
        self.pipelined_len = 0;

        if (self.mask_prebuffer) |buf| secureFree(allocator, buf);
        self.mask_prebuffer = null;

        if (self.middle_ctx) |*mp| mp.deinit();
        self.middle_ctx = null;

        self.clearUpstreamCandidates(allocator);
        self.direct_fallback_addr = null;
        self.direct_fallback_used = false;
        self.current_upstream_addr = null;
        self.upstream_connect_started_ms = 0;
        self.upstream_connect_deadline_ms = 0;
        self.dc_abs = 0;
        self.is_media_path = false;

        self.mp_transport.deinit(allocator);

        if (self.obf_params) |*params| params.wipe();
        self.obf_params = null;

        if (self.client_encryptor) |*c| c.wipe();
        if (self.client_decryptor) |*c| c.wipe();
        if (self.tg_encryptor) |*c| c.wipe();
        if (self.tg_decryptor) |*c| c.wipe();

        self.client_encryptor = null;
        self.client_decryptor = null;
        self.tg_encryptor = null;
        self.tg_decryptor = null;
        self.wipeHandshakeState();
    }

    pub fn releaseClientHello(self: *ConnectionSlot, allocator: std.mem.Allocator) void {
        if (self.client_hello_heap) |buf| {
            secureFree(allocator, buf);
            self.client_hello_heap = null;
        } else if (self.client_hello_len > 0) {
            std.crypto.secureZero(u8, self.client_hello_inline[0..self.client_hello_len]);
        }
        self.client_hello_len = 0;
        self.client_hello_fragment_bytes = 0;
    }

    pub fn clientHelloBuf(self: *ConnectionSlot) []u8 {
        if (self.client_hello_heap) |buf| return buf;
        return self.client_hello_inline[0..self.client_hello_len];
    }

    pub fn extendClientHello(self: *ConnectionSlot, allocator: std.mem.Allocator, extra: usize, max_capacity: usize) ![]u8 {
        const offset = self.client_hello_len;
        const needed = offset + extra;
        std.debug.assert(needed <= max_capacity);
        const capacity = if (self.client_hello_heap) |heap| heap.len else self.client_hello_inline.len;
        if (needed > capacity) {
            const replacement = try allocator.alloc(u8, @min(max_capacity, @max(needed, capacity * 2)));
            @memcpy(replacement[0..offset], self.clientHelloBuf()[0..offset]);
            if (self.client_hello_heap) |heap| {
                secureFree(allocator, heap);
            } else {
                std.crypto.secureZero(u8, self.client_hello_inline[0..offset]);
            }
            self.client_hello_heap = replacement;
        }
        self.client_hello_len = needed;
        return self.clientHelloBuf()[offset..needed];
    }

    pub fn releaseHandshakeOnly(self: *ConnectionSlot, allocator: std.mem.Allocator) void {
        self.releaseClientHello(allocator);
        if (self.server_hello) |buf| secureFree(allocator, buf);
        self.server_hello = null;

        self.clearUpstreamCandidates(allocator);

        self.mp_transport.deinit(allocator);

        if (self.obf_params) |*params| params.wipe();
        self.obf_params = null;

        self.wipeHandshakeState();
    }

    /// Shared embedded-state wipe; callers preserve their resource-release order.
    fn wipeHandshakeState(self: *ConnectionSlot) void {
        std.crypto.secureZero(u8, &self.validation_secret);
        std.crypto.secureZero(u8, &self.validation_digest);
        std.crypto.secureZero(u8, &self.validation_session_id);
        std.crypto.secureZero(u8, &self.validation_user);
        std.crypto.secureZero(u8, &self.handshake_buf);
        self.validation_session_id_len = 0;
        self.validation_user_len = 0;
        self.validation_force_direct = false;
        self.handshake_pos = 0;
        self.mp_secret_version = 0;
        self.mp_auth_started_at_ms = 0;
        self.mp_nat_ip4 = null;
    }

    pub fn upstreamCandidates(self: *const ConnectionSlot) []const net.Address {
        if (self.upstream_candidate_count == 0) return &.{};
        if (self.upstream_candidates_heap) |candidates| {
            std.debug.assert(candidates.len == self.upstream_candidate_count);
            return candidates;
        }
        std.debug.assert(self.upstream_candidate_count <= self.upstream_candidates_inline.len);
        return self.upstream_candidates_inline[0..self.upstream_candidate_count];
    }

    pub fn clearUpstreamCandidates(self: *ConnectionSlot, allocator: std.mem.Allocator) void {
        if (self.upstream_candidates_heap) |candidates| allocator.free(candidates);
        self.upstream_candidates_heap = null;
        self.upstream_candidate_count = 0;
        self.upstream_candidate_next = 0;
    }

    pub fn takeNextUpstreamCandidate(self: *ConnectionSlot) ?net.Address {
        const candidates = self.upstreamCandidates();
        if (self.upstream_candidate_next >= candidates.len) return null;
        const candidate = candidates[self.upstream_candidate_next];
        self.upstream_candidate_next += 1;
        return candidate;
    }

    pub fn setUpstreamCandidates(
        self: *ConnectionSlot,
        allocator: std.mem.Allocator,
        candidates: []const net.Address,
    ) !void {
        if (candidates.len <= self.upstream_candidates_inline.len) {
            var inline_copy: [upstream_candidates_inline_cap]net.Address = undefined;
            @memcpy(inline_copy[0..candidates.len], candidates);

            if (self.upstream_candidates_heap) |old| allocator.free(old);
            self.upstream_candidates_heap = null;
            @memcpy(self.upstream_candidates_inline[0..candidates.len], inline_copy[0..candidates.len]);
            self.upstream_candidate_count = candidates.len;
            self.upstream_candidate_next = 0;
            return;
        }

        const owned = try allocator.dupe(net.Address, candidates);
        if (self.upstream_candidates_heap) |old| allocator.free(old);
        self.upstream_candidates_heap = owned;
        self.upstream_candidate_count = owned.len;
        self.upstream_candidate_next = 0;
    }
};

test "recovery identity retains the full user name after handshake labels are released" {
    const prefix = "01234567890123456789012345678901";
    var slot = ConnectionSlot{ .peer_addr = net.ip4(.{ 192, 0, 2, 1 }, 1234) };
    slot.setValidatedUser(prefix ++ "alice");
    const alice = slot.wedge_client_key;
    try std.testing.expectEqualStrings(prefix, slot.validation_user[0..slot.validation_user_len]);
    slot.setValidatedUser(prefix ++ "bob");
    try std.testing.expect(alice != slot.wedge_client_key);
    try std.testing.expectEqualStrings(prefix, slot.validation_user[0..slot.validation_user_len]);
    slot.peer_addr = net.ip4(.{ 192, 0, 2, 1 }, 5678);
    slot.setValidatedUser(prefix ++ "alice");
    try std.testing.expectEqual(alice, slot.wedge_client_key);
    slot.releaseHandshakeOnly(std.testing.allocator);
    try std.testing.expectEqual(@as(u8, 0), slot.validation_user_len);
    try std.testing.expectEqual(alice, slot.wedge_client_key);
}

test "handshake release wipes embedded secrets but preserves owned relay state" {
    const allocator = std.testing.allocator;
    var slot = ConnectionSlot{};
    defer slot.resetOwnedBuffers(allocator);

    for ([_][]u8{ &slot.validation_secret, &slot.validation_digest, &slot.validation_session_id, &slot.validation_user, &slot.handshake_buf }) |bytes| {
        @memset(bytes, 0xa5);
    }
    slot.validation_session_id_len = 32;
    slot.validation_user_len = 32;
    slot.validation_force_direct = true;
    slot.handshake_pos = 64;
    slot.server_hello = try allocator.dupe(u8, "hello");
    slot.pipelined_data = try allocator.dupe(u8, "pending relay bytes");
    slot.pipelined_len = slot.pipelined_data.?.len;
    const key: [32]u8 = @splat(7);
    slot.client_encryptor = crypto.AesCtr.init(&key, 7);

    slot.releaseHandshakeOnly(allocator);
    for ([_][]const u8{ &slot.validation_secret, &slot.validation_digest, &slot.validation_session_id, &slot.validation_user, &slot.handshake_buf }) |bytes| {
        try std.testing.expect(std.mem.allEqual(u8, bytes, 0));
    }
    try std.testing.expectEqual(@as(u8, 0), slot.validation_session_id_len);
    try std.testing.expectEqual(@as(u8, 0), slot.validation_user_len);
    try std.testing.expect(!slot.validation_force_direct);
    try std.testing.expectEqual(@as(u8, 0), slot.handshake_pos);
    try std.testing.expect(slot.server_hello == null);
    try std.testing.expectEqualStrings("pending relay bytes", slot.pipelined_data.?[0..slot.pipelined_len]);
    try std.testing.expectEqual(@as(u128, 7), slot.client_encryptor.?.ctr);

    slot.resetOwnedBuffers(allocator);
    try std.testing.expect(slot.pipelined_data == null);
    try std.testing.expect(slot.client_encryptor == null);
}

test "relay first EOF survives the opposite FIN and duplicate notifications" {
    var client_first = ConnectionSlot{ .phase = .relaying };
    try std.testing.expect(client_first.recordRelayReadEof(.client));
    try std.testing.expect(client_first.client_read_closed);
    try std.testing.expect(!client_first.upstream_read_closed);
    try std.testing.expect(!client_first.upstream_write_shutdown);
    try std.testing.expect(!client_first.recordRelayReadEof(.upstream));
    try std.testing.expect(!client_first.recordRelayReadEof(.client));
    try std.testing.expectEqual(RelayEofSide.client, client_first.first_relay_eof.?);
    try std.testing.expect(client_first.upstream_read_closed);

    var upstream_first = ConnectionSlot{ .phase = .mask_relaying };
    try std.testing.expect(upstream_first.recordRelayReadEof(.upstream));
    try std.testing.expect(!upstream_first.recordRelayReadEof(.client));
    try std.testing.expectEqual(RelayEofSide.upstream, upstream_first.first_relay_eof.?);
    try std.testing.expect(upstream_first.client_read_closed);
    try std.testing.expect(!upstream_first.client_write_shutdown);
}

test "non-relay EOF cannot become a relay initiator" {
    var slot = ConnectionSlot{ .phase = .reading_tls_header };
    try std.testing.expect(!slot.recordRelayReadEof(.client));
    try std.testing.expect(slot.first_relay_eof == null);
    try std.testing.expect(!slot.client_read_closed);
    try std.testing.expect(!slot.upstream_read_closed);
}

test "connection lifetime uses monotonic elapsed milliseconds" {
    try std.testing.expectEqual(@as(u64, 725), connectionLifetimeMs(1000, 1725));
    try std.testing.expectEqual(@as(u64, 0), connectionLifetimeMs(1725, 1000));
    try std.testing.expectEqual(@as(u64, 0), connectionLifetimeMs(0, 1725));
}

/// Minimal production-path adapter used by the standalone handshake benchmark.
/// Keeping candidate staging here makes the benchmark exercise the same
/// inline/heap transition as a real connection without exposing ConnectionSlot.
pub const BenchCandidatePath = struct {
    slot: ConnectionSlot = .{},

    pub fn deinit(self: *BenchCandidatePath, allocator: std.mem.Allocator) void {
        self.slot.clearUpstreamCandidates(allocator);
    }

    pub fn apply(
        self: *BenchCandidatePath,
        allocator: std.mem.Allocator,
        candidates: []const net.Address,
    ) !usize {
        if (candidates.len == 0) return error.BenchEmptyCandidates;

        try self.slot.setUpstreamCandidates(allocator, candidates);
        const prepared = self.slot.upstreamCandidates();
        self.slot.upstream_candidate_next = 1;
        self.slot.current_upstream_addr = prepared[0];
        return prepared.len;
    }
};

pub fn secureFree(allocator: std.mem.Allocator, buf: []u8) void {
    std.crypto.secureZero(u8, buf);
    allocator.free(buf);
}

// A compact AES-256 context holds fifteen 16-byte round keys. Zig 0.17's
// protected software backend also caches bitsliced keys. Account only for that
// stdlib-owned expansion: four CTR states, two CBC encryptors (MiddleProxy
// context/transport), and two CBC decryptors remain embedded in each slot.
const compact_aes_context_bytes = 15 * 16;
const aes_backend_extra_bytes =
    6 * (@sizeOf(std.crypto.core.aes.AesEncryptCtx(std.crypto.core.aes.Aes256)) - compact_aes_context_bytes) +
    2 * (@sizeOf(std.crypto.core.aes.AesDecryptCtx(std.crypto.core.aes.Aes256)) - compact_aes_context_bytes);

/// Conservative slot allowance used by both the layout guard and RAM admission.
/// The original 6 KiB project allowance is unchanged on hardware-AES targets.
pub const slot_working_memory_bytes: usize = 6 * 1024 + aes_backend_extra_bytes;

comptime {
    // Reject project-owned buffer/state growth beyond the original allowance;
    // a larger native stdlib AES backend must also be charged to RAM admission.
    if (@sizeOf(ConnectionSlot) > slot_working_memory_bytes)
        @compileError("ConnectionSlot exceeded its per-connection size budget");
}

test "MiddleProxyHandshakeStep.awaitingMiddleProxy gates reactive refresh" {
    try std.testing.expect(!MiddleProxyHandshakeStep.none.awaitingMiddleProxy());
    try std.testing.expect(MiddleProxyHandshakeStep.sending_rpc_nonce.awaitingMiddleProxy());
    try std.testing.expect(MiddleProxyHandshakeStep.waiting_rpc_nonce_response.awaitingMiddleProxy());
    try std.testing.expect(MiddleProxyHandshakeStep.sending_rpc_handshake.awaitingMiddleProxy());
    try std.testing.expect(MiddleProxyHandshakeStep.waiting_rpc_handshake_response.awaitingMiddleProxy());
    try std.testing.expect(!MiddleProxyHandshakeStep.done.awaitingMiddleProxy());
}

test "connection slot stores common candidate sets inline" {
    var slot = ConnectionSlot{};
    defer slot.clearUpstreamCandidates(std.testing.allocator);

    var candidates: [5]net.Address = undefined;
    for (&candidates, 0..) |*candidate, index| {
        candidate.* = net.ip4(.{ 192, 0, 2, @intCast(index + 1) }, @intCast(443 + index));
    }

    try slot.setUpstreamCandidates(std.testing.allocator, candidates[0..1]);
    try std.testing.expect(slot.upstream_candidates_heap == null);
    try std.testing.expectEqual(@as(usize, 1), slot.upstreamCandidates().len);
    try std.testing.expect(net.exactAddressEql(slot.upstreamCandidates()[0], candidates[0]));

    try slot.setUpstreamCandidates(std.testing.allocator, candidates[0..4]);
    try std.testing.expect(slot.upstream_candidates_heap == null);
    try std.testing.expectEqual(@as(usize, 4), slot.upstreamCandidates().len);
    for (slot.upstreamCandidates(), candidates[0..4]) |actual, expected| {
        try std.testing.expect(net.exactAddressEql(actual, expected));
    }

    try slot.setUpstreamCandidates(std.testing.allocator, &candidates);
    try std.testing.expect(slot.upstream_candidates_heap != null);
    try std.testing.expectEqual(@as(usize, 5), slot.upstreamCandidates().len);
    for (slot.upstreamCandidates(), candidates) |actual, expected| {
        try std.testing.expect(net.exactAddressEql(actual, expected));
    }

    try slot.setUpstreamCandidates(std.testing.allocator, candidates[0..1]);
    try std.testing.expect(slot.upstream_candidates_heap == null);
    try std.testing.expectEqual(@as(usize, 1), slot.upstreamCandidates().len);

    try slot.setUpstreamCandidates(std.testing.allocator, &.{});
    try std.testing.expectEqual(@as(usize, 0), slot.upstreamCandidates().len);
}

test "candidate traversal preserves order across 255 256 and 257 addresses" {
    var candidates: [257]net.Address = undefined;
    for (&candidates, 0..) |*candidate, index| {
        candidate.* = net.ip4(.{ 192, 0, 2, 1 }, @intCast(1000 + index));
    }
    var slot = ConnectionSlot{};
    defer slot.clearUpstreamCandidates(std.testing.allocator);
    for ([_]usize{ 255, 256, 257 }) |count| {
        try slot.setUpstreamCandidates(std.testing.allocator, candidates[0..count]);
        for (candidates[0..count]) |expected| {
            const actual = slot.takeNextUpstreamCandidate() orelse return error.TestUnexpectedResult;
            try std.testing.expect(net.exactAddressEql(expected, actual));
        }
        try std.testing.expect(slot.takeNextUpstreamCandidate() == null);
        try std.testing.expect(slot.takeNextUpstreamCandidate() == null);
        try std.testing.expectEqual(count, slot.upstream_candidate_next);
    }
    slot.clearUpstreamCandidates(std.testing.allocator);
    try std.testing.expect(slot.takeNextUpstreamCandidate() == null);
}

test "DRS disabled skips ramp and uses full TLS record size" {
    var drs = DynamicRecordSizer.init(false);
    try std.testing.expectEqual(DynamicRecordSizer.full_size, drs.nextRecordSize());
    for (0..32) |_| drs.recordSent();
    try std.testing.expectEqual(DynamicRecordSizer.full_size, drs.nextRecordSize());
}

test "DRS enabled ramps" {
    var drs = DynamicRecordSizer.init(true);
    for (0..8) |_| {
        try std.testing.expectEqual(@as(usize, 1369), drs.nextRecordSize());
        drs.recordSent();
    }
    try std.testing.expectEqual(DynamicRecordSizer.full_size, drs.nextRecordSize());
    const records_at_ramp = drs.records_sent;
    drs.recordSent();
    try std.testing.expectEqual(records_at_ramp, drs.records_sent);
}

test "handshakeInProgress - phases" {
    var slot: ConnectionSlot = undefined;

    const hs_phases = [_]ConnectionPhase{
        .reading_web_prefix,
        .reading_tls_header,
        .reading_direct_obfuscated_handshake,
        .reading_client_hello_body,
        .writing_server_hello_first,
        .desync_wait,
        .writing_server_hello_rest,
        .reading_mtproto_tls_header,
        .reading_mtproto_tls_body,
        .connecting_upstream,
        .writing_dc_nonce,
        .middle_proxy_handshake,
    };
    for (hs_phases) |phase| {
        slot.phase = phase;
        try std.testing.expect(slot.handshakeInProgress());
    }

    // Non-handshake phases
    slot.phase = .idle;
    try std.testing.expect(!slot.handshakeInProgress());
    slot.phase = .relaying;
    try std.testing.expect(!slot.handshakeInProgress());
    slot.phase = .mask_relaying;
    try std.testing.expect(!slot.handshakeInProgress());
}
