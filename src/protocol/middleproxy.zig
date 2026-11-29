const std = @import("std");
const net = @import("../net_helpers.zig");
const limits = @import("../proxy/limits.zig");
const crypto = @import("../crypto/crypto.zig");
const constants = @import("constants.zig");

fn secureFree(allocator: std.mem.Allocator, buf: []u8) void {
    std.crypto.secureZero(u8, buf);
    allocator.free(buf);
}

/// MiddleProxy KDF input is a 16-byte IP (IPv4 mapped to IPv6) followed by
/// a native port encoded as a little-endian u32, not sockaddr bytes.
fn addressKdfInput(addr: net.Address) [20]u8 {
    var out: [20]u8 = undefined;
    const mapped = std.Io.net.Ip6Address.fromAny(addr);
    @memcpy(out[0..16], &mapped.bytes);
    std.mem.writeInt(u32, out[16..20], addr.getPort(), .little);
    return out;
}

test "middle proxy KDF address serialization is endian explicit" {
    const v4 = addressKdfInput(net.ip4(.{ 10, 20, 30, 40 }, 0x1234));
    const expected_v4 = @as([10]u8, @splat(0)) ++ [_]u8{ 0xff, 0xff, 10, 20, 30, 40, 0x34, 0x12, 0, 0 };
    try std.testing.expectEqualSlices(u8, &expected_v4, &v4);

    const v6_bytes = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const v6 = addressKdfInput(net.ip6(v6_bytes, 0x1234, 0x55, 3));
    try std.testing.expectEqualSlices(u8, &v6_bytes, v6[0..16]);
    try std.testing.expectEqualSlices(u8, &.{ 0x34, 0x12, 0, 0 }, v6[16..20]);
}

pub const proxy_secret = [128]u8{
    0xc4, 0xf9, 0xfa, 0xca, 0x96, 0x78, 0xe6, 0xbb, 0x48, 0xad, 0x6c, 0x7e, 0x2c, 0xe5, 0xc0, 0xd2,
    0x44, 0x30, 0x64, 0x5d, 0x55, 0x4a, 0xdd, 0xeb, 0x55, 0x41, 0x9e, 0x03, 0x4d, 0xa6, 0x27, 0x21,
    0xd0, 0x46, 0xea, 0xab, 0x6e, 0x52, 0xab, 0x14, 0xa9, 0x5a, 0x44, 0x3e, 0xcf, 0xb3, 0x46, 0x3e,
    0x79, 0xa0, 0x5a, 0x66, 0x61, 0x2a, 0xdf, 0x9c, 0xae, 0xda, 0x8b, 0xe9, 0xa8, 0x0d, 0xa6, 0x98,
    0x6f, 0xb0, 0xa6, 0xff, 0x38, 0x7a, 0xf8, 0x4d, 0x88, 0xef, 0x3a, 0x64, 0x13, 0x71, 0x3e, 0x5c,
    0x33, 0x77, 0xf6, 0xe1, 0xa3, 0xd4, 0x7d, 0x99, 0xf5, 0xe0, 0xc5, 0x6e, 0xec, 0xe8, 0xf0, 0x5c,
    0x54, 0xc4, 0x90, 0xb0, 0x79, 0xe3, 0x1b, 0xef, 0x82, 0xff, 0x0e, 0xe8, 0xf2, 0xb0, 0xa3, 0x27,
    0x56, 0xd2, 0x49, 0xc5, 0xf2, 0x12, 0x69, 0x81, 0x6c, 0xb7, 0x06, 0x1b, 0x26, 0x5d, 0xb2, 0x12,
};

pub const rpc_proxy_req = [_]u8{ 0xee, 0xf1, 0xce, 0x36 };
pub const rpc_proxy_ans = [_]u8{ 0x0d, 0xda, 0x03, 0x44 };
pub const rpc_simple_ack = [_]u8{ 0x9b, 0x40, 0xac, 0x3b };
pub const rpc_close_ext = [_]u8{ 0xa2, 0x34, 0xb6, 0x5e };

pub const rpc_handshake = [_]u8{ 0xf5, 0xee, 0x82, 0x76 };
pub const rpc_nonce_req = [_]u8{ 0xaa, 0x87, 0xcb, 0x7a };
pub const rpc_crypto_aes = [_]u8{ 0x01, 0x00, 0x00, 0x00 };

pub const Flag = struct {
    pub const not_encrypted: u32 = 0x2;
    pub const has_ad_tag: u32 = 0x8;
    pub const magic: u32 = 0x1000;
    pub const extmode2: u32 = 0x20000;
    pub const pad: u32 = 0x8000000;
    pub const dropped: u32 = 0x10000000;
    pub const intermediate: u32 = 0x20000000;
    pub const abridged: u32 = 0x40000000;
    pub const quickack: u32 = 0x80000000;
};

pub fn getAesKeyAndIv(
    nonce_srv: *const [16]u8,
    nonce_clt: *const [16]u8,
    clt_ts: *const [4]u8,
    srv_ip: ?*const [4]u8,
    clt_port: *const [2]u8,
    purpose: []const u8,
    clt_ip: ?*const [4]u8,
    srv_port: *const [2]u8,
    secret: []const u8,
    clt_ipv6: ?*const [16]u8,
    srv_ipv6: ?*const [16]u8,
) !struct { [32]u8, [16]u8 } {
    var s_buf: [512]u8 = undefined;
    defer std.crypto.secureZero(u8, &s_buf);
    var s_len: usize = 0;

    if ((clt_ipv6 == null) != (srv_ipv6 == null)) return error.IncompleteIpv6Pair;
    const ipv6_len: usize = if (clt_ipv6 != null) 32 else 0;
    const fixed_len: usize = 16 + 16 + 4 + 4 + 2 + 4 + 2 + 16 + ipv6_len + 16;
    if (purpose.len > s_buf.len - fixed_len or secret.len > s_buf.len - fixed_len - purpose.len) {
        return error.KdfInputTooLong;
    }

    const empty_ip4: [4]u8 = @splat(0);
    const srv_ip_bytes = if (srv_ip) |ip| ip else &empty_ip4;
    const clt_ip_bytes = if (clt_ip) |ip| ip else &empty_ip4;

    // nonce_srv + nonce_clt + clt_ts + srv_ip + clt_port + purpose + clt_ip + srv_port
    @memcpy(s_buf[s_len .. s_len + 16], nonce_srv);
    s_len += 16;
    @memcpy(s_buf[s_len .. s_len + 16], nonce_clt);
    s_len += 16;
    @memcpy(s_buf[s_len .. s_len + 4], clt_ts);
    s_len += 4;
    @memcpy(s_buf[s_len .. s_len + 4], srv_ip_bytes);
    s_len += 4;
    @memcpy(s_buf[s_len .. s_len + 2], clt_port);
    s_len += 2;
    @memcpy(s_buf[s_len .. s_len + purpose.len], purpose);
    s_len += purpose.len;
    @memcpy(s_buf[s_len .. s_len + 4], clt_ip_bytes);
    s_len += 4;
    @memcpy(s_buf[s_len .. s_len + 2], srv_port);
    s_len += 2;

    @memcpy(s_buf[s_len .. s_len + secret.len], secret);
    s_len += secret.len;
    @memcpy(s_buf[s_len .. s_len + 16], nonce_srv);
    s_len += 16;

    if (clt_ipv6 != null and srv_ipv6 != null) {
        @memcpy(s_buf[s_len .. s_len + 16], clt_ipv6.?);
        s_len += 16;
        @memcpy(s_buf[s_len .. s_len + 16], srv_ipv6.?);
        s_len += 16;
    }

    @memcpy(s_buf[s_len .. s_len + 16], nonce_clt);
    s_len += 16;

    const s = s_buf[0..s_len];

    var md5_all = crypto.md5(s[1..]);
    defer std.crypto.secureZero(u8, &md5_all);
    var sha1_all = crypto.sha1(s);
    defer std.crypto.secureZero(u8, &sha1_all);

    var key: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    @memcpy(key[0..12], md5_all[0..12]);
    @memcpy(key[12..32], sha1_all[0..20]);

    var iv = crypto.md5(s[2..]);
    defer std.crypto.secureZero(u8, &iv);

    return .{ key, iv };
}

pub const MiddleProxyContext = struct {
    allocator: std.mem.Allocator,
    encryptor: crypto.AesCbcEncryptor,
    decryptor: crypto.AesCbcDecryptor,
    seq_no: i32 = -2,
    read_seq_no: i32 = 0,
    conn_id: [8]u8,
    remote_ip_port: [20]u8,
    our_ip_port: [20]u8,
    proto_tag: constants.ProtoTag,
    ad_tag: ?[16]u8 = null,

    // For S2C chunk parser
    s2c_buf: []u8,
    s2c_len: usize = 0,
    s2c_decrypted_len: usize = 0,
    s2c_small_drains: u8 = 0,
    s2c_closed: bool = false,
    /// Set only while parsing an RPC_PROXY_ANS frame so relay error logs can
    /// include the advisory flags without exposing payload or secret data.
    diagnostic_proxy_ans_flags: ?u32 = null,
    /// A forward-compatible flag combination that the old strict validator
    /// would have rejected. Report each distinct value once per connection.
    diagnostic_unexpected_proxy_ans_flags: ?u32 = null,
    reported_unexpected_proxy_ans_flags: ?u32 = null,

    // For C2S fragment parsing
    c2s_buf: []u8,
    c2s_len: usize = 0,
    c2s_small_drains: u8 = 0,

    buffer_limit: usize,

    pub const default_stream_buffer_size: usize = 128 * 1024;
    pub const initial_stream_buffer_size: usize =
        limits.middle_proxy_initial_stream_buffer_bytes;
    pub const shrink_stream_buffer_threshold: usize = initial_stream_buffer_size * 4;
    pub const retained_stream_buffer_limit: usize = initial_stream_buffer_size * 8;
    const small_drains_before_shrink: u8 = 16;
    pub const max_stream_buffer_size: usize = limits.middle_proxy_stream_buffer_cap_bytes;
    pub const min_client_payload_size: usize = 20;
    const C2sPayloadInfo = struct {
        actual_len: usize,
        is_plain: bool,
    };

    pub fn init(
        allocator: std.mem.Allocator,
        encryptor: anytype,
        decryptor: anytype,
        conn_id: [8]u8,
        initial_seq_no: i32,
        remote_addr: net.Address,
        our_addr: net.Address,
        proto_tag: constants.ProtoTag,
        ad_tag: ?[16]u8,
    ) !MiddleProxyContext {
        return initWithBuffer(
            allocator,
            encryptor,
            decryptor,
            conn_id,
            initial_seq_no,
            remote_addr,
            our_addr,
            proto_tag,
            ad_tag,
            default_stream_buffer_size,
        );
    }

    pub fn initWithBuffer(
        allocator: std.mem.Allocator,
        encryptor: anytype,
        decryptor: anytype,
        conn_id: [8]u8,
        initial_seq_no: i32,
        remote_addr: net.Address,
        our_addr: net.Address,
        proto_tag: constants.ProtoTag,
        ad_tag: ?[16]u8,
        buffer_size: usize,
    ) !MiddleProxyContext {
        const buffer_limit = @min(@max(buffer_size, initial_stream_buffer_size), max_stream_buffer_size);
        const initial_buffer_size = @min(buffer_limit, initial_stream_buffer_size);

        const rip = addressKdfInput(remote_addr);
        const oip = addressKdfInput(our_addr);

        const s2c_buf = try allocator.alloc(u8, initial_buffer_size);
        errdefer allocator.free(s2c_buf);

        const c2s_buf = try allocator.alloc(u8, initial_buffer_size);
        errdefer allocator.free(c2s_buf);

        return .{
            .allocator = allocator,
            .encryptor = normalizeEncryptor(encryptor),
            .decryptor = normalizeDecryptor(decryptor),
            .seq_no = initial_seq_no,
            .read_seq_no = 0,
            .conn_id = conn_id,
            .remote_ip_port = rip,
            .our_ip_port = oip,
            .proto_tag = proto_tag,
            .ad_tag = ad_tag,
            .s2c_buf = s2c_buf,
            .c2s_buf = c2s_buf,
            .buffer_limit = buffer_limit,
        };
    }

    fn normalizeEncryptor(value: anytype) crypto.AesCbcEncryptor {
        if (comptime @TypeOf(value) == crypto.AesCbcEncryptor) return value;
        if (comptime @TypeOf(value) == crypto.AesCbc) return value.intoEncryptor();
        @compileError("expected an AES-CBC encryptor");
    }

    fn normalizeDecryptor(value: anytype) crypto.AesCbcDecryptor {
        if (comptime @TypeOf(value) == crypto.AesCbcDecryptor) return value;
        if (comptime @TypeOf(value) == crypto.AesCbc) return value.intoDecryptor();
        @compileError("expected an AES-CBC decryptor");
    }

    pub fn deinit(self: *MiddleProxyContext) void {
        self.encryptor.wipe();
        self.decryptor.wipe();
        secureFree(self.allocator, self.s2c_buf);
        secureFree(self.allocator, self.c2s_buf);
        std.crypto.secureZero(u8, &self.conn_id);
        std.crypto.secureZero(u8, &self.remote_ip_port);
        std.crypto.secureZero(u8, &self.our_ip_port);
        if (self.ad_tag) |*tag| std.crypto.secureZero(u8, tag);
        self.s2c_len = 0;
        self.s2c_decrypted_len = 0;
        self.c2s_len = 0;
    }

    fn nextBufferCapacity(current_capacity: usize, min_capacity: usize, limit: usize) usize {
        var next = current_capacity;
        while (next < min_capacity) {
            if (next >= limit / 2) return limit;
            next *= 2;
        }
        return next;
    }

    fn ensureC2sCapacity(self: *MiddleProxyContext, min_capacity: usize) !void {
        if (min_capacity > initial_stream_buffer_size) self.c2s_small_drains = 0;
        if (self.c2s_buf.len >= min_capacity) return;
        const next_capacity = nextBufferCapacity(self.c2s_buf.len, min_capacity, self.buffer_limit);
        const next = try self.allocator.alloc(u8, next_capacity);
        @memcpy(next[0..self.c2s_len], self.c2s_buf[0..self.c2s_len]);
        secureFree(self.allocator, self.c2s_buf);
        self.c2s_buf = next;
    }

    fn ensureS2cCapacity(self: *MiddleProxyContext, min_capacity: usize) !void {
        if (min_capacity > initial_stream_buffer_size) self.s2c_small_drains = 0;
        if (self.s2c_buf.len >= min_capacity) return;
        const next_capacity = nextBufferCapacity(self.s2c_buf.len, min_capacity, self.buffer_limit + limits.middle_proxy_cbc_lookahead_bytes);
        const next = try self.allocator.alloc(u8, next_capacity);
        @memcpy(next[0..self.s2c_len], self.s2c_buf[0..self.s2c_len]);
        secureFree(self.allocator, self.s2c_buf);
        self.s2c_buf = next;
    }

    pub fn c2sAtFrameBoundary(self: *const MiddleProxyContext) bool {
        return self.c2s_len == 0;
    }

    pub fn s2cAtFrameBoundary(self: *const MiddleProxyContext) bool {
        return self.s2c_len == 0 and self.s2c_decrypted_len == 0;
    }

    fn shouldShrink(capacity: usize, small_pass: bool, small_drains: *u8) bool {
        if (capacity <= shrink_stream_buffer_threshold or !small_pass) {
            small_drains.* = 0;
        } else {
            small_drains.* +|= 1;
        }
        if (capacity > retained_stream_buffer_limit or small_drains.* >= small_drains_before_shrink) {
            // Back off another full small-traffic interval if the optional alloc fails.
            small_drains.* = 0;
            return true;
        }
        return false;
    }

    fn shrinkC2sIfIdle(self: *MiddleProxyContext, small_pass: bool) void {
        if (self.c2s_len != 0) return;
        if (!shouldShrink(self.c2s_buf.len, small_pass, &self.c2s_small_drains)) return;
        const next = self.allocator.alloc(u8, initial_stream_buffer_size) catch return;
        secureFree(self.allocator, self.c2s_buf);
        self.c2s_buf = next;
    }

    fn shrinkS2cIfIdle(self: *MiddleProxyContext, small_pass: bool) void {
        if (self.s2c_len != 0) return;
        if (!shouldShrink(self.s2c_buf.len, small_pass, &self.s2c_small_drains)) return;
        const next = self.allocator.alloc(u8, initial_stream_buffer_size) catch return;
        secureFree(self.allocator, self.s2c_buf);
        self.s2c_buf = next;
    }

    fn c2sFrameEncryptedLen(self: *const MiddleProxyContext, client_payload_len: usize) usize {
        const extra_len: usize = if (self.ad_tag != null) 28 else 0;
        const frame_total_len = 68 + extra_len + client_payload_len;
        const padding_needed = (16 - (frame_total_len % 16)) % 16;
        return frame_total_len + padding_needed;
    }

    fn firstEightAllZero(payload: []const u8) bool {
        std.debug.assert(payload.len >= 8);
        for (payload[0..8]) |b| {
            if (b != 0) return false;
        }
        return true;
    }

    fn plainMtprotoActualPayloadLen(frame_payload_len: usize, message_data_len: u32) !usize {
        const actual_len = std.math.add(usize, 20, @as(usize, message_data_len)) catch {
            return error.InvalidPayloadLength;
        };
        if (actual_len > frame_payload_len) return error.InvalidPayloadLength;
        if (frame_payload_len - actual_len > 15) return error.InvalidPayloadLength;
        return actual_len;
    }

    fn encryptedMtprotoActualPayloadLen(frame_payload_len: usize) !usize {
        if (frame_payload_len < 24) return error.InvalidPayloadLength;

        const padding_len = (frame_payload_len - 24) & 15;
        const actual_len = frame_payload_len - padding_len;
        if ((actual_len & 3) != 0) return error.InvalidPayloadLength;
        return actual_len;
    }

    fn securePayloadInfo(payload: []const u8) !C2sPayloadInfo {
        if (payload.len >= 20 and firstEightAllZero(payload)) {
            const message_data_len = std.mem.readInt(u32, payload[16..20], .little);
            if (plainMtprotoActualPayloadLen(payload.len, message_data_len)) |actual_len| {
                return .{ .actual_len = actual_len, .is_plain = true };
            } else |_| {}
        }
        return .{ .actual_len = try encryptedMtprotoActualPayloadLen(payload.len), .is_plain = false };
    }

    fn validateC2sPayloadLength(self: *const MiddleProxyContext, header_len: usize, payload_len: usize) !void {
        if (payload_len < min_client_payload_size or
            (self.proto_tag != .secure and (payload_len & 3) != 0))
        {
            return error.InvalidPayloadLength;
        }
        if (header_len > self.buffer_limit or payload_len > self.buffer_limit - header_len) {
            return error.MiddleProxyBufferOverflow;
        }
    }

    pub fn requiredC2sScratchCapacity(self: *const MiddleProxyContext, client_data: []const u8) !usize {
        const total_input_len = try std.math.add(usize, self.c2s_len, client_data.len);
        // c2s_buf contains at most one incomplete frame: every complete frame is
        // consumed before encapsulateC2S returns. Bound new complete frames from
        // the incoming chunk without walking their headers a second time.
        const min_wire_frame_len = min_client_payload_size + 1;
        const max_new_frames = 1 + client_data.len / min_wire_frame_len;
        const max_frame_overhead: usize = 68 + 28 + 15;
        const overhead = try std.math.mul(usize, max_new_frames, max_frame_overhead);
        return try std.math.add(usize, total_input_len, overhead);
    }

    /// Takes arbitrary bytes from the client stream, wraps them in RPC_PROXY_REQ,
    /// frames them into MTProtoFrame(s), encrypts with AES-CBC, and stores them in `out_buf`.
    /// Returns the number of bytes written to `out_buf` (which must be sent to the DC).
    pub fn encapsulateC2S(self: *MiddleProxyContext, client_data: []const u8, out_buf: []u8) ![]const u8 {
        const total_input_len = try std.math.add(usize, self.c2s_len, client_data.len);
        var remaining = client_data;
        var written: usize = 0;
        while (remaining.len > 0) {
            const take = @min(remaining.len, self.buffer_limit - self.c2s_len);
            if (take == 0) return error.MiddleProxyBufferOverflow;
            written += (try self.encapsulateC2sChunk(remaining[0..take], out_buf[written..])).len;
            remaining = remaining[take..];
        }
        if (self.c2s_len < total_input_len) self.shrinkC2sIfIdle(total_input_len <= initial_stream_buffer_size);
        return out_buf[0..written];
    }

    /// Consume complete frames before appending the next bounded input portion.
    fn encapsulateC2sChunk(self: *MiddleProxyContext, client_data: []const u8, out_buf: []u8) ![]const u8 {
        const total_input_len = self.c2s_len + client_data.len;
        try self.ensureC2sCapacity(total_input_len);
        @memcpy(self.c2s_buf[self.c2s_len .. self.c2s_len + client_data.len], client_data);
        self.c2s_len += client_data.len;

        var pos: usize = 0;
        var total_written: usize = 0;

        while (pos < self.c2s_len) {
            var payload_len: usize = 0;
            var header_len: usize = 0;
            var is_quickack: bool = false; // 1. Track QuickAck per-packet

            switch (self.proto_tag) {
                .abridged => {
                    if (self.c2s_len - pos < 1) break;
                    const first: u8 = self.c2s_buf[pos];
                    is_quickack = (first & 0x80) != 0; // Extract QuickAck

                    const len_val = first & 0x7F;
                    if (len_val < 127) {
                        header_len = 1;
                        payload_len = @as(usize, len_val) * 4;
                    } else {
                        if (self.c2s_len - pos < 4) break;
                        header_len = 4;
                        payload_len = std.mem.readInt(u32, self.c2s_buf[pos..][0..4], .little) >> 8;
                        payload_len *= 4;
                    }
                },
                .intermediate, .secure => {
                    if (self.c2s_len - pos < 4) break;
                    header_len = 4;
                    var len_u32 = std.mem.readInt(u32, self.c2s_buf[pos..][0..4], .little);
                    is_quickack = (len_u32 & 0x80000000) != 0; // Extract QuickAck
                    len_u32 &= 0x7FFFFFFF;
                    payload_len = len_u32;
                },
            }

            try self.validateC2sPayloadLength(header_len, payload_len);

            if (self.c2s_len - pos < header_len + payload_len) {
                break; // Need more data
            }

            var actual_payload_len = payload_len;
            var is_plain = false;
            if (self.proto_tag == .secure) {
                const info = try securePayloadInfo(
                    self.c2s_buf[pos + header_len .. pos + header_len + payload_len],
                );
                actual_payload_len = info.actual_len;
                is_plain = info.is_plain;
            }

            const payload = self.c2s_buf[pos + header_len .. pos + header_len + actual_payload_len];

            // 3. Pass is_quickack to the encapsulator
            const written = try self.encapsulateSingleMessageC2SWithPlainFlag(payload, is_quickack, is_plain or self.proto_tag != .secure, out_buf[total_written..]);
            total_written += written;

            // Note: Advance `pos` by the FULL payload_len so we safely consume/discard the padding bytes
            pos += header_len + payload_len;
        }

        if (pos > 0) {
            const remaining = self.c2s_len - pos;
            if (remaining > 0) {
                @memmove(self.c2s_buf[0..remaining], self.c2s_buf[pos..self.c2s_len]);
            }
            self.c2s_len = remaining;
        }

        return out_buf[0..total_written];
    }

    pub fn requiredS2cScratchCapacity(self: *const MiddleProxyContext, dc_chunk: []const u8) !usize {
        return std.math.add(usize, self.s2c_len, dc_chunk.len);
    }

    pub fn encapsulateSingleMessageC2S(self: *MiddleProxyContext, client_data: []const u8, is_quickack: bool, out_buf: []u8) !usize {
        return self.encapsulateSingleMessageC2SWithPlainFlag(client_data, is_quickack, true, out_buf);
    }

    fn encapsulateSingleMessageC2SWithPlainFlag(self: *MiddleProxyContext, client_data: []const u8, is_quickack: bool, allow_plain_detection: bool, out_buf: []u8) !usize {
        // MiddleProxy CBC padding is encoded as complete 4-byte NOOP markers.
        // An unaligned inner payload cannot be padded to a 16-byte AES block
        // without writing a partial marker outside the advertised frame.
        if ((client_data.len & 3) != 0) return error.InvalidPayloadLength;

        var flags = Flag.magic | Flag.extmode2;
        if (self.ad_tag != null) {
            flags |= Flag.has_ad_tag;
        }
        switch (self.proto_tag) {
            .abridged => flags |= Flag.abridged,
            .intermediate => flags |= Flag.intermediate,
            .secure => flags |= Flag.intermediate | Flag.pad,
        }

        if (is_quickack) flags |= 0x80000000; // Flag.quickack

        // Check if plain (no obfuscation)
        var all_zeros = true;
        const check_len = @min(8, client_data.len);
        for (client_data[0..check_len]) |b| {
            if (b != 0) all_zeros = false;
        }
        if (allow_plain_detection and all_zeros and client_data.len >= 8) flags |= Flag.not_encrypted;

        // Write directly into out_buf to avoid fixed-size stack buffer overflow
        // on large client packets.
        const extra_len: usize = if (self.ad_tag != null) 28 else 0;
        const rpc_len = 56 + extra_len + client_data.len;
        const frame_total_len = rpc_len + 12;
        const padding_needed = (16 - (frame_total_len % 16)) % 16;
        const encrypted_len = frame_total_len + padding_needed;
        if (out_buf.len < encrypted_len) return error.OutBufOverflow;

        var out_len: usize = 0;
        std.mem.writeInt(u32, out_buf[out_len..][0..4], @intCast(frame_total_len), .little);
        out_len += 4;
        std.mem.writeInt(i32, out_buf[out_len..][0..4], self.seq_no, .little);
        out_len += 4;
        self.seq_no = self.seq_no +% 1;

        @memcpy(out_buf[out_len .. out_len + 4], &rpc_proxy_req);
        out_len += 4;
        std.mem.writeInt(u32, out_buf[out_len..][0..4], flags, .little);
        out_len += 4;
        @memcpy(out_buf[out_len .. out_len + 8], &self.conn_id);
        out_len += 8;
        @memcpy(out_buf[out_len .. out_len + 20], &self.remote_ip_port);
        out_len += 20;
        @memcpy(out_buf[out_len .. out_len + 20], &self.our_ip_port);
        out_len += 20;

        if (self.ad_tag) |*ad_tag| {
            const extra_size: u32 = 24;
            std.mem.writeInt(u32, out_buf[out_len..][0..4], extra_size, .little);
            out_len += 4;

            const proxy_tag = [_]u8{ 0xae, 0x26, 0x1e, 0xdb };
            @memcpy(out_buf[out_len .. out_len + 4], &proxy_tag);
            out_len += 4;

            out_buf[out_len] = 16;
            out_len += 1;

            @memcpy(out_buf[out_len .. out_len + 16], ad_tag);
            out_len += 16;

            const aligner = [_]u8{ 0x00, 0x00, 0x00 };
            @memcpy(out_buf[out_len .. out_len + 3], &aligner);
            out_len += 3;
        }

        @memcpy(out_buf[out_len .. out_len + client_data.len], client_data);
        out_len += client_data.len;

        // CRC32 of length + seq + payload (which starts at out_buf[0])
        const checksum = crc32(out_buf[0..out_len]);
        std.mem.writeInt(u32, out_buf[out_len..][0..4], checksum, .little);
        out_len += 4;

        // AES CBC Padding requires NO-OP length markers (0x04000000)
        var i: usize = 0;
        while (i < padding_needed) : (i += 4) {
            std.mem.writeInt(u32, out_buf[out_len + i ..][0..4], 4, .little);
        }
        out_len += padding_needed;

        std.debug.assert(out_len == encrypted_len);

        try self.encryptor.encryptInPlace(out_buf[0..out_len]);
        return out_len;
    }

    /// Takes raw AES-CBC bytes from DC, decrypts them block by block, parses MTProtoFrames,
    /// strips RPC_PROXY_ANS, and writes the inner payload into `out_buf`.
    /// RPC_CLOSE_EXT sets `s2c_closed` and returns all payload preceding it.
    pub fn decapsulateS2C(self: *MiddleProxyContext, dc_chunk: []const u8, out_buf: []u8) ![]u8 {
        self.diagnostic_proxy_ans_flags = null;
        self.diagnostic_unexpected_proxy_ans_flags = null;
        const total_input_len = try std.math.add(usize, self.s2c_len, dc_chunk.len);
        var remaining = dc_chunk;
        var written: usize = 0;
        while (remaining.len > 0 and !self.s2c_closed) {
            // Frames need not start on a CBC boundary. At most 15 bytes beyond
            // the frame cap are needed to decrypt the block containing its end.
            const space = self.buffer_limit + limits.middle_proxy_cbc_lookahead_bytes - self.s2c_len;
            const take = @min(remaining.len, space);
            if (take == 0) return error.MiddleProxyBufferOverflow;
            written += (try self.decapsulateS2cChunk(remaining[0..take], out_buf[written..])).len;
            remaining = remaining[take..];
        }
        if (self.s2c_len < total_input_len) self.shrinkS2cIfIdle(total_input_len <= initial_stream_buffer_size);
        return out_buf[0..written];
    }

    fn decapsulateS2cChunk(self: *MiddleProxyContext, dc_chunk: []const u8, out_buf: []u8) ![]u8 {
        const total_input_len = self.s2c_len + dc_chunk.len;
        try self.ensureS2cCapacity(total_input_len);
        @memcpy(self.s2c_buf[self.s2c_len .. self.s2c_len + dc_chunk.len], dc_chunk);
        self.s2c_len += dc_chunk.len;

        // Decrypt any newly arrived full 16-byte blocks in one batch.
        const undec_len = self.s2c_len - self.s2c_decrypted_len;
        const decrypt_len = undec_len - (undec_len % 16);
        if (decrypt_len > 0) {
            const start = self.s2c_decrypted_len;
            const end = start + decrypt_len;
            try self.decryptor.decryptInPlace(self.s2c_buf[start..end]);
            self.s2c_decrypted_len = end;
        }

        var out_pos: usize = 0;
        var parse_pos: usize = 0;

        // Parse fully decrypted MTProto frames.
        // Mirrors telemt behavior: parse by frame_len, treat 0x04 words as NO-OP,
        // keep decrypt stream running continuously across arbitrary read boundaries.
        while (self.s2c_decrypted_len - parse_pos >= 4) {
            self.diagnostic_proxy_ans_flags = null;
            const frame_len = std.mem.readInt(u32, self.s2c_buf[parse_pos..][0..4], .little);

            // MTProto CBC stream may contain standalone NO-OP padding words
            // (0x04 00 00 00). Python reference reader skips them.
            if (frame_len == 4) {
                parse_pos += 4;
                continue;
            }

            if (frame_len < 12 or frame_len > self.buffer_limit) {
                // AES-CBC decryption is stateful across records, so dropping the current
                // window without rewinding the chaining IV cannot produce a safe resync.
                // Fail closed instead of continuing with corrupted stream state.
                return error.BadMiddleProxyFrameLen;
            }

            if (self.s2c_decrypted_len - parse_pos < frame_len) {
                break; // Not enough decrypted data yet
            }

            const frame_end = parse_pos + frame_len;
            const expected_checksum = std.mem.readInt(u32, self.s2c_buf[frame_end - 4 ..][0..4], .little);
            const computed_checksum = crc32(self.s2c_buf[parse_pos .. frame_end - 4]);
            if (expected_checksum != computed_checksum) return error.BadMiddleProxyChecksum;

            const frame_seq_no = std.mem.readInt(i32, self.s2c_buf[parse_pos + 4 ..][0..4], .little);
            if (frame_seq_no != self.read_seq_no) return error.BadMiddleProxySeqNo;
            self.read_seq_no = self.read_seq_no +% 1;

            // Payload is after Length (4) and SeqNo (4), and before CRC32 (4)
            const payload = self.s2c_buf[parse_pos + 8 .. frame_end - 4];

            if (payload.len >= 4 and std.mem.eql(u8, payload[0..4], &rpc_simple_ack)) {
                // RPC_SIMPLE_ACK format: type(4) + conn_id(8) + confirm(4)
                if (payload.len != 16) return error.BadMiddleProxyPayload;
                if (!std.mem.eql(u8, payload[4..12], &self.conn_id)) return error.BadMiddleProxyConnId;
                const confirm = payload[12..16];
                if (out_pos + confirm.len > out_buf.len) return error.OutBufOverflow;
                const confirm_value = std.mem.readInt(u32, confirm, .little);
                std.mem.writeInt(
                    u32,
                    out_buf[out_pos..][0..4],
                    confirm_value,
                    if (self.proto_tag == .abridged) .big else .little,
                );
                out_pos += confirm.len;
            } else if (payload.len >= 4 and std.mem.eql(u8, payload[0..4], &rpc_close_ext)) {
                if (payload.len != 12) return error.BadMiddleProxyPayload;
                if (!std.mem.eql(u8, payload[4..12], &self.conn_id)) return error.BadMiddleProxyConnId;
                self.s2c_closed = true;
                self.s2c_len = 0;
                self.s2c_decrypted_len = 0;
                return out_buf[0..out_pos];
            } else if (payload.len >= 4 and std.mem.eql(u8, payload[0..4], &rpc_proxy_ans)) {
                // RPC_PROXY_ANS format: type(4) + flags(4) + conn_id(8) + conn_data
                if (payload.len < 16) return error.BadMiddleProxyPayload;
                const flags = std.mem.readInt(u32, payload[4..8], .little);
                self.diagnostic_proxy_ans_flags = flags;
                const already_reported = if (self.reported_unexpected_proxy_ans_flags) |reported|
                    reported == flags
                else
                    false;
                if (!proxyAnsFlagsMatchRequestTransport(flags, self.proto_tag, self.ad_tag != null) and !already_reported) {
                    self.diagnostic_unexpected_proxy_ans_flags = flags;
                    self.reported_unexpected_proxy_ans_flags = flags;
                }
                try validateProxyAnsFlags(flags);
                if (!std.mem.eql(u8, payload[8..16], &self.conn_id)) return error.BadMiddleProxyConnId;
                const conn_data = payload[16..];

                var pad_len: usize = 0;
                var pad_buf: [3]u8 = undefined;
                // Padded intermediate carries no padding length: the receiver recovers the
                // payload by truncating the declared length down to a multiple of 4, just
                // as the c2s path above does. MTProto bodies are already 4-aligned, so only
                // 0..3 bytes survive that round trip. Wider padding leaves random garbage
                // attached to the message and makes the client reject its encrypted hash.
                // Do not add padding to an unexpectedly unaligned body.
                if (self.proto_tag == .secure and conn_data.len % 4 == 0) {
                    pad_len = crypto.randomRange(usize, pad_buf.len + 1);
                    if (pad_len > 0) {
                        crypto.randomBytes(pad_buf[0..pad_len]);
                    }
                }

                var header_len: usize = 0;
                var header_buf: [4]u8 = undefined;

                switch (self.proto_tag) {
                    .abridged => {
                        // Abridged length is encoded in 32-bit words. Never
                        // truncate a malformed byte length from the upstream.
                        if ((conn_data.len & 3) != 0) return error.BadMiddleProxyPayload;
                        const len_div_4: usize = conn_data.len / 4;
                        if (len_div_4 < 127) {
                            header_buf[0] = @intCast(len_div_4);
                            header_len = 1;
                        } else {
                            header_buf[0] = 127;
                            header_buf[1] = @truncate(len_div_4);
                            header_buf[2] = @truncate(len_div_4 >> 8);
                            header_buf[3] = @truncate(len_div_4 >> 16);
                            header_len = 4;
                        }
                    },
                    .intermediate, .secure => {
                        std.mem.writeInt(u32, header_buf[0..4], @intCast(conn_data.len + pad_len), .little);
                        header_len = 4;
                    },
                }

                if (out_pos + header_len + conn_data.len + pad_len > out_buf.len) return error.OutBufOverflow;

                @memcpy(out_buf[out_pos .. out_pos + header_len], header_buf[0..header_len]);
                out_pos += header_len;

                @memcpy(out_buf[out_pos .. out_pos + conn_data.len], conn_data);
                out_pos += conn_data.len;

                if (pad_len > 0) {
                    @memcpy(out_buf[out_pos .. out_pos + pad_len], pad_buf[0..pad_len]);
                    out_pos += pad_len;
                }
            }
            // Ignore other RPC types.

            parse_pos = frame_end;
        }

        if (parse_pos > 0 and parse_pos <= self.s2c_len) {
            const remaining = self.s2c_len - parse_pos;
            if (remaining > 0) {
                @memmove(self.s2c_buf[0..remaining], self.s2c_buf[parse_pos..self.s2c_len]);
            }
            self.s2c_len = remaining;
            self.s2c_decrypted_len -= parse_pos;
        }

        return out_buf[0..out_pos];
    }

    fn validateProxyAnsFlags(flags: u32) !void {
        // Telegram treats RPC_PROXY_ANS flags as advisory output metadata and
        // may extend or vary them independently of the request transport. The
        // payload framing, checksum, sequence number, and conn_id are validated
        // separately above, so rejecting unknown or non-echoed mode bits only
        // breaks forward compatibility. The explicit dropped marker is the one
        // status bit that must still terminate the relay.
        if ((flags & Flag.dropped) != 0) return error.MiddleProxyDroppedResponse;
    }

    fn proxyAnsFlagsMatchRequestTransport(flags: u32, proto_tag: constants.ProtoTag, has_ad_tag: bool) bool {
        const known_flags = Flag.not_encrypted | Flag.has_ad_tag | Flag.magic | Flag.extmode2 |
            Flag.pad | Flag.dropped | Flag.intermediate | Flag.abridged | Flag.quickack;
        if ((flags & ~known_flags) != 0) return false;

        const mode_header = flags & (Flag.magic | Flag.extmode2);
        if (mode_header != 0 and mode_header != (Flag.magic | Flag.extmode2)) return false;
        if ((flags & Flag.has_ad_tag) != 0 and !has_ad_tag) return false;

        return switch (proto_tag) {
            .abridged => (flags & (Flag.intermediate | Flag.pad)) == 0,
            .intermediate => (flags & (Flag.abridged | Flag.pad)) == 0,
            .secure => (flags & Flag.abridged) == 0 and
                ((flags & Flag.pad) == 0 or (flags & Flag.intermediate) != 0),
        };
    }
};

pub fn crc32(data: []const u8) u32 {
    return std.hash.Crc32.hash(data);
}

fn expectKdfHex(
    actual: anytype,
    comptime key_hex: []const u8,
    comptime iv_hex: []const u8,
) !void {
    var expected_key: [32]u8 = undefined;
    var expected_iv: [16]u8 = undefined;
    _ = std.fmt.hexToBytes(&expected_key, key_hex) catch unreachable;
    _ = std.fmt.hexToBytes(&expected_iv, iv_hex) catch unreachable;
    try std.testing.expectEqualSlices(u8, &expected_key, &actual[0]);
    try std.testing.expectEqualSlices(u8, &expected_iv, &actual[1]);
}

test "middle proxy KDF matches fixed IPv4 client and server vectors" {
    const nonce_srv: [16]u8 = @splat(0x11);
    const nonce_clt: [16]u8 = @splat(0x22);
    const timestamp = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd };
    const server_ip = [_]u8{ 91, 105, 192, 110 };
    const client_ip = [_]u8{ 203, 0, 113, 9 };
    const client_port = [_]u8{ 0x5a, 0x0f };
    const server_port = [_]u8{ 0xbb, 0x01 };
    const secret: [16]u8 = @splat(0x07);

    try expectKdfHex(
        try getAesKeyAndIv(
            &nonce_srv,
            &nonce_clt,
            &timestamp,
            &server_ip,
            &client_port,
            "CLIENT",
            &client_ip,
            &server_port,
            &secret,
            null,
            null,
        ),
        "c94ee251c4b9233b1549a640151c0723f9a5965b5a2ad65f6b80720f217c0256",
        "81c322ed1bb98a2447fd6bb2bb929e8c",
    );
    try expectKdfHex(
        try getAesKeyAndIv(
            &nonce_srv,
            &nonce_clt,
            &timestamp,
            &server_ip,
            &client_port,
            "SERVER",
            &client_ip,
            &server_port,
            &secret,
            null,
            null,
        ),
        "8f15c2ab22d53b0ee69bc8a40f52e8f5e81d24599240e1402421ecf5bac4f9b1",
        "5e7b170679eac80cc319aa01ebe4f3e9",
    );
}

test "middle proxy KDF matches fixed NAT and IPv6 vectors" {
    const nat_result = try getAesKeyAndIv(
        &(@as([16]u8, @splat(0x33))),
        &(@as([16]u8, @splat(0x44))),
        &[_]u8{ 0x01, 0x02, 0x03, 0x04 },
        &[_]u8{ 149, 154, 167, 51 },
        &[_]u8{ 0x03, 0x10 },
        "CLIENT",
        &[_]u8{ 192, 0, 2, 7 },
        &[_]u8{ 0xbb, 0x01 },
        &(@as([16]u8, @splat(0x5a))),
        null,
        null,
    );
    try expectKdfHex(
        nat_result,
        "47baf006fc7af759e137c38f814bdda41f75958bf2da274a9fbb944aff7898e0",
        "61760e4a96242a30bf18ad0803033194",
    );

    const ipv6_result = try getAesKeyAndIv(
        &(@as([16]u8, @splat(0x55))),
        &(@as([16]u8, @splat(0x66))),
        &[_]u8{ 0xde, 0xad, 0xbe, 0xef },
        null,
        &[_]u8{ 0x5a, 0x0f },
        "SERVER",
        null,
        &[_]u8{ 0xbb, 0x01 },
        &(@as([16]u8, @splat(0x99))),
        &(@as([16]u8, @splat(0xab))),
        &(@as([16]u8, @splat(0xcd))),
    );
    try expectKdfHex(
        ipv6_result,
        "3b416ea3c070f15986529e0d8fb0eceef466992f4aec81b0548a9d1ece326133",
        "f88cac4a52c118273827042c2a3a6fdf",
    );
}

test "fuzz middle proxy stream framing" {
    try std.testing.fuzz({}, struct {
        fn testOne(_: void, smith: *std.testing.Smith) anyerror!void {
            var input_storage: [1024]u8 = undefined;
            const input = input_storage[0..smith.slice(&input_storage)];
            const key: [32]u8 = @splat(0);
            const iv: [16]u8 = @splat(0);

            var allocator_storage: [40 * 1024]u8 = undefined;
            var fba = std.heap.FixedBufferAllocator.init(&allocator_storage);
            var ctx = try MiddleProxyContext.initWithBuffer(
                fba.allocator(),
                crypto.AesCbc.init(&key, &iv),
                crypto.AesCbc.init(&key, &iv),
                [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
                -2,
                net.ip4(.{ 10, 20, 30, 40 }, 12345),
                net.ip4(.{ 91, 105, 192, 110 }, 443),
                .intermediate,
                null,
                MiddleProxyContext.initial_stream_buffer_size,
            );
            defer ctx.deinit();

            var c2s_out: [8192]u8 = undefined;
            if (ctx.encapsulateC2S(input, &c2s_out)) |_| {} else |_| {}

            var s2c_out: [2048]u8 = undefined;
            if (ctx.decapsulateS2C(input, &s2c_out)) |_| {} else |_| {}
        }
    }.testOne, .{});
}

test "proxy answer flags remain forward-compatible except for dropped responses" {
    // EXTMODE1 and an otherwise unknown advisory bit must not make a valid,
    // independently framed RPC_PROXY_ANS fail closed.
    try MiddleProxyContext.validateProxyAnsFlags(Flag.magic | 0x0001_0000 | Flag.abridged);
    try MiddleProxyContext.validateProxyAnsFlags(0x0040_0000);
    try std.testing.expect(!MiddleProxyContext.proxyAnsFlagsMatchRequestTransport(
        Flag.magic | 0x0001_0000 | Flag.abridged,
        .secure,
        false,
    ));
    try std.testing.expectError(
        error.MiddleProxyDroppedResponse,
        MiddleProxyContext.validateProxyAnsFlags(Flag.dropped | Flag.intermediate),
    );
}

test "encapsulated c2s keeps rpc_proxy_req header" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
    );
    defer ctx.deinit();

    const client_data = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    var encrypted_out: [512]u8 = undefined;

    const written = try ctx.encapsulateSingleMessageC2S(client_data[0..], false, encrypted_out[0..]);
    try std.testing.expect(written >= 16);

    var decryptor = crypto.AesCbc.init(&key, &iv);
    try decryptor.decryptInPlace(encrypted_out[0..written]);

    const total_len = std.mem.readInt(u32, encrypted_out[0..4], .little);
    try std.testing.expect(total_len >= 12 + 4);

    const payload = encrypted_out[8 .. total_len - 4];
    try std.testing.expect(payload.len >= 4);
    try std.testing.expectEqualSlices(u8, &rpc_proxy_req, payload[0..4]);
}

test "encapsulated c2s omits ad_tag block when absent" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
    );
    defer ctx.deinit();

    const client_data = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    var encrypted_out: [512]u8 = undefined;

    const written = try ctx.encapsulateSingleMessageC2S(client_data[0..], false, encrypted_out[0..]);
    try std.testing.expect(written >= 16);

    var decryptor = crypto.AesCbc.init(&key, &iv);
    try decryptor.decryptInPlace(encrypted_out[0..written]);

    const total_len = std.mem.readInt(u32, encrypted_out[0..4], .little);
    const payload = encrypted_out[8 .. total_len - 4];

    const flags = std.mem.readInt(u32, payload[4..8], .little);
    try std.testing.expect((flags & Flag.has_ad_tag) == 0);
    try std.testing.expectEqual(@as(usize, 56 + client_data.len), payload.len);
}

test "encapsulate c2s rejects unaligned non-secure payload length" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
    );
    defer ctx.deinit();

    const client_data = [_]u8{ 0xde, 0xad, 0xbe };
    var encrypted_out: [128]u8 = undefined;

    try std.testing.expectError(
        error.InvalidPayloadLength,
        ctx.encapsulateSingleMessageC2S(client_data[0..], false, encrypted_out[0..]),
    );
}

test "encapsulated c2s includes ad_tag block when present" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);
    const ad_tag = [_]u8{ 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef };

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        ad_tag,
    );
    defer ctx.deinit();

    const client_data = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    var encrypted_out: [512]u8 = undefined;

    const written = try ctx.encapsulateSingleMessageC2S(client_data[0..], false, encrypted_out[0..]);
    try std.testing.expect(written >= 16);

    var decryptor = crypto.AesCbc.init(&key, &iv);
    try decryptor.decryptInPlace(encrypted_out[0..written]);

    const total_len = std.mem.readInt(u32, encrypted_out[0..4], .little);
    const payload = encrypted_out[8 .. total_len - 4];

    const flags = std.mem.readInt(u32, payload[4..8], .little);
    try std.testing.expect((flags & Flag.has_ad_tag) != 0);

    const extra_size = std.mem.readInt(u32, payload[56..60], .little);
    try std.testing.expectEqual(@as(u32, 24), extra_size);
    const proxy_tag = [_]u8{ 0xae, 0x26, 0x1e, 0xdb };
    try std.testing.expectEqualSlices(u8, &proxy_tag, payload[60..64]);
    try std.testing.expectEqual(@as(u8, 16), payload[64]);
    try std.testing.expectEqualSlices(u8, &ad_tag, payload[65..81]);
}

test "required c2s scratch capacity accounts for buffered partial frame" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
    );
    defer ctx.deinit();

    ctx.c2s_buf[0] = @intCast(MiddleProxyContext.min_client_payload_size);
    ctx.c2s_buf[1] = 0;
    ctx.c2s_len = 2;
    try std.testing.expect(!ctx.c2sAtFrameBoundary());

    var tail: [2 + MiddleProxyContext.min_client_payload_size]u8 = @splat(0);
    @memset(tail[2..], 0xef);
    const required = try ctx.requiredC2sScratchCapacity(tail[0..]);
    const out_buf = try allocator.alloc(u8, required);
    defer allocator.free(out_buf);
    const out = try ctx.encapsulateC2S(&tail, out_buf);

    try std.testing.expect(required >= ctx.c2sFrameEncryptedLen(MiddleProxyContext.min_client_payload_size));
    try std.testing.expect(out.len > 0);
    try std.testing.expect(ctx.c2sAtFrameBoundary());
}

test "secure c2s strips encrypted padded-intermediate padding" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .secure,
        null,
    );
    defer ctx.deinit();

    var mtproto_payload: [40]u8 = undefined;
    @memcpy(mtproto_payload[0..8], &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 });
    @memset(mtproto_payload[8..24], 0xaa);
    @memset(mtproto_payload[24..], 0xbb);

    var packet: [4 + mtproto_payload.len + 12]u8 = undefined;
    std.mem.writeInt(u32, packet[0..4], @intCast(packet.len - 4), .little);
    @memcpy(packet[4 .. 4 + mtproto_payload.len], &mtproto_payload);
    @memset(packet[4 + mtproto_payload.len ..], 0x7b);

    const required = try ctx.requiredC2sScratchCapacity(packet[0..]);
    try std.testing.expect(required >= ctx.c2sFrameEncryptedLen(mtproto_payload.len));

    var encrypted_out: [512]u8 = undefined;
    const out = try ctx.encapsulateC2S(packet[0..], encrypted_out[0..]);
    try std.testing.expectEqual(@as(usize, 0), ctx.c2s_len);

    var decryptor = crypto.AesCbc.init(&key, &iv);
    try decryptor.decryptInPlace(encrypted_out[0..out.len]);

    const total_len = std.mem.readInt(u32, encrypted_out[0..4], .little);
    const rpc_payload = encrypted_out[8 .. total_len - 4];
    const flags = std.mem.readInt(u32, rpc_payload[4..8], .little);
    try std.testing.expect((flags & Flag.pad) != 0);
    try std.testing.expectEqual(@as(usize, 56 + mtproto_payload.len), rpc_payload.len);
    try std.testing.expectEqualSlices(u8, &mtproto_payload, rpc_payload[56..]);
}

test "secure c2s strips plain padded-intermediate padding" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .secure,
        null,
    );
    defer ctx.deinit();

    var mtproto_payload: [32]u8 = undefined;
    @memset(mtproto_payload[0..8], 0);
    @memset(mtproto_payload[8..16], 0x11);
    std.mem.writeInt(u32, mtproto_payload[16..20], 12, .little);
    @memset(mtproto_payload[20..], 0xcc);

    var packet: [4 + mtproto_payload.len + 7]u8 = undefined;
    std.mem.writeInt(u32, packet[0..4], @intCast(packet.len - 4), .little);
    @memcpy(packet[4 .. 4 + mtproto_payload.len], &mtproto_payload);
    @memset(packet[4 + mtproto_payload.len ..], 0x5d);

    const required = try ctx.requiredC2sScratchCapacity(packet[0..]);
    try std.testing.expect(required >= ctx.c2sFrameEncryptedLen(mtproto_payload.len));

    var encrypted_out: [512]u8 = undefined;
    const out = try ctx.encapsulateC2S(packet[0..], encrypted_out[0..]);
    try std.testing.expectEqual(@as(usize, 0), ctx.c2s_len);

    var decryptor = crypto.AesCbc.init(&key, &iv);
    try decryptor.decryptInPlace(encrypted_out[0..out.len]);

    const total_len = std.mem.readInt(u32, encrypted_out[0..4], .little);
    const rpc_payload = encrypted_out[8 .. total_len - 4];
    const flags = std.mem.readInt(u32, rpc_payload[4..8], .little);
    try std.testing.expect((flags & Flag.pad) != 0);
    try std.testing.expect((flags & Flag.not_encrypted) != 0);
    try std.testing.expectEqual(@as(usize, 56 + mtproto_payload.len), rpc_payload.len);
    try std.testing.expectEqualSlices(u8, &mtproto_payload, rpc_payload[56..]);
}

test "secure c2s rejects unaligned plain mtproto payload data" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .secure,
        null,
    );
    defer ctx.deinit();

    var mtproto_payload: [33]u8 = undefined;
    @memset(mtproto_payload[0..8], 0);
    @memset(mtproto_payload[8..16], 0x22);
    std.mem.writeInt(u32, mtproto_payload[16..20], 13, .little);
    @memset(mtproto_payload[20..], 0xdd);

    var packet: [4 + mtproto_payload.len + 5]u8 = undefined;
    std.mem.writeInt(u32, packet[0..4], @intCast(packet.len - 4), .little);
    @memcpy(packet[4 .. 4 + mtproto_payload.len], &mtproto_payload);
    @memset(packet[4 + mtproto_payload.len ..], 0xa7);

    const required = try ctx.requiredC2sScratchCapacity(packet[0..]);
    try std.testing.expect(required >= ctx.c2sFrameEncryptedLen(mtproto_payload.len));

    var encrypted_out: [512]u8 = undefined;
    try std.testing.expectError(error.InvalidPayloadLength, ctx.encapsulateC2S(packet[0..], encrypted_out[0..]));
}

test "secure c2s treats invalid plain-looking payload as encrypted" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .secure,
        null,
    );
    defer ctx.deinit();

    var encrypted_payload: [116]u8 = undefined;
    @memset(encrypted_payload[0..8], 0);
    @memset(encrypted_payload[8..], 0x34);
    std.mem.writeInt(u32, encrypted_payload[16..20], 0x7fff_ffff, .little);

    var packet: [4 + encrypted_payload.len]u8 = undefined;
    std.mem.writeInt(u32, packet[0..4], encrypted_payload.len, .little);
    @memcpy(packet[4..], &encrypted_payload);

    const actual_payload_len: usize = 104;
    const required = try ctx.requiredC2sScratchCapacity(packet[0..]);
    try std.testing.expect(required >= ctx.c2sFrameEncryptedLen(actual_payload_len));

    var encrypted_out: [512]u8 = undefined;
    const out = try ctx.encapsulateC2S(packet[0..], encrypted_out[0..]);
    try std.testing.expectEqual(@as(usize, 0), ctx.c2s_len);

    var decryptor = crypto.AesCbc.init(&key, &iv);
    try decryptor.decryptInPlace(encrypted_out[0..out.len]);

    const total_len = std.mem.readInt(u32, encrypted_out[0..4], .little);
    const rpc_payload = encrypted_out[8 .. total_len - 4];
    const flags = std.mem.readInt(u32, rpc_payload[4..8], .little);
    try std.testing.expect((flags & Flag.pad) != 0);
    try std.testing.expect((flags & Flag.not_encrypted) == 0);
    try std.testing.expectEqual(@as(usize, 56 + actual_payload_len), rpc_payload.len);
    try std.testing.expectEqualSlices(u8, encrypted_payload[0..actual_payload_len], rpc_payload[56..]);
}

test "decapsulate s2c skips noop padding words" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
    );
    defer ctx.deinit();

    // Build plaintext stream:
    // - one full 16-byte NO-OP block (4x uint32(4))
    // - one RPC_SIMPLE_ACK frame (len=28, padded to 32)
    var plain: [48]u8 = undefined;
    var off: usize = 0;

    // 16-byte NO-OP block
    var i: usize = 0;
    while (i < 16) : (i += 4) {
        std.mem.writeInt(u32, plain[off + i ..][0..4], 4, .little);
    }
    off += 16;

    // RPC_SIMPLE_ACK frame: total_len=28, payload=16
    const total_len: u32 = 28;
    std.mem.writeInt(u32, plain[off..][0..4], total_len, .little);
    std.mem.writeInt(i32, plain[off + 4 ..][0..4], 0, .little);

    // payload: type(4) + conn_id(8) + confirm(4)
    @memcpy(plain[off + 8 .. off + 12], &rpc_simple_ack);
    @memcpy(plain[off + 12 .. off + 20], &ctx.conn_id);
    const confirm = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd };
    @memcpy(plain[off + 20 .. off + 24], &confirm);

    const checksum = crc32(plain[off .. off + 24]);
    std.mem.writeInt(u32, plain[off + 24 ..][0..4], checksum, .little);

    // Padded tail for len=28 -> 32
    std.mem.writeInt(u32, plain[off + 28 ..][0..4], 4, .little);

    // Encrypt the full stream as one CBC chain
    var enc = crypto.AesCbc.init(&key, &iv);
    var wire = plain;
    try enc.encryptInPlace(wire[0..]);

    var out_buf: [128]u8 = undefined;
    const out = try ctx.decapsulateS2C(wire[0..], out_buf[0..]);
    try std.testing.expectEqual(@as(usize, 4), out.len);
    try std.testing.expectEqualSlices(u8, &confirm, out);
}

test "secure s2c padding survives padded-intermediate truncate-to-4" {
    // Padded intermediate carries no padding-length field. A peer keeps only the
    // declared-length prefix that is divisible by four, so every generated padding
    // length must leave the original aligned MTProto body intact.
    const allocator = std.testing.allocator;
    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);
    const conn_data = [_]u8{ 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04 };

    var round: usize = 0;
    while (round < 200) : (round += 1) {
        var ctx = try MiddleProxyContext.init(
            allocator,
            crypto.AesCbc.init(&key, &iv),
            crypto.AesCbc.init(&key, &iv),
            [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
            -2,
            net.ip4(.{ 10, 20, 30, 40 }, 12345),
            net.ip4(.{ 91, 105, 192, 110 }, 443),
            .secure,
            null,
        );
        defer ctx.deinit();

        // len(4) + seq(4) + [type(4) + flags(4) + conn_id(8) + data] + crc(4),
        // followed by NO-OP words up to the AES block boundary.
        const total_len: u32 = @intCast(4 + 4 + 16 + conn_data.len + 4);
        var plain: [48]u8 = undefined;
        std.mem.writeInt(u32, plain[0..4], total_len, .little);
        std.mem.writeInt(i32, plain[4..8], 0, .little);
        @memcpy(plain[8..12], &rpc_proxy_ans);
        std.mem.writeInt(u32, plain[12..16], 0, .little);
        @memcpy(plain[16..24], &ctx.conn_id);
        @memcpy(plain[24 .. 24 + conn_data.len], &conn_data);
        const crc_at = 24 + conn_data.len;
        std.mem.writeInt(u32, plain[crc_at..][0..4], crc32(plain[0..crc_at]), .little);
        var tail = crc_at + 4;
        while (tail < plain.len) : (tail += 4) {
            std.mem.writeInt(u32, plain[tail..][0..4], 4, .little);
        }

        var enc = crypto.AesCbc.init(&key, &iv);
        var wire = plain;
        try enc.encryptInPlace(wire[0..]);

        var out_buf: [128]u8 = undefined;
        const out = try ctx.decapsulateS2C(wire[0..], out_buf[0..]);
        const declared: usize = @intCast(std.mem.readInt(u32, out[0..4], .little));
        try std.testing.expectEqual(4 + declared, out.len);

        const pad_len = declared - conn_data.len;
        try std.testing.expect(pad_len <= 3);

        const recovered = declared - (declared % 4);
        try std.testing.expectEqual(conn_data.len, recovered);
        try std.testing.expectEqualSlices(u8, &conn_data, out[4 .. 4 + recovered]);
    }
}

test "decapsulate s2c validates seq" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
    );
    defer ctx.deinit();

    // Build one plaintext RPC_PROXY_ANS frame with seq=0 and 4-byte body.
    var plain: [32]u8 = undefined;
    const total_len: u32 = 32;
    std.mem.writeInt(u32, plain[0..4], total_len, .little);
    std.mem.writeInt(i32, plain[4..8], 0, .little);
    @memcpy(plain[8..12], &rpc_proxy_ans);
    std.mem.writeInt(u32, plain[12..16], 0, .little); // flags
    @memcpy(plain[16..24], &ctx.conn_id);
    std.mem.writeInt(u32, plain[24..28], 0x12345678, .little); // data
    const checksum = crc32(plain[0..28]);
    std.mem.writeInt(u32, plain[28..32], checksum, .little);

    var enc = crypto.AesCbc.init(&key, &iv);
    var wire = plain;
    try enc.encryptInPlace(wire[0..]);

    var out_buf: [128]u8 = undefined;
    const out = try ctx.decapsulateS2C(wire[0..], out_buf[0..]);
    try std.testing.expectEqual(@as(usize, 8), out.len); // len(4) + data(4)

    // Send a second valid frame with wrong seq (5 instead of expected 1)
    var plain2: [32]u8 = undefined;
    std.mem.writeInt(u32, plain2[0..4], total_len, .little);
    std.mem.writeInt(i32, plain2[4..8], 5, .little);
    @memcpy(plain2[8..12], &rpc_proxy_ans);
    std.mem.writeInt(u32, plain2[12..16], 0, .little);
    @memcpy(plain2[16..24], &ctx.conn_id);
    std.mem.writeInt(u32, plain2[24..28], 0x01020304, .little);
    const checksum2 = crc32(plain2[0..28]);
    std.mem.writeInt(u32, plain2[28..32], checksum2, .little);

    var wire2 = plain2;
    try enc.encryptInPlace(wire2[0..]);

    try std.testing.expectError(error.BadMiddleProxySeqNo, ctx.decapsulateS2C(wire2[0..], out_buf[0..]));
}

test "decapsulate s2c rejects checksum mismatch without resyncing" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
    );
    defer ctx.deinit();

    var plain: [32]u8 = undefined;
    const total_len: u32 = 32;
    std.mem.writeInt(u32, plain[0..4], total_len, .little);
    std.mem.writeInt(i32, plain[4..8], 0, .little);
    @memcpy(plain[8..12], &rpc_proxy_ans);
    std.mem.writeInt(u32, plain[12..16], 0, .little);
    @memcpy(plain[16..24], &ctx.conn_id);
    std.mem.writeInt(u32, plain[24..28], 0x12345678, .little);
    const checksum = crc32(plain[0..28]);
    std.mem.writeInt(u32, plain[28..32], checksum ^ 0x1, .little);

    var enc = crypto.AesCbc.init(&key, &iv);
    var wire = plain;
    try enc.encryptInPlace(wire[0..]);

    var out_buf: [128]u8 = undefined;
    try std.testing.expectError(error.BadMiddleProxyChecksum, ctx.decapsulateS2C(wire[0..], out_buf[0..]));
}

test "decapsulate s2c rejects unaligned abridged proxy payload" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .abridged,
        null,
    );
    defer ctx.deinit();

    var plain: [48]u8 = @splat(0);
    const conn_data_len: usize = 5;
    const total_len: usize = 8 + 16 + conn_data_len + 4;
    std.mem.writeInt(u32, plain[0..4], @intCast(total_len), .little);
    std.mem.writeInt(i32, plain[4..8], 0, .little);
    @memcpy(plain[8..12], &rpc_proxy_ans);
    std.mem.writeInt(u32, plain[12..16], Flag.abridged, .little);
    @memcpy(plain[16..24], &ctx.conn_id);
    @memset(plain[24 .. 24 + conn_data_len], 0x5a);
    const checksum = crc32(plain[0 .. total_len - 4]);
    std.mem.writeInt(u32, plain[total_len - 4 .. total_len], checksum, .little);

    var enc = crypto.AesCbc.init(&key, &iv);
    try enc.encryptInPlace(plain[0..]);

    var out_buf: [128]u8 = undefined;
    try std.testing.expectError(
        error.BadMiddleProxyPayload,
        ctx.decapsulateS2C(plain[0..], out_buf[0..]),
    );
}

test "middle proxy sequence counters wrap without panicking" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        std.math.maxInt(i32),
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
    );
    defer ctx.deinit();

    const client_data = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    var encrypted_out: [512]u8 = undefined;

    const written = try ctx.encapsulateSingleMessageC2S(client_data[0..], false, encrypted_out[0..]);
    try std.testing.expectEqual(std.math.minInt(i32), ctx.seq_no);

    var decryptor = crypto.AesCbc.init(&key, &iv);
    try decryptor.decryptInPlace(encrypted_out[0..written]);
    try std.testing.expectEqual(std.math.maxInt(i32), std.mem.readInt(i32, encrypted_out[4..8], .little));

    ctx.read_seq_no = std.math.maxInt(i32);

    var plain: [32]u8 = undefined;
    const total_len: u32 = 32;
    std.mem.writeInt(u32, plain[0..4], total_len, .little);
    std.mem.writeInt(i32, plain[4..8], std.math.maxInt(i32), .little);
    @memcpy(plain[8..12], &rpc_proxy_ans);
    std.mem.writeInt(u32, plain[12..16], 0, .little);
    @memcpy(plain[16..24], &ctx.conn_id);
    std.mem.writeInt(u32, plain[24..28], 0x12345678, .little);
    const checksum = crc32(plain[0..28]);
    std.mem.writeInt(u32, plain[28..32], checksum, .little);

    var enc = crypto.AesCbc.init(&key, &iv);
    var wire = plain;
    try enc.encryptInPlace(wire[0..]);

    var out_buf: [128]u8 = undefined;
    _ = try ctx.decapsulateS2C(wire[0..], out_buf[0..]);
    try std.testing.expectEqual(std.math.minInt(i32), ctx.read_seq_no);
}

test "decapsulate s2c rejects invalid frame length instead of resyncing" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
    );
    defer ctx.deinit();

    var plain: [16]u8 = undefined;
    std.mem.writeInt(u32, plain[0..4], 8, .little);
    @memset(plain[4..], 0);

    var enc = crypto.AesCbc.init(&key, &iv);
    var wire = plain;
    try enc.encryptInPlace(wire[0..]);

    var out_buf: [64]u8 = undefined;
    try std.testing.expectError(error.BadMiddleProxyFrameLen, ctx.decapsulateS2C(wire[0..], out_buf[0..]));
}

test "decapsulate s2c rejects a frame above the configured stream cap" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);
    const buffer_limit: usize = 64 * 1024;

    var ctx = try MiddleProxyContext.initWithBuffer(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
        buffer_limit,
    );
    defer ctx.deinit();

    var plain: [16]u8 = @splat(0);
    std.mem.writeInt(u32, plain[0..4], @intCast(buffer_limit + 16), .little);

    var enc = crypto.AesCbc.init(&key, &iv);
    var wire = plain;
    try enc.encryptInPlace(wire[0..]);

    var out_buf: [64]u8 = undefined;
    try std.testing.expectError(
        error.BadMiddleProxyFrameLen,
        ctx.decapsulateS2C(wire[0..], out_buf[0..]),
    );
}

test "encapsulate c2s supports payloads larger than 64KiB" {
    const allocator = std.testing.allocator;

    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.init(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
    );
    defer ctx.deinit();

    const payload_len = 96 * 1024;
    const payload = try allocator.alloc(u8, payload_len);
    defer allocator.free(payload);
    @memset(payload, 0x42);

    const out_buf = try allocator.alloc(u8, 128 * 1024);
    defer allocator.free(out_buf);

    const written = try ctx.encapsulateSingleMessageC2S(payload, false, out_buf);
    try std.testing.expect(written > payload_len);

    var decryptor = crypto.AesCbc.init(&key, &iv);
    try decryptor.decryptInPlace(out_buf[0..written]);

    const total_len = std.mem.readInt(u32, out_buf[0..4], .little);
    try std.testing.expectEqual(@as(usize, total_len), 56 + payload_len + 12);

    const rpc_payload = out_buf[8 .. total_len - 4];
    try std.testing.expectEqualSlices(u8, &rpc_proxy_req, rpc_payload[0..4]);
}

test "middle proxy context grows c2s buffer on demand within configured cap" {
    const allocator = std.testing.allocator;
    var counting = std.testing.FailingAllocator.init(allocator, .{});
    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.initWithBuffer(
        counting.allocator(),
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
        256 * 1024,
    );
    defer ctx.deinit();

    try std.testing.expectEqual(MiddleProxyContext.initial_stream_buffer_size, ctx.c2s_buf.len);

    const payload_len = 96 * 1024;
    const packet = try allocator.alloc(u8, 4 + payload_len);
    defer allocator.free(packet);
    std.mem.writeInt(u32, packet[0..4], payload_len, .little);
    @memset(packet[4..], 0x42);

    const required = try ctx.requiredC2sScratchCapacity(packet);
    const out_buf = try allocator.alloc(u8, required);
    defer allocator.free(out_buf);

    var decoder = crypto.AesCbc.init(&key, &iv);
    for (0..2) |i| {
        const out = try ctx.encapsulateC2S(packet, out_buf);
        try std.testing.expect(out.len > payload_len);
        try std.testing.expectEqual(@as(usize, 0), ctx.c2s_len);
        try std.testing.expectEqual(MiddleProxyContext.retained_stream_buffer_limit, ctx.c2s_buf.len);
        try std.testing.expectEqual(@as(usize, 3), counting.allocations); // two initial buffers + one growth
        try decoder.decryptInPlace(out_buf[0..out.len]);
        const frame_len = std.mem.readInt(u32, out_buf[0..4], .little);
        try std.testing.expectEqual(@as(i32, -2) + @as(i32, @intCast(i)), std.mem.readInt(i32, out_buf[4..8], .little));
        try std.testing.expectEqual(crc32(out_buf[0 .. frame_len - 4]), std.mem.readInt(u32, out_buf[frame_len - 4 ..][0..4], .little));
        try std.testing.expectEqualSlices(u8, packet[4..], out_buf[64..][0..payload_len]);
    }
    var small: [24]u8 = @splat(0x42);
    std.mem.writeInt(u32, small[0..4], 20, .little);
    for (0..MiddleProxyContext.small_drains_before_shrink - 1) |_| {
        _ = try ctx.encapsulateC2S(&small, out_buf);
        try std.testing.expectEqual(MiddleProxyContext.retained_stream_buffer_limit, ctx.c2s_buf.len);
    }
    const retained = ctx.c2s_buf.ptr;
    counting.fail_index = counting.alloc_index;
    _ = try ctx.encapsulateC2S(&small, out_buf); // optional shrink fails, relay output still succeeds
    try std.testing.expect(counting.has_induced_failure);
    try std.testing.expectEqual(retained, ctx.c2s_buf.ptr);
    try std.testing.expect(ctx.c2sAtFrameBoundary());
    counting.has_induced_failure = false;
    _ = try ctx.encapsulateC2S(&small, out_buf);
    try std.testing.expect(!counting.has_induced_failure); // no immediate retry churn
    counting.fail_index = std.math.maxInt(usize);
    for (0..MiddleProxyContext.small_drains_before_shrink - 1) |_| _ = try ctx.encapsulateC2S(&small, out_buf);
    try std.testing.expectEqual(MiddleProxyContext.initial_stream_buffer_size, ctx.c2s_buf.len);

    // A larger burst must not turn into an indefinitely retained multi-megabyte cache.
    const larger = try allocator.alloc(u8, 4 + 192 * 1024);
    defer allocator.free(larger);
    std.mem.writeInt(u32, larger[0..4], 192 * 1024, .little);
    @memset(larger[4..], 0x42);
    _ = try ctx.encapsulateC2S(larger, out_buf);
    try std.testing.expectEqual(MiddleProxyContext.initial_stream_buffer_size, ctx.c2s_buf.len);
}

fn testStreamContext(proto: constants.ProtoTag, cap: usize) !MiddleProxyContext {
    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);
    return MiddleProxyContext.initWithBuffer(
        std.testing.allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        .{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        proto,
        null,
        cap,
    );
}

fn writeTestProxyAnswer(frame_buf: []u8, seq: i32, conn_id: [8]u8) void {
    std.mem.writeInt(u32, frame_buf[0..4], @intCast(frame_buf.len), .little);
    std.mem.writeInt(i32, frame_buf[4..8], seq, .little);
    @memcpy(frame_buf[8..12], &rpc_proxy_ans);
    std.mem.writeInt(u32, frame_buf[12..16], Flag.intermediate, .little);
    @memcpy(frame_buf[16..24], &conn_id);
    @memset(frame_buf[24 .. frame_buf.len - 4], 0x42);
    std.mem.writeInt(u32, frame_buf[frame_buf.len - 4 ..][0..4], crc32(frame_buf[0 .. frame_buf.len - 4]), .little);
}

test "middle proxy delivers answers before a logical close across TCP reads" {
    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);
    for ([_]usize{ 64, 32, 47 }) |split| {
        var ctx = try testStreamContext(.intermediate, 64 * 1024);
        defer ctx.deinit();
        var wire: [64]u8 = undefined;
        writeTestProxyAnswer(wire[0..32], 0, ctx.conn_id);
        const close = wire[32..56];
        std.mem.writeInt(u32, close[0..4], close.len, .little);
        std.mem.writeInt(i32, close[4..8], 1, .little);
        @memcpy(close[8..12], &rpc_close_ext);
        @memcpy(close[12..20], &ctx.conn_id);
        std.mem.writeInt(u32, close[20..24], crc32(close[0..20]), .little);
        std.mem.writeInt(u32, wire[56..60], 4, .little);
        std.mem.writeInt(u32, wire[60..64], 4, .little);
        var enc = crypto.AesCbc.init(&key, &iv);
        try enc.encryptInPlace(&wire);

        var out: [64]u8 = undefined;
        const first = try ctx.decapsulateS2C(wire[0..split], &out);
        try std.testing.expectEqual(split == wire.len, ctx.s2c_closed);
        const second = try ctx.decapsulateS2C(wire[split..], out[first.len..]);
        try std.testing.expect(ctx.s2c_closed);
        try std.testing.expect(ctx.s2cAtFrameBoundary());
        try std.testing.expectEqualSlices(u8, &.{ 4, 0, 0, 0, 0x42, 0x42, 0x42, 0x42 }, out[0 .. first.len + second.len]);
    }
}

test "middle proxy consumes near-cap frames across coalesced TCP reads" {
    const allocator = std.testing.allocator;
    const frame_len = 60 * 1024;
    var ctx = try testStreamContext(.intermediate, 64 * 1024);
    defer ctx.deinit();
    const c2s = try allocator.alloc(u8, frame_len * 3);
    defer allocator.free(c2s);
    const s2c = try allocator.alloc(u8, c2s.len);
    defer allocator.free(s2c);
    for (0..3) |i| {
        const client_frame = c2s[i * frame_len ..][0..frame_len];
        std.mem.writeInt(u32, client_frame[0..4], frame_len - 4, .little);
        @memset(client_frame[4..], 0x42);
        writeTestProxyAnswer(s2c[i * frame_len ..][0..frame_len], @intCast(i), ctx.conn_id);
    }
    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);
    var server = crypto.AesCbc.init(&key, &iv);
    try server.encryptInPlace(s2c);
    const scratch = try allocator.alloc(u8, 512 * 1024);
    defer allocator.free(scratch);
    var client_out: std.ArrayList(u8) = .empty;
    defer client_out.deinit(allocator);
    var request_bytes: usize = 0;
    var offset: usize = 0;
    while (offset < c2s.len) {
        const end = @min(offset + limits.relay_read_scratch_bytes, c2s.len);
        const c2s_needed = try ctx.requiredC2sScratchCapacity(c2s[offset..end]);
        request_bytes += (try ctx.encapsulateC2S(c2s[offset..end], scratch[0..c2s_needed])).len;
        const s2c_needed = try ctx.requiredS2cScratchCapacity(s2c[offset..end]);
        try client_out.appendSlice(allocator, try ctx.decapsulateS2C(s2c[offset..end], scratch[0..s2c_needed]));
        try std.testing.expect(ctx.c2s_buf.len <= ctx.buffer_limit);
        try std.testing.expect(ctx.s2c_buf.len <= ctx.buffer_limit + limits.middle_proxy_cbc_lookahead_bytes);
        offset = end;
    }
    try std.testing.expectEqual(@as(i32, 1), ctx.seq_no);
    try std.testing.expectEqual(@as(i32, 3), ctx.read_seq_no);
    try std.testing.expectEqual(3 * ctx.c2sFrameEncryptedLen(frame_len - 4), request_bytes);
    try std.testing.expect(ctx.c2sAtFrameBoundary() and ctx.s2cAtFrameBoundary());
    const output_frame_len = frame_len - 24;
    try std.testing.expectEqual(3 * output_frame_len, client_out.items.len);
    for (0..3) |i| {
        const packet = client_out.items[i * output_frame_len ..][0..output_frame_len];
        try std.testing.expectEqual(@as(u32, frame_len - 28), std.mem.readInt(u32, packet[0..4], .little));
        for (packet[4..]) |byte| try std.testing.expectEqual(@as(u8, 0x42), byte);
    }
}

test "maximum-size s2c frame can end inside a CBC block" {
    const allocator = std.testing.allocator;
    const cap = 64 * 1024;
    var ctx = try testStreamContext(.intermediate, cap);
    defer ctx.deinit();
    const wire = try allocator.alloc(u8, cap + 16);
    defer allocator.free(wire);
    std.mem.writeInt(u32, wire[0..4], 4, .little);
    writeTestProxyAnswer(wire[4 .. cap + 4], 0, ctx.conn_id);
    for (0..3) |i| std.mem.writeInt(u32, wire[cap + 4 + i * 4 ..][0..4], 4, .little);
    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);
    var server = crypto.AesCbc.init(&key, &iv);
    try server.encryptInPlace(wire);
    const scratch = try allocator.alloc(u8, wire.len);
    defer allocator.free(scratch);
    const out = try ctx.decapsulateS2C(wire, scratch);
    try std.testing.expectEqual(@as(usize, cap - 24), out.len);
    try std.testing.expectEqual(@as(u32, cap - 28), std.mem.readInt(u32, out[0..4], .little));
    for (out[4..]) |byte| try std.testing.expectEqual(@as(u8, 0x42), byte);
    try std.testing.expect(ctx.s2cAtFrameBoundary());
}

const TestStreamDirection = enum { c2s, s2c };
const TestStreamResult = struct { written: usize, boundary: bool, seq: i32 };

fn feedTestStream(direction: TestStreamDirection, proto: constants.ProtoTag, input: []const u8, chunk_size: usize, out: []u8) !TestStreamResult {
    var ctx = try testStreamContext(proto, 64 * 1024);
    defer ctx.deinit();
    var pos: usize = 0;
    var written: usize = 0;
    while (pos < input.len) {
        const end = @min(pos + chunk_size, input.len);
        written += switch (direction) {
            .c2s => (try ctx.encapsulateC2S(input[pos..end], out[written..])).len,
            .s2c => (try ctx.decapsulateS2C(input[pos..end], out[written..])).len,
        };
        pos = end;
    }
    return .{
        .written = written,
        .boundary = if (direction == .c2s) ctx.c2sAtFrameBoundary() else ctx.s2cAtFrameBoundary(),
        .seq = if (direction == .c2s) ctx.seq_no else ctx.read_seq_no,
    };
}

test "c2s output and EOF state are invariant under stream segmentation" {
    const allocator = std.testing.allocator;
    const expected = try allocator.alloc(u8, 256 * 1024);
    defer allocator.free(expected);
    const actual = try allocator.alloc(u8, expected.len);
    defer allocator.free(actual);
    for ([_]constants.ProtoTag{ .abridged, .intermediate, .secure }) |proto| {
        var input: std.ArrayList(u8) = .empty;
        defer input.deinit(allocator);
        for ([_]usize{ 24, 40, 60 * 1024 - 8 }, 0..) |payload_len, i| {
            const padding: usize = if (proto == .secure) ([_]usize{ 0, 7, 15 })[i] else 0;
            var header: [4]u8 = undefined;
            var header_len: usize = 4;
            if (proto == .abridged) {
                const words = payload_len / 4;
                if (words < 127) {
                    header[0] = @intCast(words);
                    header_len = 1;
                } else {
                    std.mem.writeInt(u32, &header, @as(u32, @intCast(words)) << 8 | 127, .little);
                }
                if (i == 1) header[0] |= 0x80;
            } else {
                const quickack: u32 = if (i == 1) 0x80000000 else 0;
                std.mem.writeInt(u32, &header, @as(u32, @intCast(payload_len + padding)) | quickack, .little);
            }
            try input.appendSlice(allocator, header[0..header_len]);
            try input.appendNTimes(allocator, 0x42, payload_len + padding);
        }
        for ([_]usize{ 0, 1 }) |missing_tail| {
            const bytes = input.items[0 .. input.items.len - missing_tail];
            const reference = try feedTestStream(.c2s, proto, bytes, bytes.len, expected);
            try std.testing.expectEqual(missing_tail == 0, reference.boundary);
            try std.testing.expectEqual(@as(i32, if (missing_tail == 0) 1 else 0), reference.seq);
            for ([_]usize{ 1, 3, 15, 16, 17, 32 * 1024 }) |chunk_size| {
                const result = try feedTestStream(.c2s, proto, bytes, chunk_size, actual);
                try std.testing.expectEqual(reference, result);
                try std.testing.expectEqualSlices(u8, expected[0..reference.written], actual[0..result.written]);
            }
        }
    }
}

fn expectTestAnswerBodies(proto: constants.ProtoTag, output: []const u8, frame_lengths: []const usize) !void {
    var rest = output;
    for (frame_lengths) |frame_len| {
        var header_len: usize = 4;
        const declared: usize = if (proto == .abridged) blk: {
            if (rest[0] < 127) {
                header_len = 1;
                break :blk @as(usize, rest[0]) * 4;
            }
            break :blk @as(usize, std.mem.readInt(u32, rest[0..4], .little) >> 8) * 4;
        } else std.mem.readInt(u32, rest[0..4], .little);
        const payload_len = frame_len - 28;
        if (proto == .secure) {
            try std.testing.expect(declared >= payload_len and declared <= payload_len + 3);
        } else try std.testing.expectEqual(payload_len, declared);
        try std.testing.expect(rest.len >= header_len + declared);
        for (rest[header_len..][0..payload_len]) |byte| try std.testing.expectEqual(@as(u8, 0x42), byte);
        rest = rest[header_len + declared ..];
    }
    try std.testing.expectEqual(@as(usize, 0), rest.len);
}

test "s2c bodies sequence and EOF state are invariant under CBC segmentation" {
    const allocator = std.testing.allocator;
    const lengths = [_]usize{ 60 * 1024, 60 * 1024, 52 };
    const wire = try allocator.alloc(u8, 2 * 60 * 1024 + 64);
    defer allocator.free(wire);
    std.mem.writeInt(u32, wire[0..4], 4, .little);
    var pos: usize = 4;
    for (lengths, 0..) |len, i| {
        writeTestProxyAnswer(wire[pos..][0..len], @intCast(i), .{ 1, 2, 3, 4, 5, 6, 7, 8 });
        pos += len;
    }
    while (pos < wire.len) : (pos += 4) std.mem.writeInt(u32, wire[pos..][0..4], 4, .little);
    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);
    var server = crypto.AesCbc.init(&key, &iv);
    try server.encryptInPlace(wire);
    const output = try allocator.alloc(u8, wire.len);
    defer allocator.free(output);
    for ([_]constants.ProtoTag{ .abridged, .intermediate, .secure }) |proto| {
        for ([_]usize{ 0, 1 }) |missing_tail| {
            for ([_]usize{ 1, 15, 16, 17, 32 * 1024, wire.len }) |chunk_size| {
                const result = try feedTestStream(.s2c, proto, wire[0 .. wire.len - missing_tail], chunk_size, output);
                const count: usize = if (missing_tail == 0) 3 else 2;
                try std.testing.expectEqual(@as(i32, @intCast(count)), result.seq);
                try std.testing.expectEqual(missing_tail == 0, result.boundary);
                // Secure transport padding is random; compare the recovered
                // bodies and legal padding bounds, not its incidental bytes.
                try expectTestAnswerBodies(proto, output[0..result.written], lengths[0..count]);
            }
        }
    }
}

test "s2c checksum rejection is invariant under input segmentation" {
    var wire: [32]u8 = undefined;
    writeTestProxyAnswer(&wire, 0, .{ 1, 2, 3, 4, 5, 6, 7, 8 });
    wire[31] ^= 1;
    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);
    var server = crypto.AesCbc.init(&key, &iv);
    try server.encryptInPlace(&wire);
    var output: [32]u8 = undefined;
    for ([_]usize{ 1, 15, 16, 17, wire.len }) |chunk_size| {
        try std.testing.expectError(error.BadMiddleProxyChecksum, feedTestStream(.s2c, .intermediate, &wire, chunk_size, &output));
    }
}

test "middle proxy context still enforces configured c2s cap" {
    const allocator = std.testing.allocator;
    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.initWithBuffer(
        allocator,
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
        64 * 1024,
    );
    defer ctx.deinit();

    const payload_len = 96 * 1024;
    const packet = try allocator.alloc(u8, 4 + payload_len);
    defer allocator.free(packet);
    std.mem.writeInt(u32, packet[0..4], payload_len, .little);
    @memset(packet[4..], 0x42);

    var out_buf: [128]u8 = undefined;
    try std.testing.expectError(error.MiddleProxyBufferOverflow, ctx.encapsulateC2S(packet, &out_buf));
}

test "middle proxy context grows s2c buffer on demand within configured cap" {
    const allocator = std.testing.allocator;
    var counting = std.testing.FailingAllocator.init(allocator, .{});
    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    var ctx = try MiddleProxyContext.initWithBuffer(
        counting.allocator(),
        crypto.AesCbc.init(&key, &iv),
        crypto.AesCbc.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        .intermediate,
        null,
        128 * 1024,
    );
    defer ctx.deinit();

    try std.testing.expectEqual(MiddleProxyContext.initial_stream_buffer_size, ctx.s2c_buf.len);

    const conn_data_len = 96 * 1024;
    const total_len: usize = 28 + conn_data_len;
    const padded_len = (total_len + 15) & ~@as(usize, 15);
    const plain = try allocator.alloc(u8, padded_len);
    defer allocator.free(plain);
    @memset(plain, 0);

    std.mem.writeInt(u32, plain[0..4], @intCast(total_len), .little);
    std.mem.writeInt(i32, plain[4..8], 0, .little);
    @memcpy(plain[8..12], &rpc_proxy_ans);
    std.mem.writeInt(u32, plain[12..16], 0, .little);
    @memcpy(plain[16..24], &ctx.conn_id);
    @memset(plain[24 .. 24 + conn_data_len], 0x5a);
    const checksum = crc32(plain[0 .. total_len - 4]);
    std.mem.writeInt(u32, plain[total_len - 4 .. total_len], checksum, .little);
    var pad_off = total_len;
    while (pad_off < padded_len) : (pad_off += 4) {
        std.mem.writeInt(u32, plain[pad_off..][0..4], 4, .little);
    }

    const second_plain = try allocator.dupe(u8, plain);
    defer allocator.free(second_plain);
    std.mem.writeInt(i32, second_plain[4..8], 1, .little);
    std.mem.writeInt(u32, second_plain[total_len - 4 ..][0..4], crc32(second_plain[0 .. total_len - 4]), .little);
    var enc = crypto.AesCbc.init(&key, &iv);
    try enc.encryptInPlace(plain);

    var first_out: [16]u8 = undefined;
    const first = try ctx.decapsulateS2C(plain[0..16], &first_out);
    try std.testing.expectEqual(@as(usize, 0), first.len);
    try std.testing.expect(!ctx.s2cAtFrameBoundary());

    const required = try ctx.requiredS2cScratchCapacity(plain[16..]);
    const out_buf = try allocator.alloc(u8, required);
    defer allocator.free(out_buf);

    const out = try ctx.decapsulateS2C(plain[16..], out_buf);
    try std.testing.expectEqual(@as(usize, 4 + conn_data_len), out.len);
    try std.testing.expectEqual(@as(usize, 0), ctx.s2c_len);
    try std.testing.expectEqual(@as(usize, 0), ctx.s2c_decrypted_len);
    try std.testing.expect(ctx.s2cAtFrameBoundary());
    try std.testing.expectEqual(MiddleProxyContext.retained_stream_buffer_limit, ctx.s2c_buf.len);
    try std.testing.expectEqual(@as(usize, 3), counting.allocations);
    try enc.encryptInPlace(second_plain);
    const second = try ctx.decapsulateS2C(second_plain, out_buf);
    try std.testing.expectEqual(@as(usize, 4 + conn_data_len), second.len);
    for (second[4..]) |byte| try std.testing.expectEqual(@as(u8, 0x5a), byte);
    try std.testing.expectEqual(@as(usize, 3), counting.allocations);
    for (0..MiddleProxyContext.small_drains_before_shrink) |i| {
        var noop: [16]u8 = undefined;
        for (0..4) |j| std.mem.writeInt(u32, noop[j * 4 ..][0..4], 4, .little);
        try enc.encryptInPlace(&noop);
        try std.testing.expectEqual(@as(usize, 0), (try ctx.decapsulateS2C(&noop, out_buf)).len);
        if (i + 1 < MiddleProxyContext.small_drains_before_shrink) {
            try std.testing.expectEqual(MiddleProxyContext.retained_stream_buffer_limit, ctx.s2c_buf.len);
        }
    }
    try std.testing.expectEqual(MiddleProxyContext.initial_stream_buffer_size, ctx.s2c_buf.len);
    try std.testing.expect(ctx.s2cAtFrameBoundary());
}

test "middle proxy KDF rejects inputs beyond its fixed buffer" {
    const nonce: [16]u8 = @splat(0);
    const timestamp: [4]u8 = @splat(0);
    const port: [2]u8 = @splat(0);
    const oversized_secret: [512]u8 = @splat(0);

    try std.testing.expectError(error.KdfInputTooLong, getAesKeyAndIv(
        &nonce,
        &nonce,
        &timestamp,
        null,
        &port,
        "CLIENT",
        null,
        &port,
        &oversized_secret,
        null,
        null,
    ));
}
