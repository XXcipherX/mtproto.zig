const std = @import("std");
const net = @import("net_helpers.zig");
const runtime_time = @import("runtime/time.zig");
const crypto = @import("crypto/crypto.zig");
const middleproxy = @import("protocol/middleproxy.zig");
const obfuscation = @import("protocol/obfuscation.zig");
const constants = @import("protocol/constants.zig");
const tls = @import("protocol/tls.zig");
const connection = @import("proxy/connection.zig");

const Mode = enum {
    bench,
    handshake,
    handshake_path,
    soak,
};

const Options = struct {
    mode: Mode = .bench,
    seconds: u32 = 30,
    threads: usize = 0,
    max_payload: usize = 128 * 1024,
    iterations: usize = 1_000_000,
    candidate_count: usize = 4,
};

const SoakShared = struct {
    deadline_ms: i64,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    total_ops: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    total_in_bytes: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    total_out_bytes: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    errors: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
};

const WorkerArgs = struct {
    worker_id: usize,
    max_payload: usize,
    shared: *SoakShared,
};

const payload_alignment: usize = 4;

pub fn main(init: std.process.Init) !void {
    const allocator = std.heap.page_allocator;

    const opts = parseArgs(allocator, init.minimal.args) catch |err| {
        if (err != error.ShowHelp) {
            std.debug.print("error: {any}\n\n", .{err});
        }
        printUsage();
        if (err == error.ShowHelp) return;
        return err;
    };

    switch (opts.mode) {
        .bench => try runBench(allocator),
        .handshake => try runHandshakeBench(allocator, opts.iterations),
        .handshake_path => try runHandshakePathBench(allocator, opts),
        .soak => try runSoak(allocator, opts),
    }
}

fn runBench(allocator: std.mem.Allocator) !void {
    const sizes = [_]usize{ 64, 256, 1024, 4096, 16384, 65536, 131072 };
    const target_bytes = 128 * 1024 * 1024;

    std.debug.print("benchmark: encapsulateSingleMessageC2S (proto={s})\n", .{@tagName(constants.ProtoTag.intermediate)});
    std.debug.print("payload_bytes iterations ns_per_op in_mib_per_s out_mib_per_s\n", .{});

    for (sizes) |payload_size| {
        var ctx = try initContext(allocator, .intermediate);
        defer ctx.deinit();

        const payload = try allocator.alloc(u8, payload_size);
        defer allocator.free(payload);
        fillPayload(payload);

        const out_buf = try allocator.alloc(u8, payload_size + 256);
        defer allocator.free(out_buf);

        var iters = target_bytes / payload_size;
        if (iters < 1_000) iters = 1_000;
        if (iters > 300_000) iters = 300_000;

        const warmup_iters = @min(iters, 256);
        var w: usize = 0;
        while (w < warmup_iters) : (w += 1) {
            payload[0] +%= 1;
            _ = try ctx.encapsulateSingleMessageC2S(payload, (w & 1) == 1, out_buf);
        }

        const start_ns = runtime_time.monotonicNano();

        var produced_out_bytes: u64 = 0;
        var i: usize = 0;
        while (i < iters) : (i += 1) {
            payload[0] +%= 1;
            const written = try ctx.encapsulateSingleMessageC2S(payload, (i & 1) == 1, out_buf);
            produced_out_bytes += @as(u64, @intCast(written));
        }

        const elapsed_ns = positiveElapsedNs(start_ns);
        const total_in_bytes = @as(u64, @intCast(payload_size)) * @as(u64, @intCast(iters));
        const ns_per_op = elapsedNsPerOp(elapsed_ns, iters);

        std.debug.print("{d} {d} {d} {d} {d}\n", .{
            payload_size,
            iters,
            ns_per_op,
            bytesPerSecToMiB(total_in_bytes, elapsed_ns),
            bytesPerSecToMiB(produced_out_bytes, elapsed_ns),
        });
    }
}

fn runHandshakeBench(allocator: std.mem.Allocator, iterations: usize) !void {
    const bench_secret: [16]u8 = @splat(0x42);
    const user_secrets = [_]tls.UserSecret{.{ .name = "bench", .secret = bench_secret }};
    const handshake = buildTlsBenchmarkHandshake(&bench_secret, 0x11223344);

    const warmup_iters = @min(iterations, @as(usize, 2000));
    var warmup: usize = 0;
    while (warmup < warmup_iters) : (warmup += 1) {
        var validation = (try tls.validateTlsHandshake(
            allocator,
            &handshake,
            &user_secrets,
            true,
        )) orelse return error.BenchmarkValidationFailed;
        validation.wipe();
    }

    const start_ns = runtime_time.monotonicNano();
    var matched: usize = 0;
    var checksum: u64 = 0;
    var i: usize = 0;
    while (i < iterations) : (i += 1) {
        var validation = (try tls.validateTlsHandshake(
            allocator,
            &handshake,
            &user_secrets,
            true,
        )) orelse return error.BenchmarkValidationFailed;
        matched += 1;
        checksum +%= @as(u64, validation.timestamp);
        validation.wipe();
    }

    const elapsed_ns = positiveElapsedNs(start_ns);
    std.debug.print("benchmark: validateTlsHandshake\n", .{});
    std.debug.print("iterations matched ns_per_op ops_per_sec checksum\n", .{});
    std.debug.print("{d} {d} {d} {d} {d}\n", .{
        iterations,
        matched,
        elapsedNsPerOp(elapsed_ns, iterations),
        operationsPerSecond(iterations, elapsed_ns),
        checksum,
    });

    // Measure response construction separately from the much cheaper validation.
    const template = tls.buildServerHelloTemplate(42);
    const samples = @min(iterations, 20_000);
    var scratch: [tls.max_server_hello_len]u8 = undefined;
    for ([_]bool{ false, true }) |pq| {
        var start: i128 = undefined;
        for (0..samples + 100) |round| {
            if (round == 100) start = runtime_time.monotonicNano();
            const response = if (pq)
                try tls.buildServerHelloPqInto(&scratch, &bench_secret, handshake[11..43], handshake[44..76], 0x1301, tls.default_fake_cert_size)
            else
                try tls.buildServerHelloWithTemplateInto(&scratch, &template, &bench_secret, handshake[11..43], handshake[44..76], 0x1301);
            std.mem.doNotOptimizeAway(response.ptr);
        }
        const duration = positiveElapsedNs(start);
        std.debug.print("ServerHello {s} iterations={d} ns_per_op={d}\n", .{
            if (pq) "X25519MLKEM768" else "X25519", samples, elapsedNsPerOp(duration, samples),
        });
    }
}

fn runHandshakePathBench(allocator: std.mem.Allocator, opts: Options) !void {
    if (opts.candidate_count == 0 or opts.candidate_count > 16) return error.InvalidArgument;

    const bench_secret: [16]u8 = @splat(0x33);
    const user_secrets = [_]obfuscation.UserSecret{.{ .name = "bench", .secret = bench_secret }};

    var handshakes: [8][constants.handshake_len]u8 = undefined;
    for (&handshakes, 0..) |*handshake, idx| {
        handshake.* = buildObfuscationHandshake(
            &bench_secret,
            .intermediate,
            @intCast(idx + 1),
            @intCast(23 + idx * 11),
        );
    }

    var candidates: [16]net.Address = undefined;
    fillBenchmarkCandidates(&candidates);
    const windows = candidates.len - opts.candidate_count + 1;

    var candidate_state = connection.BenchCandidatePath{};
    defer candidate_state.deinit(allocator);

    const warmup_iters = @min(opts.iterations, @as(usize, 2000));
    var warmup: usize = 0;
    while (warmup < warmup_iters) : (warmup += 1) {
        const handshake_idx = warmup % handshakes.len;
        var parsed = obfuscation.ObfuscationParams.fromHandshake(
            &handshakes[handshake_idx],
            &user_secrets,
        ) orelse return error.BenchmarkValidationFailed;
        parsed.params.wipe();

        const base = if (windows > 1) warmup % windows else 0;
        _ = try candidate_state.apply(
            allocator,
            candidates[base .. base + opts.candidate_count],
        );
    }

    const start_ns = runtime_time.monotonicNano();
    var matched: usize = 0;
    var checksum: u64 = 0;
    var i: usize = 0;
    while (i < opts.iterations) : (i += 1) {
        const handshake_idx = i % handshakes.len;
        var parsed = obfuscation.ObfuscationParams.fromHandshake(
            &handshakes[handshake_idx],
            &user_secrets,
        ) orelse return error.BenchmarkValidationFailed;
        const dc_idx = parsed.params.dc_idx;
        parsed.params.wipe();
        matched += 1;

        const base = if (windows > 1) i % windows else 0;
        const candidate_slice = candidates[base .. base + opts.candidate_count];
        const candidate_len = try candidate_state.apply(allocator, candidate_slice);

        checksum +%= @as(u64, @intCast(candidate_len));
        checksum +%= @as(u64, @intCast(@abs(dc_idx)));
        checksum +%= candidate_slice[0].getPort();
    }

    const elapsed_ns = positiveElapsedNs(start_ns);
    std.debug.print("benchmark: obfuscated handshake and candidate staging\n", .{});
    std.debug.print("iterations candidate_count matched ns_per_op ops_per_sec checksum\n", .{});
    std.debug.print("{d} {d} {d} {d} {d} {d}\n", .{
        opts.iterations,
        opts.candidate_count,
        matched,
        elapsedNsPerOp(elapsed_ns, opts.iterations),
        operationsPerSecond(opts.iterations, elapsed_ns),
        checksum,
    });
}

fn positiveElapsedNs(start_ns: i128) u64 {
    const elapsed_ns = runtime_time.monotonicNano() - start_ns;
    if (elapsed_ns <= 0) return 1;
    return @intCast(elapsed_ns);
}

fn operationsPerSecond(iterations: usize, elapsed_ns: u64) u64 {
    if (elapsed_ns == 0) return 0;
    const numerator = @as(u128, iterations) * std.time.ns_per_s;
    return @intCast(numerator / elapsed_ns);
}

fn runSoak(allocator: std.mem.Allocator, opts: Options) !void {
    const start_ms = runtime_time.monotonicMilli();
    const duration_ms = @as(i64, @intCast(opts.seconds)) * 1000;

    var shared = SoakShared{
        .deadline_ms = start_ms + duration_ms,
    };

    std.debug.print("soak: workers={d} duration={d}s max_payload={d}\n", .{
        opts.threads,
        opts.seconds,
        opts.max_payload,
    });

    const threads = try allocator.alloc(std.Thread, opts.threads);
    defer allocator.free(threads);
    var spawned: usize = 0;
    var joined = false;
    errdefer {
        if (!joined) {
            shared.stop.store(true, .release);
            for (threads[0..spawned]) |thread| thread.join();
        }
    }

    for (0..opts.threads) |worker_id| {
        const worker = WorkerArgs{
            .worker_id = worker_id,
            .max_payload = opts.max_payload,
            .shared = &shared,
        };
        threads[spawned] = try std.Thread.spawn(.{}, soakWorker, .{worker});
        spawned += 1;
    }

    for (threads[0..spawned]) |thread| {
        thread.join();
    }
    joined = true;

    const end_ms = runtime_time.monotonicMilli();
    const elapsed_ms_i64 = @max(@as(i64, 1), end_ms - start_ms);
    const elapsed_ms: u64 = @intCast(elapsed_ms_i64);

    const ops = shared.total_ops.load(.monotonic);
    const in_bytes = shared.total_in_bytes.load(.monotonic);
    const out_bytes = shared.total_out_bytes.load(.monotonic);
    const errors = shared.errors.load(.monotonic);

    std.debug.print("result: ops={d} ops/s={d} in_mib/s={d} out_mib/s={d} errors={d}\n", .{
        ops,
        perSec(ops, elapsed_ms),
        bytesPerSecToMiBMs(in_bytes, elapsed_ms),
        bytesPerSecToMiBMs(out_bytes, elapsed_ms),
        errors,
    });

    if (errors != 0 or ops == 0) {
        return error.SoakFailed;
    }
}

fn soakWorker(args: WorkerArgs) void {
    const allocator = std.heap.page_allocator;

    var ctx = initContext(allocator, .intermediate) catch {
        _ = args.shared.errors.fetchAdd(1, .monotonic);
        return;
    };
    defer ctx.deinit();

    const payload_buf = allocator.alloc(u8, args.max_payload) catch {
        _ = args.shared.errors.fetchAdd(1, .monotonic);
        return;
    };
    defer allocator.free(payload_buf);
    fillPayload(payload_buf);

    const out_buf = allocator.alloc(u8, args.max_payload + 256) catch {
        _ = args.shared.errors.fetchAdd(1, .monotonic);
        return;
    };
    defer allocator.free(out_buf);

    var rng_state = makeSeed(args.worker_id);
    var ops: u64 = 0;
    var in_bytes: u64 = 0;
    var out_bytes: u64 = 0;
    // Results are read only after join. Publish once, including on an error
    // after partial progress, instead of contending on three shared cache lines.
    defer {
        _ = args.shared.total_ops.fetchAdd(ops, .monotonic);
        _ = args.shared.total_in_bytes.fetchAdd(in_bytes, .monotonic);
        _ = args.shared.total_out_bytes.fetchAdd(out_bytes, .monotonic);
    }

    while (!args.shared.stop.load(.acquire) and runtime_time.monotonicMilli() < args.shared.deadline_ms) {
        const payload_len = nextPayloadLen(&rng_state, args.max_payload);
        payload_buf[0] +%= 1;
        const quickack = (nextRand(&rng_state) & 1) == 1;

        const written = ctx.encapsulateSingleMessageC2S(payload_buf[0..payload_len], quickack, out_buf) catch {
            _ = args.shared.errors.fetchAdd(1, .monotonic);
            return;
        };

        ops +%= 1;
        in_bytes +%= @intCast(payload_len);
        out_bytes +%= @intCast(written);
    }
}

fn initContext(allocator: std.mem.Allocator, proto_tag: constants.ProtoTag) !middleproxy.MiddleProxyContext {
    const key: [32]u8 = @splat(0);
    const iv: [16]u8 = @splat(0);

    return middleproxy.MiddleProxyContext.init(
        allocator,
        crypto.AesCbcEncryptor.init(&key, &iv),
        crypto.AesCbcDecryptor.init(&key, &iv),
        [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 },
        -2,
        net.ip4(.{ 10, 20, 30, 40 }, 12345),
        net.ip4(.{ 91, 105, 192, 110 }, 443),
        proto_tag,
        null,
    );
}

fn fillPayload(buf: []u8) void {
    for (buf, 0..) |*byte, idx| {
        byte.* = @truncate((idx * 17 + 11) % 251);
    }
}

fn buildTlsBenchmarkHandshake(
    secret: *const [16]u8,
    timestamp: u32,
) [126]u8 {
    var handshake: [126]u8 = @splat(0);
    handshake[0] = constants.tls_record_handshake;
    handshake[1] = 0x03;
    handshake[2] = 0x01;
    std.mem.writeInt(u16, handshake[3..5], @intCast(handshake.len - 5), .big);
    handshake[5] = 0x01;
    std.mem.writeInt(u24, handshake[6..9], @intCast(handshake.len - 9), .big);
    handshake[9] = 0x03;
    handshake[10] = 0x03;
    handshake[43] = 32;
    @memset(handshake[44..76], 0xaa);
    std.mem.writeInt(u16, handshake[76..78], 2, .big);
    std.mem.writeInt(u16, handshake[78..80], 0x1301, .big);
    handshake[80] = 1;
    handshake[81] = 0;
    std.mem.writeInt(u16, handshake[82..84], 42, .big);
    @memcpy(handshake[84..94], &[_]u8{ 0, 0x33, 0, 38, 0, 36, 0, 0x1d, 0, 32 });
    @memset(handshake[94..126], 0x42);

    const canonical = crypto.sha256Hmac(secret, &handshake);
    @memcpy(handshake[constants.tls_digest_pos..][0..28], canonical[0..28]);

    var timestamp_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &timestamp_bytes, timestamp, .little);
    for (timestamp_bytes, 0..) |byte, idx| {
        handshake[constants.tls_digest_pos + 28 + idx] = canonical[28 + idx] ^ byte;
    }
    return handshake;
}

fn buildObfuscationHandshake(
    secret: *const [16]u8,
    proto_tag: constants.ProtoTag,
    dc_idx: i16,
    nonce_seed: u8,
) [constants.handshake_len]u8 {
    var nonce: [constants.handshake_len]u8 = @splat(0);
    for (&nonce, 0..) |*byte, idx| {
        byte.* = @truncate((idx * 29 + nonce_seed) % 251);
    }

    const tag_bytes = proto_tag.toBytes();
    @memcpy(nonce[constants.proto_tag_pos..][0..4], &tag_bytes);
    std.mem.writeInt(i16, nonce[constants.dc_idx_pos..][0..2], dc_idx, .little);

    var key_input: [constants.prekey_len + 16]u8 = undefined;
    defer std.crypto.secureZero(u8, &key_input);
    @memcpy(
        key_input[0..constants.prekey_len],
        nonce[constants.skip_len .. constants.skip_len + constants.prekey_len],
    );
    @memcpy(key_input[constants.prekey_len..], secret);

    var decrypt_key = crypto.sha256(&key_input);
    defer std.crypto.secureZero(u8, &decrypt_key);
    var decrypt_iv = std.mem.readInt(
        u128,
        nonce[constants.skip_len + constants.prekey_len ..][0..constants.iv_len],
        .big,
    );
    defer std.crypto.secureZero(u8, std.mem.asBytes(&decrypt_iv));

    var encrypted = nonce;
    var encryptor = crypto.AesCtr.init(&decrypt_key, decrypt_iv);
    defer encryptor.wipe();
    encryptor.apply(&encrypted);

    var handshake = nonce;
    @memcpy(handshake[constants.proto_tag_pos..], encrypted[constants.proto_tag_pos..]);
    return handshake;
}

fn fillBenchmarkCandidates(out: *[16]net.Address) void {
    for (out, 0..) |*addr, idx| {
        addr.* = net.ip4(
            .{ 149, 154, 167, @intCast(100 + idx) },
            constants.tg_datacenter_port + @as(u16, @intCast(idx)),
        );
    }
}

fn parseArgs(allocator: std.mem.Allocator, process_args: std.process.Args) !Options {
    var opts = Options{};

    var args = try process_args.iterateAllocator(allocator);
    defer args.deinit();

    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "bench")) {
            opts.mode = .bench;
            continue;
        }
        if (std.mem.eql(u8, arg, "handshake")) {
            opts.mode = .handshake;
            continue;
        }
        if (std.mem.eql(u8, arg, "handshake-path")) {
            opts.mode = .handshake_path;
            continue;
        }
        if (std.mem.eql(u8, arg, "soak")) {
            opts.mode = .soak;
            continue;
        }
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            return error.ShowHelp;
        }
        if (std.mem.startsWith(u8, arg, "--seconds=")) {
            opts.seconds = try parsePositiveU32(arg["--seconds=".len..]);
            continue;
        }
        if (std.mem.startsWith(u8, arg, "--threads=")) {
            opts.threads = try parsePositiveUsize(arg["--threads=".len..]);
            continue;
        }
        if (std.mem.startsWith(u8, arg, "--max-payload=")) {
            opts.max_payload = try parsePositiveUsize(arg["--max-payload=".len..]);
            continue;
        }
        if (std.mem.startsWith(u8, arg, "--iterations=")) {
            opts.iterations = try parsePositiveUsize(arg["--iterations=".len..]);
            continue;
        }
        if (std.mem.startsWith(u8, arg, "--candidate-count=")) {
            opts.candidate_count = try parsePositiveUsize(arg["--candidate-count=".len..]);
            continue;
        }

        return error.InvalidArgument;
    }

    if (opts.threads == 0) {
        const cpu_count = std.Thread.getCpuCount() catch 4;
        opts.threads = @max(@as(usize, 1), cpu_count);
    }

    if (opts.max_payload < 64) return error.InvalidArgument;
    if (opts.candidate_count == 0 or opts.candidate_count > 16) return error.InvalidArgument;

    return opts;
}

fn parsePositiveU32(text: []const u8) !u32 {
    const value = try std.fmt.parseInt(u32, text, 10);
    if (value == 0) return error.InvalidArgument;
    return value;
}

fn parsePositiveUsize(text: []const u8) !usize {
    const value = try std.fmt.parseInt(usize, text, 10);
    if (value == 0) return error.InvalidArgument;
    return value;
}

fn printUsage() void {
    std.debug.print(
        \\Usage:
        \\  zig build bench
        \\  zig build bench -- --help
        \\  zig build bench -- handshake --iterations=500000
        \\  zig build bench -- handshake-path --iterations=500000 --candidate-count=4
        \\  zig build soak -- --seconds=30 --threads=8 --max-payload=131072
        \\
        \\Modes:
        \\  bench (default): microbenchmark for C2S encapsulation
        \\  handshake: microbenchmark for structurally valid FakeTLS validation
        \\  handshake-path: obfuscated handshake parsing + candidate staging
        \\  soak: multithreaded crash/stability stress test
        \\Flags:
        \\  --iterations=N       iterations for handshake and handshake-path
        \\  --candidate-count=N  candidate list size for handshake-path (1..16)
        \\
    , .{});
}

fn elapsedNsPerOp(elapsed_ns: u64, iters: usize) u64 {
    if (iters == 0) return 0;
    return elapsed_ns / @as(u64, @intCast(iters));
}

fn bytesPerSecToMiB(bytes: u64, elapsed_ns: u64) u64 {
    if (elapsed_ns == 0) return 0;
    const numerator = @as(u128, bytes) * std.time.ns_per_s;
    const denominator = @as(u128, elapsed_ns) * 1024 * 1024;
    return @intCast(numerator / denominator);
}

fn perSec(value: u64, elapsed_ms: u64) u64 {
    if (elapsed_ms == 0) return 0;
    const numerator = @as(u128, value) * 1000;
    return @intCast(numerator / elapsed_ms);
}

fn bytesPerSecToMiBMs(bytes: u64, elapsed_ms: u64) u64 {
    if (elapsed_ms == 0) return 0;
    const numerator = @as(u128, bytes) * 1000;
    const denominator = @as(u128, elapsed_ms) * 1024 * 1024;
    return @intCast(numerator / denominator);
}

fn makeSeed(worker_id: usize) u64 {
    const now_ms = runtime_time.monotonicMilli();
    const base: u64 = if (now_ms >= 0)
        @intCast(now_ms)
    else
        @intCast(-now_ms);
    var seed = base ^ (@as(u64, @intCast(worker_id + 1)) *% 0x9e3779b97f4a7c15);
    if (seed == 0) seed = 1;
    return seed;
}

fn nextRand(state: *u64) u64 {
    state.* = state.* *% 6364136223846793005 +% 1442695040888963407;
    return state.*;
}

fn nextPayloadLen(state: *u64, max_payload: usize) usize {
    const hot_sizes = [_]usize{ 64, 256, 1024, 4096, 16384, 32768, 65532, 65536, 65540, 131072 };
    // Middleproxy C2S encapsulation accepts only 4-byte-aligned payloads.
    const aligned_max = max_payload - (max_payload % payload_alignment);
    std.debug.assert(aligned_max >= payload_alignment);

    const pick_hot = (nextRand(state) % 10) < 7;
    if (pick_hot) {
        const idx: usize = @intCast(nextRand(state) % hot_sizes.len);
        return @min(hot_sizes[idx], aligned_max);
    }

    const aligned_slots: u64 = @intCast(aligned_max / payload_alignment);
    return (1 + @as(usize, @intCast(nextRand(state) % aligned_slots))) * payload_alignment;
}

// Keep this prefix on every benchmark-owned test: build.zig filters this root
// while the unfiltered main root retains all shared protocol tests.
test "benchmark: soak payload lengths stay aligned and in range" {
    var state: u64 = 0x0123_4567_89ab_cdef;
    const max_payload: usize = 131071;
    const aligned_max = max_payload - (max_payload % payload_alignment);

    for (0..4096) |_| {
        const payload_len = nextPayloadLen(&state, max_payload);
        try std.testing.expect(payload_len >= payload_alignment);
        try std.testing.expect(payload_len <= aligned_max);
        try std.testing.expectEqual(@as(usize, 0), payload_len % payload_alignment);
    }
}

test "benchmark: FakeTLS benchmark handshake remains structurally valid" {
    const secret: [16]u8 = @splat(0x42);
    const users = [_]tls.UserSecret{.{ .name = "bench", .secret = secret }};
    const handshake = buildTlsBenchmarkHandshake(&secret, 0x11223344);

    var validation = (try tls.validateTlsHandshake(
        std.testing.allocator,
        &handshake,
        &users,
        true,
    )) orelse return error.BenchmarkValidationFailed;
    defer validation.wipe();

    try std.testing.expectEqual(@as(u32, 0x11223344), validation.timestamp);
}

test "benchmark: obfuscated benchmark handshake roundtrips" {
    const secret: [16]u8 = @splat(0x33);
    const users = [_]obfuscation.UserSecret{.{ .name = "bench", .secret = secret }};
    const handshake = buildObfuscationHandshake(&secret, .intermediate, -4, 23);

    var parsed = obfuscation.ObfuscationParams.fromHandshake(&handshake, &users) orelse {
        return error.BenchmarkValidationFailed;
    };
    defer parsed.params.wipe();

    try std.testing.expectEqual(constants.ProtoTag.intermediate, parsed.params.proto_tag);
    try std.testing.expectEqual(@as(i16, -4), parsed.params.dc_idx);
}
