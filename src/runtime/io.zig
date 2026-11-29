//! Direct CLI output and bounded Linux daemon logging without an Io context.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

// Set once during startup, before either relay starts its workers.
pub var log_level: std.log.Level = .info;
pub const log_record_capacity = 4096; // Linux PIPE_BUF
// Published before workers start and retired after they join.
var log_pipe_write_fd: linux.fd_t = -1;
var log_drained = std.atomic.Value(u32).init(0);

/// Takes ownership of the page-allocated startup output, including on error.
pub fn startDaemonLogging(startup_output: ?[]u8) !void {
    if (builtin.target.os.tag != .linux) {
        writeStartupOutput(startup_output);
        return;
    }
    errdefer writeStartupOutput(startup_output);
    var pipe: [2]linux.fd_t = undefined;
    const err = linux.errno(linux.pipe2(&pipe, .{ .CLOEXEC = true }));
    if (err != .SUCCESS) return std.posix.unexpectedErrno(err);
    errdefer {
        _ = linux.close(pipe[0]);
        _ = linux.close(pipe[1]);
    }
    const flags: u32 = @bitCast(linux.O{ .NONBLOCK = true });
    const set_err = linux.errno(linux.fcntl(pipe[1], linux.F.SETFL, flags));
    if (set_err != .SUCCESS) return std.posix.unexpectedErrno(set_err);

    log_drained.store(0, .monotonic);
    const writer = try std.Thread.spawn(.{ .stack_size = 128 * 1024 }, drainLogPipe, .{ pipe[0], startup_output });
    writer.detach();
    log_pipe_write_fd = pipe[1];
}

pub fn stopDaemonLogging() void {
    if (builtin.target.os.tag != .linux or log_pipe_write_fd == -1) return;
    _ = linux.close(log_pipe_write_fd);
    log_pipe_write_fd = -1;
    // Flush before a normal exit, but never join a writer blocked on stderr.
    const timeout: linux.timespec = .{ .sec = 0, .nsec = 100 * std.time.ns_per_ms };
    _ = linux.futex_4arg(&log_drained.raw, .{ .cmd = .WAIT, .private = true }, 0, &timeout);
}

pub fn writeLogRecord(bytes: []const u8) void {
    if (builtin.target.os.tag == .linux and log_pipe_write_fd != -1) {
        std.debug.assert(bytes.len <= log_record_capacity);
        // Each whole record fits one atomic pipe write. A full pipe drops it.
        _ = linux.write(log_pipe_write_fd, bytes.ptr, bytes.len);
        return;
    }
    writeStderr(bytes);
}

fn writeStartupOutput(startup_output: ?[]u8) void {
    const bytes = startup_output orelse return;
    defer std.heap.page_allocator.free(bytes);
    defer std.crypto.secureZero(u8, bytes);
    writeStderr(bytes);
}

fn drainLogPipe(fd: linux.fd_t, startup_output: ?[]u8) void {
    defer {
        _ = linux.close(fd);
        log_drained.store(1, .release);
        _ = linux.futex_3arg(&log_drained.raw, .{ .cmd = .WAKE, .private = true }, 1);
    }
    // Keep the banner and startup diagnostics ahead of every queued record.
    writeStartupOutput(startup_output);
    var buf: [log_record_capacity]u8 = undefined;
    while (true) {
        const rc = linux.read(fd, &buf, buf.len);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return;
                writeLinuxFd(linux.STDERR_FILENO, buf[0..rc]);
            },
            .INTR => continue,
            else => return,
        }
    }
}

/// Share the logger's filter with call sites that prepare expensive arguments.
pub fn logEnabled(comptime level: std.log.Level, comptime scope: @EnumLiteral()) bool {
    return std.log.logEnabled(level, scope) and @backingInt(level) <= @backingInt(log_level);
}

pub fn writeStdout(bytes: []const u8) void {
    if (builtin.target.os.tag == .linux) {
        writeLinuxFd(std.os.linux.STDOUT_FILENO, bytes);
        return;
    }
    var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded_io.deinit();
    std.Io.File.stdout().writeStreamingAll(threaded_io.io(), bytes) catch {};
}

pub fn writeStderr(bytes: []const u8) void {
    if (builtin.target.os.tag == .linux) {
        writeLinuxFd(std.os.linux.STDERR_FILENO, bytes);
        return;
    }
    var threaded_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded_io.deinit();
    std.Io.File.stderr().writeStreamingAll(threaded_io.io(), bytes) catch {};
}

fn writeLinuxFd(fd: i32, bytes: []const u8) void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = linux.write(fd, bytes[offset..].ptr, bytes.len - offset);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return;
                offset += rc;
            },
            .INTR => continue,
            else => return,
        }
    }
}
