// SPDX-License-Identifier: GPL-2.0-only
// Origin: leaselinkd src/kea_hook/main.zig (branch dmz-leased, 37cd339), updated to dmzd's names-socket API (R-DNSN-12); see ../README.md.
//
// kea-leaselink <hook point>: the target of Kea's libdhcp_run_script.so. It turns the hook point and Kea's KEA_LEASE4_* / KEA_LEASES4_AT<i>_*
// environment into lease events (docs/contracts/lease-event.md section 3) and sends them in ONE request line to the names daemon's unix socket
// (docs/contracts/names-socket.md): {"cmd":"event","events":[...]}\n, then reads the one answer line. Behaviour equals the Go child
// `dmzd dns-hook` (internal/dnsnames HookEvents/SendHook), which the differential test checks:
//   - hostnames are forwarded raw (the zone rules run in the daemon); a removal is forwarded without a hostname (it deletes by address);
//   - the older variable names (LEASE4_*) are the fallback when the KEA_ one is unset or empty;
//   - a single-lease point without an address is an error; a batch entry without an address is skipped; at most 4096 batch entries;
//   - everything (connect, send, answer) is bounded by one 2 s deadline: Kea is never blocked longer, and a daemon that is down loses the
//     event, which the next reconcile repairs (R-DNSN-4).
// Exit status: 0 sent (or nothing to send), 1 failure (message on stderr), 2 usage.
const std = @import("std");
const common = @import("common");
const c = @import("c");

pub const max_batch_entries = 4096;
const timeout_ms = 2000;
const socket_suffix = "/run/dmz/dnsnames.sock";

pub const Event = struct { point: []const u8, hostname: []const u8, address: []const u8, mac: []const u8, cltt: i64, valid_lft: i64, state: i64 };

const Deadline = struct {
    at_ms: i64,
    fn init(ms: i64) Deadline {
        return .{ .at_ms = monotonicMilliseconds() + ms };
    }
    fn remainingMs(self: Deadline) !c_int {
        const remaining = self.at_ms - monotonicMilliseconds();
        if (remaining <= 0) return error.DaemonTimeout;
        return @intCast(@min(remaining, @as(i64, std.math.maxInt(c_int))));
    }
};

pub fn main(init: std.process.Init) void {
    _ = c.signal(c.SIGPIPE, c.SIG_IGN);
    const allocator = init.arena.allocator();
    const args = init.minimal.args.toSlice(allocator) catch fail(1, "out of memory");
    var point: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--help") or std.mem.eql(u8, args[i], "-h")) return printHelp(init);
        if (std.mem.eql(u8, args[i], "--loglevel")) {
            i += 1;
            if (i == args.len) fail(2, "usage: kea-leaselink [--loglevel LEVEL] <kea hook point>");
            common.setLogLevel(args[i]) catch fail(2, "invalid log level");
        } else if (point == null) point = args[i] else fail(2, "usage: kea-leaselink [--loglevel LEVEL] <kea hook point>");
    }
    const hook_point = point orelse fail(2, "usage: kea-leaselink [--loglevel LEVEL] <kea hook point>");
    const events = hookEvents(allocator, hook_point, init.environ_map) catch |err| switch (err) {
        error.UnsupportedHookPoint => fail(1, "unsupported Kea hook point"),
        error.NoLeaseAddress => fail(1, "no lease address in the environment"),
        error.NoBatchSize => fail(1, "no batch size"),
        error.BatchTooLarge => fail(1, "batch is too large"),
        error.OutOfMemory => fail(1, "out of memory"),
    };
    if (events.len == 0) return;
    var body: std.Io.Writer.Allocating = .init(allocator);
    writeRequest(&body.writer, events) catch fail(1, "out of memory");
    const root = init.environ_map.get("DMZ_ROOT") orelse "";
    const path = std.fmt.allocPrint(allocator, "{s}{s}", .{ root, socket_suffix }) catch fail(1, "out of memory");
    common.log(.DEBUG, "{s}: {d} event(s) to {s}", .{ hook_point, events.len, path });
    call(allocator, path, body.written(), Deadline.init(timeout_ms)) catch |err| {
        common.log(.ERROR, "kea-leaselink: {s}: {t}", .{ hook_point, err });
        std.process.exit(1);
    };
}

fn fail(status: u8, message: []const u8) noreturn {
    common.log(.ERROR, "kea-leaselink: {s}", .{message});
    std.process.exit(status);
}

fn printHelp(init: std.process.Init) void {
    var buffer: [1024]u8 = undefined;
    var output = std.Io.File.stdout().writer(init.io, &buffer);
    output.interface.writeAll(help_text) catch return;
    output.interface.flush() catch return;
}
const help_text =
    \\Usage: kea-leaselink [--loglevel LEVEL] HOOK_POINT
    \\
    \\Forward the lease event(s) of one Kea run_script call to the dmzd names daemon, then exit.
    \\HOOK_POINT is lease4_committed, leases4_committed, lease4_renew, lease4_release,
    \\lease4_expire, lease4_decline or lease4_recover. The lease is read from KEA_LEASE4_*
    \\(batch: KEA_LEASES4_SIZE and KEA_LEASES4_AT<i>_*); the socket is $DMZ_ROOT/run/dmz/dnsnames.sock.
    \\
;

/// Value of PREFIX+FIELD: the KEA_ variable when it is set and not empty, else the older unprefixed one (empty counts as unset, as in HookEvents).
fn getVar(env: *const std.process.Environ.Map, prefix: []const u8, field: []const u8) []const u8 {
    var buf: [128]u8 = undefined;
    const kea = std.fmt.bufPrint(&buf, "KEA_{s}{s}", .{ prefix, field }) catch return "";
    if (env.get(kea)) |v| if (v.len > 0) return v;
    const plain = std.fmt.bufPrint(&buf, "{s}{s}", .{ prefix, field }) catch return "";
    return env.get(plain) orelse "";
}

/// strconv.ParseInt(s, 10, 64) as the Go child sees it: a syntax error gives 0, a range error the clamped value; `ok` is false for either error.
pub fn parseGoInt(text: []const u8) struct { value: i64, ok: bool } {
    var s = text;
    var neg = false;
    if (s.len > 0 and (s[0] == '+' or s[0] == '-')) {
        neg = s[0] == '-';
        s = s[1..];
    }
    if (s.len == 0) return .{ .value = 0, .ok = false };
    var v: u64 = 0;
    var over = false;
    for (s) |ch| {
        if (ch < '0' or ch > '9') return .{ .value = 0, .ok = false };
        if (!over) {
            const m = @mulWithOverflow(v, 10);
            const a = @addWithOverflow(m[0], ch - '0');
            if (m[1] != 0 or a[1] != 0) over = true else v = a[0];
        }
    }
    const max: u64 = std.math.maxInt(i64);
    if (neg) {
        if (over or v > max + 1) return .{ .value = std.math.minInt(i64), .ok = false };
        return .{ .value = @intCast(-@as(i128, v)), .ok = true };
    }
    if (over or v > max) return .{ .value = std.math.maxInt(i64), .ok = false };
    return .{ .value = @intCast(v), .ok = true };
}

fn trimSpace(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\n\x0b\x0c\r");
}

/// The events of one invocation, as internal/dnsnames HookEvents builds them.
pub fn hookEvents(allocator: std.mem.Allocator, point: []const u8, env: *const std.process.Environ.Map) ![]Event {
    if (!common.isHookPoint(point)) return error.UnsupportedHookPoint;
    if (!std.mem.eql(u8, point, "leases4_committed")) {
        const ev = one(point, env, "LEASE4_");
        if (ev.address.len == 0) return error.NoLeaseAddress;
        const out = try allocator.alloc(Event, 1);
        out[0] = ev;
        return out;
    }
    const size = parseGoInt(trimSpace(getVar(env, "LEASES4_", "SIZE")));
    if (!size.ok or size.value < 0) return error.NoBatchSize;
    if (size.value > max_batch_entries) return error.BatchTooLarge;
    var out: std.ArrayList(Event) = .empty;
    var i: usize = 0;
    while (i < size.value) : (i += 1) {
        var pbuf: [32]u8 = undefined;
        const prefix = std.fmt.bufPrint(&pbuf, "LEASES4_AT{d}_", .{i}) catch unreachable;
        const ev = one(point, env, prefix);
        if (ev.address.len > 0) try out.append(allocator, ev);
    }
    return out.items;
}

fn one(point: []const u8, env: *const std.process.Environ.Map, prefix: []const u8) Event {
    return .{
        .point = point,
        .hostname = getVar(env, prefix, "HOSTNAME"),
        .address = getVar(env, prefix, "ADDRESS"),
        .mac = getVar(env, prefix, "HWADDR"),
        .cltt = parseGoInt(getVar(env, prefix, "CLTT")).value,
        .valid_lft = parseGoInt(getVar(env, prefix, "VALID_LIFETIME")).value,
        .state = parseGoInt(getVar(env, prefix, "STATE")).value,
    };
}

/// One request line: {"cmd":"event","events":[...]}\n. Fields as dnsnames.Event with omitempty (hostname, mac, cltt, valid_lft, state).
pub fn writeRequest(w: *std.Io.Writer, events: []const Event) !void {
    try w.writeAll("{\"cmd\":\"event\",\"events\":[");
    for (events, 0..) |ev, idx| {
        if (idx > 0) try w.writeAll(",");
        try w.writeAll("{\"event\":\"");
        try common.jsonEscape(w, ev.point);
        try w.writeAll("\"");
        if (ev.hostname.len > 0) {
            try w.writeAll(",\"hostname\":\"");
            try common.jsonEscape(w, ev.hostname);
            try w.writeAll("\"");
        }
        try w.writeAll(",\"address\":\"");
        try common.jsonEscape(w, ev.address);
        try w.writeAll("\"");
        if (ev.mac.len > 0) {
            try w.writeAll(",\"mac\":\"");
            try common.jsonEscape(w, ev.mac);
            try w.writeAll("\"");
        }
        if (ev.cltt != 0) try w.print(",\"cltt\":{d}", .{ev.cltt});
        if (ev.valid_lft != 0) try w.print(",\"valid_lft\":{d}", .{ev.valid_lft});
        if (ev.state != 0) try w.print(",\"state\":{d}", .{ev.state});
        try w.writeAll("}");
    }
    try w.writeAll("]}\n");
}

/// The answer line's verdict: ok true, or the daemon's error text.
const Answer = struct { ok: bool = false, @"error": ?[]const u8 = null };

fn call(allocator: std.mem.Allocator, path: []const u8, body: []const u8, deadline: Deadline) !void {
    if (path.len >= 108) return error.NameTooLong;
    const fd = c.socket(c.AF_UNIX, c.SOCK_STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    defer _ = c.close(fd);
    try setNonBlocking(fd);
    var addr: c.struct_sockaddr_un = std.mem.zeroes(c.struct_sockaddr_un);
    addr.sun_family = c.AF_UNIX;
    for (path, 0..) |ch, i| addr.sun_path[i] = @intCast(ch);
    const len = @offsetOf(c.struct_sockaddr_un, "sun_path") + path.len + 1;
    try connectWithDeadline(fd, @ptrCast(&addr), @intCast(len), deadline);
    try sendAll(fd, body, deadline);
    const line = try readLine(allocator, fd, deadline);
    const answer = std.json.parseFromSliceLeaky(Answer, allocator, line, .{ .ignore_unknown_fields = true }) catch return error.UnreadableAnswer;
    if (!answer.ok) {
        common.log(.ERROR, "the names daemon refused the event: {s}", .{answer.@"error" orelse "(no reason)"});
        return error.DaemonRefused;
    }
}

fn readLine(allocator: std.mem.Allocator, fd: c_int, deadline: Deadline) ![]const u8 {
    var line: std.ArrayList(u8) = .empty;
    var chunk: [4096]u8 = undefined;
    while (true) {
        try waitFor(fd, c.POLLIN, deadline);
        const n = c.recv(fd, &chunk, chunk.len, 0);
        if (n < 0 and std.posix.errno(n) == .INTR) continue;
        if (n < 0 and std.posix.errno(n) == .AGAIN) continue;
        if (n < 0) return error.SocketFailed;
        if (n == 0) break;
        const got = chunk[0..@intCast(n)];
        if (std.mem.findScalar(u8, got, '\n')) |nl| {
            try line.appendSlice(allocator, got[0..nl]);
            return line.items;
        }
        try line.appendSlice(allocator, got);
        if (line.items.len > 1 << 20) return error.AnswerTooLarge;
    }
    if (line.items.len == 0) return error.NoAnswer;
    return line.items;
}

fn monotonicMilliseconds() i64 {
    var value: c.struct_timespec = undefined;
    _ = c.clock_gettime(c.CLOCK_MONOTONIC, &value);
    return @as(i64, @intCast(value.tv_sec)) * 1000 + @divTrunc(@as(i64, @intCast(value.tv_nsec)), 1_000_000);
}
fn setNonBlocking(fd: c_int) !void {
    const flags = c.fcntl(fd, c.F_GETFL);
    if (flags < 0 or c.fcntl(fd, c.F_SETFL, flags | c.O_NONBLOCK) < 0) return error.SocketConfigurationFailed;
}
fn waitFor(fd: c_int, events: c_short, deadline: Deadline) !void {
    while (true) {
        var ready = c.struct_pollfd{ .fd = fd, .events = events, .revents = 0 };
        const result = c.poll(&ready, 1, try deadline.remainingMs());
        if (result == 0) return error.DaemonTimeout;
        if (result < 0 and std.posix.errno(result) == .INTR) continue;
        // POLLHUP with data pending still reports POLLIN; a bare hangup or error means the peer is gone
        if (result < 0 or (ready.revents & c.POLLNVAL) != 0 or (ready.revents & events) == 0) return error.SocketFailed;
        return;
    }
}
fn connectWithDeadline(fd: c_int, address: *const c.struct_sockaddr, length: c.socklen_t, deadline: Deadline) !void {
    while (true) {
        const rc = c.connect(fd, address, length);
        if (rc == 0) return;
        switch (std.posix.errno(rc)) {
            .INPROGRESS => {
                try waitFor(fd, c.POLLOUT, deadline);
                var socket_error: c_int = 0;
                var socket_error_length: c.socklen_t = @sizeOf(c_int);
                if (c.getsockopt(fd, c.SOL_SOCKET, c.SO_ERROR, &socket_error, &socket_error_length) != 0 or socket_error != 0) return error.ConnectFailed;
                return;
            },
            // A unix socket whose listen backlog is full answers EAGAIN at once on a non-blocking connect and never completes it later: retry until the deadline.
            .AGAIN, .INTR => {
                _ = try deadline.remainingMs();
                _ = c.usleep(2000);
            },
            else => return error.ConnectFailed,
        }
    }
}
fn sendAll(fd: c_int, bytes: []const u8, deadline: Deadline) !void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        try waitFor(fd, c.POLLOUT, deadline);
        const sent = c.send(fd, bytes[offset..].ptr, bytes.len - offset, c.MSG_NOSIGNAL);
        if (sent < 0 and std.posix.errno(sent) == .INTR) continue;
        if (sent < 0 and std.posix.errno(sent) == .AGAIN) continue;
        if (sent <= 0) return error.SendFailed;
        offset += @intCast(sent);
    }
}

// ---- tests (R-DNSN-12): the hook's event building and wire format; the differential test against the Go child is internal/dnsnames/hookzig_test.go ----

fn testEnv(allocator: std.mem.Allocator, pairs: []const [2][]const u8) !std.process.Environ.Map {
    var m = std.process.Environ.Map.init(allocator);
    for (pairs) |p| try m.put(p[0], p[1]);
    return m;
}
fn requestOf(allocator: std.mem.Allocator, events: []const Event) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(allocator);
    try writeRequest(&w.writer, events);
    return w.written();
}

test "single lease: raw dotted hostname, numbers, omitempty" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var env = try testEnv(arena.allocator(), &.{ .{ "KEA_LEASE4_ADDRESS", "192.168.17.5" }, .{ "KEA_LEASE4_HOSTNAME", "Laptop.office.example.net." }, .{ "KEA_LEASE4_HWADDR", "aa:bb" }, .{ "KEA_LEASE4_VALID_LIFETIME", "3600" }, .{ "KEA_LEASE4_CLTT", "100" } });
    const evs = try hookEvents(arena.allocator(), "lease4_committed", &env);
    try std.testing.expectEqual(@as(usize, 1), evs.len);
    try std.testing.expectEqualStrings(
        "{\"cmd\":\"event\",\"events\":[{\"event\":\"lease4_committed\",\"hostname\":\"Laptop.office.example.net.\",\"address\":\"192.168.17.5\",\"mac\":\"aa:bb\",\"cltt\":100,\"valid_lft\":3600}]}\n",
        try requestOf(arena.allocator(), evs),
    );
}
test "removal without a hostname is forwarded; the older variable names work; an empty KEA_ variable falls back" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var env = try testEnv(arena.allocator(), &.{ .{ "LEASE4_ADDRESS", "10.1.2.3" }, .{ "KEA_LEASE4_ADDRESS", "" } });
    const evs = try hookEvents(arena.allocator(), "lease4_release", &env);
    try std.testing.expectEqualStrings("{\"cmd\":\"event\",\"events\":[{\"event\":\"lease4_release\",\"address\":\"10.1.2.3\"}]}\n", try requestOf(arena.allocator(), evs));
}
test "hostname bytes are not validated: control bytes are escaped, long names pass" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const long: [300]u8 = @splat('a');
    var env = try testEnv(arena.allocator(), &.{ .{ "KEA_LEASE4_ADDRESS", "127.0.0.1" }, .{ "KEA_LEASE4_HOSTNAME", "a\x01\"b\\" } });
    const evs = try hookEvents(arena.allocator(), "lease4_committed", &env);
    try std.testing.expect(std.mem.indexOf(u8, try requestOf(arena.allocator(), evs), "\"hostname\":\"a\\u0001\\\"b\\\\\"") != null);
    try env.put("KEA_LEASE4_HOSTNAME", &long);
    const evs2 = try hookEvents(arena.allocator(), "lease4_committed", &env);
    try std.testing.expectEqual(@as(usize, 300), evs2[0].hostname.len);
}
test "errors: unsupported point, no address, no batch size, huge batch" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var env = try testEnv(arena.allocator(), &.{});
    try std.testing.expectError(error.UnsupportedHookPoint, hookEvents(arena.allocator(), "lease6_committed", &env));
    try std.testing.expectError(error.NoLeaseAddress, hookEvents(arena.allocator(), "lease4_committed", &env));
    try std.testing.expectError(error.NoBatchSize, hookEvents(arena.allocator(), "leases4_committed", &env));
    try env.put("KEA_LEASES4_SIZE", "4097");
    try std.testing.expectError(error.BatchTooLarge, hookEvents(arena.allocator(), "leases4_committed", &env));
    try env.put("KEA_LEASES4_SIZE", "-1");
    try std.testing.expectError(error.NoBatchSize, hookEvents(arena.allocator(), "leases4_committed", &env));
    try env.put("KEA_LEASES4_SIZE", "0");
    try std.testing.expectEqual(@as(usize, 0), (try hookEvents(arena.allocator(), "leases4_committed", &env)).len);
}
test "batch: entries without an address are skipped; 4096 entries are accepted" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var env = try testEnv(arena.allocator(), &.{ .{ "KEA_LEASES4_SIZE", " 3 " }, .{ "KEA_LEASES4_AT0_ADDRESS", "192.168.17.5" }, .{ "KEA_LEASES4_AT0_HOSTNAME", "a" }, .{ "KEA_LEASES4_AT2_ADDRESS", "192.168.17.7" }, .{ "KEA_LEASES4_AT2_HOSTNAME", "c" } });
    const evs = try hookEvents(arena.allocator(), "leases4_committed", &env);
    try std.testing.expectEqual(@as(usize, 2), evs.len);
    try std.testing.expectEqualStrings("192.168.17.7", evs[1].address);
    try env.put("KEA_LEASES4_SIZE", "4096");
    var i: usize = 0;
    while (i < 4096) : (i += 1) {
        try env.put(try std.fmt.allocPrint(arena.allocator(), "KEA_LEASES4_AT{d}_ADDRESS", .{i}), "10.0.0.1");
    }
    try std.testing.expectEqual(@as(usize, 4096), (try hookEvents(arena.allocator(), "leases4_committed", &env)).len);
}
test "Go integer parsing semantics: syntax error is 0, overflow clamps" {
    try std.testing.expectEqual(@as(i64, 5), parseGoInt("+5").value);
    try std.testing.expectEqual(@as(i64, -5), parseGoInt("-5").value);
    try std.testing.expectEqual(@as(i64, 0), parseGoInt("5x").value);
    try std.testing.expectEqual(@as(i64, 0), parseGoInt("1_0").value);
    try std.testing.expectEqual(@as(i64, 0), parseGoInt("").value);
    try std.testing.expectEqual(std.math.maxInt(i64), parseGoInt("99999999999999999999").value);
    try std.testing.expectEqual(std.math.minInt(i64), parseGoInt("-99999999999999999999").value);
    try std.testing.expectEqual(std.math.minInt(i64), parseGoInt("-9223372036854775808").value);
    try std.testing.expect(parseGoInt("-9223372036854775808").ok);
}
