// SPDX-License-Identifier: GPL-2.0-only
// Origin: leaselinkd src/common.zig (branch dmz-leased, 37cd339), trimmed to what the hook uses; see ../README.md.

const std = @import("std");

pub const version = "1.0.0";
pub const LogLevel = enum(u8) { ERROR = 0, WARN = 1, INFO = 2, DEBUG = 3, TRACE = 4 };
// Kea discards or logs the child's stderr per event, so the default is quiet: only a failure (WARN, ERROR) is printed.
var active_log_level: LogLevel = .WARN;

pub fn setLogLevel(value: []const u8) !void {
    active_log_level = if (std.ascii.eqlIgnoreCase(value, "ERROR")) .ERROR else if (std.ascii.eqlIgnoreCase(value, "WARN")) .WARN else if (std.ascii.eqlIgnoreCase(value, "INFO")) .INFO else if (std.ascii.eqlIgnoreCase(value, "DEBUG")) .DEBUG else if (std.ascii.eqlIgnoreCase(value, "TRACE")) .TRACE else return error.InvalidLogLevel;
}
pub fn logLevel() LogLevel {
    return active_log_level;
}
pub fn log(comptime level: LogLevel, comptime format: []const u8, args: anytype) void {
    if (@backingInt(level) <= @backingInt(active_log_level)) std.debug.print("[{s}] " ++ format ++ "\n", .{@tagName(level)} ++ args);
}

/// The Kea hook points the names daemon understands (docs/contracts/lease-event.md section 3).
pub fn isHookPoint(event: []const u8) bool {
    const points = [_][]const u8{ "lease4_committed", "lease4_renew", "lease4_release", "lease4_expire", "lease4_decline", "lease4_recover", "leases4_committed" };
    for (points) |p| if (std.mem.eql(u8, event, p)) return true;
    return false;
}

/// JSON string escaping: quote, backslash and control bytes; every other byte (UTF-8 or not) passes through, as the hostname is forwarded raw.
pub fn jsonEscape(writer: anytype, value: []const u8) !void {
    for (value) |ch| switch (ch) {
        '"' => try writer.writeAll("\\\""),
        '\\' => try writer.writeAll("\\\\"),
        '\n' => try writer.writeAll("\\n"),
        '\r' => try writer.writeAll("\\r"),
        '\t' => try writer.writeAll("\\t"),
        else => if (ch < 0x20 or ch == 0x7f) try writer.print("\\u00{x:0>2}", .{ch}) else try writer.writeByte(ch),
    };
}

test "log level parser" {
    try setLogLevel("debug");
    try std.testing.expectEqual(LogLevel.DEBUG, logLevel());
    try setLogLevel("warn");
    try std.testing.expectError(error.InvalidLogLevel, setLogLevel("verbose"));
}
test "hook points" {
    try std.testing.expect(isHookPoint("leases4_committed"));
    try std.testing.expect(isHookPoint("lease4_recover"));
    try std.testing.expect(!isHookPoint("lease6_committed"));
    try std.testing.expect(!isHookPoint(""));
}
