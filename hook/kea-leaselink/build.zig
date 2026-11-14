// SPDX-License-Identifier: GPL-2.0-only
// Origin: leaselinkd build.zig (branch dmz-leased, 37cd339), reduced to the kea-leaselink hook of the dmz product; see README.md.
// zig build -Doptimize=ReleaseSafe     -> zig-out/bin/kea-leaselink
// zig build test                       -> the hook's unit tests (no network, no Kea)
const std = @import("std");
const builtin = @import("builtin");

// The hook is written for Zig 0.17 (owner, 2026-11-14: "currently 0.17 is required, that's all"): any other minor fails here, not in a confusing compile error later.
comptime {
    if (builtin.zig_version.major != 0 or builtin.zig_version.minor != 17) @compileError("kea-leaselink needs Zig 0.17.x, found " ++ builtin.zig_version_string);
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const common = b.createModule(.{ .root_source_file = b.path("src/common.zig"), .target = target, .optimize = optimize, .link_libc = true });
    const hook_c = b.addTranslateC(.{ .root_source_file = b.path("src/kea_hook.h"), .target = target, .optimize = optimize });
    hook_c.defineCMacro("_FORTIFY_SOURCE", "0");
    hook_c.defineCMacro("_DEFAULT_SOURCE", "1");
    const hook = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{ .{ .name = "common", .module = common }, .{ .name = "c", .module = hook_c.createModule() } },
        .link_libc = true,
    });
    b.installArtifact(b.addExecutable(.{ .name = "kea-leaselink", .root_module = hook }));

    const test_step = b.step("test", "Run the hook's unit tests");
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = common })).step);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = hook })).step);
}
