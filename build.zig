const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{
        .default_target = .{
            .cpu_arch = .x86_64,
            .os_tag = .windows,
        },
    });
    const optimize = b.standardOptimizeOption(.{});

    const root_module = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .stack_protector = false,
        .sanitize_c = .off,
    });

    root_module.addIncludePath(b.path("include"));

    root_module.addCMacro("UNICODE", "1");
    root_module.addCMacro("_UNICODE", "1");

    root_module.addCSourceFiles(.{
        .files = &.{
            "src/main.c",
            "src/Test.c",
            "src/core/Globals.c",
            "src/core/NativeUtils.c",
            "src/core/PEBWalk.c",
            "src/evasion/SleepObf.c",
            "src/evasion/Spoof.c",
            "src/inject/Inject.c",
            "src/memory/Memory.c",
            "src/syscalls/Syscalls.c",
        },
        .flags = &.{
            "-Wall",
            "-Wextra",
            "-Wno-unused-parameter",
        },
    });

    root_module.addAssemblyFile(b.path("src/evasion/StackSpoof.S"));
    root_module.addAssemblyFile(b.path("src/syscalls/SyscallsAsm.S"));

    const exe = b.addExecutable(.{
        .name = "Charon",
        .root_module = root_module,
    });
    exe.subsystem = .console;

    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();

    const run_step = b.step("run", "Run Charon");
    run_step.dependOn(&run_cmd.step);
}
