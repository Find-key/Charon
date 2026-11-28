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

    const c_flags: []const []const u8 = &.{
        "-Wall",
        "-Wextra",
        "-Wno-unused-parameter",
    };

    root_module.addCSourceFiles(.{
        .files = &.{
            "src/main.c",
            "src/Test.c",
            "src/core/ApiResolve.c",
            "src/core/Globals.c",
            "src/core/NativeUtils.c",
            "src/core/PEBWalk.c",
            "src/evasion/SleepObf.c",
            "src/evasion/StackSpoof.c",
            "src/inject/Inject.c",
            "src/memory/Memory.c",
            "src/syscalls/Syscalls.c",
        },
        .flags = c_flags,
    });

    root_module.addAssemblyFile(b.path("src/evasion/StackSpoof.S"));
    root_module.addAssemblyFile(b.path("src/syscalls/SyscallsAsm.S"));

    const exe = b.addExecutable(.{
        .name = "Charon",
        .root_module = root_module,
    });
    exe.subsystem = .console;

    b.installArtifact(exe);

    // 为 clangd / Zed 生成与本机 Zig 工具链匹配的 compile_flags.txt
    if (std.fs.path.dirname(b.graph.zig_exe)) |zig_dir| {
        const zig_dir_slash = b.allocator.dupe(u8, zig_dir) catch @panic("OOM");
        std.mem.replaceScalar(u8, zig_dir_slash, '\\', '/');

        const flags_content = b.fmt(
            \\--target=x86_64-windows-gnu
            \\-Iinclude
            \\-isystem
            \\{s}/lib/include
            \\-isystem
            \\{s}/lib/libc/include/any-windows-any
            \\-DUNICODE=1
            \\-D_UNICODE=1
            \\-D_WIN32_WINNT=0x0a00
            \\-D__MSVCRT_VERSION__=0xE00
            \\-Wall
            \\-Wextra
            \\-Wno-unused-parameter
            \\
        , .{ zig_dir_slash, zig_dir_slash });

        const wf = b.addWriteFiles();
        const generated_flags = wf.add("compile_flags.txt", flags_content);
        const update_flags = b.addUpdateSourceFiles();
        update_flags.addCopyFileToSource(generated_flags, "compile_flags.txt");
        b.getInstallStep().dependOn(&update_flags.step);
    }

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();

    const run_step = b.step("run", "Run Charon");
    run_step.dependOn(&run_cmd.step);
}
