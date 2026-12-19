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
            "src/TestStats.c",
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

    // 读取编译配置文件（默认 charon.zon，支持 -Dconfig / -Dpreset / -Dinvoke / -Dhash / -Dseed 覆盖）
    const config_path = b.option([]const u8, "config", "Path to Charon build config (.zon), default: charon.zon") orelse "charon.zon";
    const preset_override = b.option(BuildPreset, "preset", "Override preset from config (stealth | debug)");
    const invoke_override = b.option(InvokeMode, "invoke", "Override NT invoke mode from config (syscall | api)");
    const hash_override = b.option(HashAlgo, "hash", "Override hash.algo from config (fnv1a | splitmix64 | djb2 | sdbm | ror13)");
    const seed_override_str = b.option([]const u8, "seed", "Override 64-bit hash.seed (decimal or 0x hex)");
    const seed_override: ?u64 = if (seed_override_str) |s|
        std.fmt.parseInt(u64, s, 0) catch |err|
            std.debug.panic("invalid -Dseed='{s}': {t}", .{ s, err })
    else
        null;

    const build_cfg = loadCharonConfig(b, config_path, preset_override, invoke_override, hash_override, seed_override);
    const config_header_content = formatBuildConfigHeader(b, config_path, build_cfg);

    // 解析 include/ApiTable.def 与 include/SyscallTable.def 并生成编译期配置与哈希头文件到 include/generated/
    b.dependOnFileContents(b.path("include/ApiTable.def"));
    b.dependOnFileContents(b.path("include/SyscallTable.def"));
    const hashes_content = generateApiHashesHeader(b, build_cfg.hash_algo, build_cfg.hash_seed);
    const gen_wf = b.addWriteFiles();
    const generated_config = gen_wf.add("BuildConfig.h", config_header_content);
    const generated_hashes = gen_wf.add("ApiHashes.h", hashes_content);
    const update_generated = b.addUpdateSourceFiles();
    update_generated.addCopyFileToSource(generated_config, "include/generated/BuildConfig.h");
    update_generated.addCopyFileToSource(generated_hashes, "include/generated/ApiHashes.h");
    exe.step.dependOn(&update_generated.step);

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

    // 独立纯 C 统计与汇总单元测试目标（不链接注入/休眠/系统调用实现）
    const unit_module = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    unit_module.addIncludePath(b.path("include"));
    unit_module.addCSourceFiles(.{
        .files = &.{
            "src/TestStats.c",
            "tests/TestStatsUnit.c",
        },
        .flags = c_flags,
    });
    const unit_exe = b.addExecutable(.{
        .name = "CharonTestStats",
        .root_module = unit_module,
    });
    unit_exe.subsystem = .console;
    const unit_run = b.addRunArtifact(unit_exe);
    const unit_step = b.step("test-stats", "Run test stats & summary unit checks");
    unit_step.dependOn(&unit_run.step);
}

const BuildPreset = enum {
    stealth,
    debug,
};

const InvokeMode = enum {
    syscall,
    api,
};

const ResolveMode = enum {
    hash,
    name,
};

const HashAlgo = enum {
    fnv1a,
    splitmix64,
    djb2,
    sdbm,
    ror13,
};

const CharonConfigFile = struct {
    preset: BuildPreset = .stealth,
    invoke: InvokeMode = .syscall,
    hash: struct {
        algo: HashAlgo = .fnv1a,
        seed: u64 = 0,
    } = .{},
    overrides: struct {
        api: ?ResolveMode = null,
        module: ?ResolveMode = null,
        section: ?ResolveMode = null,
        syscall: ?ResolveMode = null,
        obfuscate_module_names: ?bool = null,
    } = .{},
};

const EffectiveBuildConfig = struct {
    invoke_mode: InvokeMode,
    api_resolve: ResolveMode,
    module_resolve: ResolveMode,
    section_resolve: ResolveMode,
    syscall_resolve: ResolveMode,
    obfuscate_module_names: bool,
    hash_algo: HashAlgo,
    hash_seed: u64,
};

fn defaultHashSeed(algo: HashAlgo) u64 {
    return switch (algo) {
        .fnv1a => 0xCBF29CE484222325,
        .splitmix64 => 0x9E3779B97F4A7C15,
        .djb2 => 5381,
        .sdbm => 0,
        .ror13 => 0,
    };
}

fn loadCharonConfig(
    b: *std.Build,
    config_path: []const u8,
    preset_override: ?BuildPreset,
    invoke_override: ?InvokeMode,
    hash_override: ?HashAlgo,
    seed_override: ?u64,
) EffectiveBuildConfig {
    const io = b.graph.io;
    const is_abs = std.fs.path.isAbsolute(config_path);
    if (is_abs) {
        b.dependOnFileContents(.{ .cwd_relative = config_path });
    } else {
        b.dependOnFileContents(b.path(config_path));
    }

    var file = (if (is_abs)
        std.Io.Dir.cwd().openFile(io, config_path, .{})
    else
        b.root.openFile(io, config_path, .{})) catch |err| {
        std.debug.panic("failed to open config file '{s}': {t}", .{ config_path, err });
    };
    defer file.close(io);

    var read_buf: [4096]u8 = undefined;
    var reader = file.reader(io, &read_buf);
    const raw = reader.interface.allocRemaining(b.allocator, .limited(256 * 1024)) catch |err| {
        std.debug.panic("failed to read config file '{s}': {t}", .{ config_path, err });
    };
    const source = b.allocator.dupeSentinel(u8, raw, 0) catch @panic("OOM");

    var diagnostics: std.zon.parse.Diagnostics = undefined;
    const parsed = std.zon.parse.fromSliceNoAlloc(CharonConfigFile, .{
        .gpa = b.allocator,
        .arena = b.allocator,
        .source = source,
        .diagnostics = &diagnostics,
    }) catch |err| switch (err) {
        error.OutOfMemory => @panic("OOM"),
        error.ParseZon => diagnostics.fatal(config_path),
    };

    const preset = preset_override orelse parsed.preset;
    const invoke_mode = invoke_override orelse parsed.invoke;
    const base_mode: ResolveMode = switch (preset) {
        .stealth => .hash,
        .debug => .name,
    };
    const module_mode = parsed.overrides.module orelse base_mode;
    const algo = hash_override orelse parsed.hash.algo;
    const salt = seed_override orelse parsed.hash.seed;
    return .{
        .invoke_mode = invoke_mode,
        .api_resolve = parsed.overrides.api orelse base_mode,
        .module_resolve = module_mode,
        .section_resolve = parsed.overrides.section orelse base_mode,
        .syscall_resolve = parsed.overrides.syscall orelse base_mode,
        .obfuscate_module_names = parsed.overrides.obfuscate_module_names orelse (module_mode == .hash),
        .hash_algo = algo,
        .hash_seed = defaultHashSeed(algo) ^ salt,
    };
}

fn formatBuildConfigHeader(
    b: *std.Build,
    config_path: []const u8,
    cfg: EffectiveBuildConfig,
) []const u8 {
    const algo_macro = switch (cfg.hash_algo) {
        .djb2 => "CHARON_HASH_ALGO_DJB2",
        .fnv1a => "CHARON_HASH_ALGO_FNV1A",
        .sdbm => "CHARON_HASH_ALGO_SDBM",
        .ror13 => "CHARON_HASH_ALGO_ROR13",
        .splitmix64 => "CHARON_HASH_ALGO_SPLITMIX64",
    };

    return b.fmt(
        \\#pragma once
        \\
        \\/* 自动生成自 {s}（由 build.zig 维护），请勿手工编辑 */
        \\
        \\/* ==================== NT 调用方式开关 (1=Indirect Syscall, 0=WIN_API) ==================== */
        \\
        \\#define CHARON_USE_INDIRECT_SYSCALL {d}
        \\#define CHARON_INVOKE_MODE_NAME     "{s}"
        \\
        \\/* ==================== 编译期解析模式开关 (1=Hash/混淆, 0=Name/明文) ==================== */
        \\
        \\#define CHARON_USE_HASH_API           {d}
        \\#define CHARON_USE_HASH_MODULE        {d}
        \\#define CHARON_USE_HASH_SECTION       {d}
        \\#define CHARON_USE_HASH_SYSCALL       {d}
        \\#define CHARON_OBFUSCATE_MODULE_NAMES {d}
        \\
        \\/* ==================== 可替换哈希算法与种子配置 ==================== */
        \\
        \\#define CHARON_HASH_ALGO_DJB2       0
        \\#define CHARON_HASH_ALGO_FNV1A      1
        \\#define CHARON_HASH_ALGO_SDBM       2
        \\#define CHARON_HASH_ALGO_ROR13      3
        \\#define CHARON_HASH_ALGO_SPLITMIX64 4
        \\
        \\#define CHARON_HASH_ALGO        {s}
        \\#define CHARON_HASH_ALGO_NAME   "{s}"
        \\#define CHARON_HASH_SEED        0x{X:0>16}ULL
        \\
    ,
        .{
            config_path,
            @intFromBool(cfg.invoke_mode == .syscall),
            @tagName(cfg.invoke_mode),
            @intFromBool(cfg.api_resolve == .hash),
            @intFromBool(cfg.module_resolve == .hash),
            @intFromBool(cfg.section_resolve == .hash),
            @intFromBool(cfg.syscall_resolve == .hash),
            @intFromBool(cfg.obfuscate_module_names),
            algo_macro,
            @tagName(cfg.hash_algo),
            cfg.hash_seed,
        },
    );
}

fn hashStep(algo: HashAlgo, state: u64, ch: u64) u64 {
    return switch (algo) {
        .djb2 => state *% 33 +% ch,
        .fnv1a => (state ^ ch) *% 0x00000100000001B3,
        .sdbm => ch +% (state *% 65599),
        .ror13 => std.math.rotr(u64, state, 13) +% ch,
        .splitmix64 => std.math.rotl(u64, (state ^ ch) *% 0xBF58476D1CE4E5B9, 27),
    };
}

fn hashFinish(algo: HashAlgo, state: u64) u64 {
    return switch (algo) {
        .splitmix64 => blk: {
            var h = state;
            h ^= h >> 30;
            h *%= 0xBF58476D1CE4E5B9;
            h ^= h >> 27;
            h *%= 0x94D049BB133111EB;
            h ^= h >> 31;
            break :blk h;
        },
        else => state,
    };
}

fn hashAnsi(algo: HashAlgo, seed: u64, s: []const u8) u64 {
    var h = seed;
    for (s) |ch| {
        h = hashStep(algo, h, @as(u64, ch));
    }
    return hashFinish(algo, h);
}

fn hashWideIgnCase(algo: HashAlgo, seed: u64, s: []const u8) u64 {
    var h = seed;
    for (s) |raw| {
        const ch: u8 = if (raw >= 'A' and raw <= 'Z') raw + 32 else raw;
        h = hashStep(algo, h, @as(u64, ch));
    }
    return hashFinish(algo, h);
}

fn modMask(mod_id: u16, idx: u16) u16 {
    return 0x5A3C ^ (mod_id *% 0x1D5) ^ (idx *% 0x097);
}

fn formatEncodedWide(b: *std.Build, mod_id: u16, s: []const u8) []const u8 {
    var out: std.ArrayList(u8) = .empty;
    out.appendSlice(b.allocator, "{ ") catch @panic("OOM");
    for (s, 0..) |ch, i| {
        const enc: u16 = @as(u16, ch) ^ modMask(mod_id, @intCast(i));
        if (i > 0) {
            out.appendSlice(b.allocator, ", ") catch @panic("OOM");
        }
        out.appendSlice(b.allocator, b.fmt("0x{X:0>4}U", .{enc})) catch @panic("OOM");
    }
    out.appendSlice(b.allocator, " }") catch @panic("OOM");
    return out.items;
}

fn isIdentChar(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or
        (ch >= 'A' and ch <= 'Z') or
        (ch >= '0' and ch <= '9') or
        ch == '_';
}

fn parseDefEntryNames(
    allocator: std.mem.Allocator,
    content: []const u8,
    macro_name: []const u8,
    name_arg_idx: usize,
) []const []const u8 {
    // 1. 剥离注释与预处理指令，避免将注释或 #error 示例误识别为宏条目
    var clean: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    var line_start = true;
    while (i < content.len) {
        if (line_start) {
            var k = i;
            while (k < content.len and (content[k] == ' ' or content[k] == '\t')) : (k += 1) {}
            if (k < content.len and content[k] == '#') {
                while (i < content.len and content[i] != '\n') : (i += 1) {}
                clean.append(allocator, '\n') catch @panic("OOM");
                if (i < content.len) i += 1;
                line_start = true;
                continue;
            }
        }
        if (i + 1 < content.len and content[i] == '/' and content[i + 1] == '*') {
            i += 2;
            while (i + 1 < content.len and !(content[i] == '*' and content[i + 1] == '/')) : (i += 1) {}
            if (i + 1 < content.len) i += 2;
            clean.append(allocator, ' ') catch @panic("OOM");
            line_start = false;
            continue;
        }
        if (i + 1 < content.len and content[i] == '/' and content[i + 1] == '/') {
            while (i < content.len and content[i] != '\n') : (i += 1) {}
            continue;
        }
        const ch = content[i];
        clean.append(allocator, ch) catch @panic("OOM");
        line_start = (ch == '\n');
        i += 1;
    }

    // 2. 提取每条宏调用中指定索引位置的符号名称参数
    const src = clean.items;
    var names: std.ArrayList([]const u8) = .empty;
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, src, pos, macro_name)) |hit| {
        const before_ok = hit == 0 or !isIdentChar(src[hit - 1]);
        const after_idx = hit + macro_name.len;
        const after_ok = after_idx >= src.len or !isIdentChar(src[after_idx]);
        if (!before_ok or !after_ok) {
            pos = after_idx;
            continue;
        }

        var p = after_idx;
        while (p < src.len and std.ascii.isWhitespace(src[p])) : (p += 1) {}
        if (p >= src.len or src[p] != '(') {
            pos = after_idx;
            continue;
        }

        var depth: usize = 0;
        var arg_idx: usize = 0;
        var arg_start: usize = p + 1;
        var name_slice: ?[]const u8 = null;

        while (p < src.len) : (p += 1) {
            const c = src[p];
            if (c == '(') {
                depth += 1;
            } else if (c == ')') {
                depth -= 1;
                if (depth == 0) {
                    if (arg_idx == name_arg_idx) {
                        name_slice = std.mem.trim(u8, src[arg_start..p], " \t\r\n");
                    }
                    p += 1;
                    break;
                }
            } else if (c == ',' and depth == 1) {
                if (arg_idx == name_arg_idx) {
                    name_slice = std.mem.trim(u8, src[arg_start..p], " \t\r\n");
                }
                arg_idx += 1;
                arg_start = p + 1;
            }
        }

        if (name_slice) |name| {
            if (name.len > 0) {
                names.append(allocator, allocator.dupe(u8, name) catch @panic("OOM")) catch @panic("OOM");
            }
        }
        pos = p;
    }

    return names.items;
}

fn readDefFile(b: *std.Build, rel_path: []const u8) []const u8 {
    const io = b.graph.io;
    var file = b.root.openFile(io, rel_path, .{}) catch |err| {
        std.debug.panic("failed to open {s}: {t}", .{ rel_path, err });
    };
    defer file.close(io);

    var read_buf: [4096]u8 = undefined;
    var reader = file.reader(io, &read_buf);
    return reader.interface.allocRemaining(b.allocator, .limited(1_000_000)) catch |err| {
        std.debug.panic("failed to read {s}: {t}", .{ rel_path, err });
    };
}

fn generateApiHashesHeader(b: *std.Build, algo: HashAlgo, seed: u64) []const u8 {
    const api_def = readDefFile(b, "include/ApiTable.def");
    const sys_def = readDefFile(b, "include/SyscallTable.def");

    const api_names = parseDefEntryNames(b.allocator, api_def, "API_ENTRY", 3);
    const sys_names = parseDefEntryNames(b.allocator, sys_def, "SYSCALL_ENTRY", 2);

    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var all_names: std.ArrayList([]const u8) = .empty;
    for (api_names) |name| {
        const gop = seen.getOrPut(b.allocator, name) catch @panic("OOM");
        if (!gop.found_existing) {
            all_names.append(b.allocator, name) catch @panic("OOM");
        }
    }
    for (sys_names) |name| {
        const gop = seen.getOrPut(b.allocator, name) catch @panic("OOM");
        if (!gop.found_existing) {
            all_names.append(b.allocator, name) catch @panic("OOM");
        }
    }

    var out: std.ArrayList(u8) = .empty;
    out.appendSlice(b.allocator,
        \\#pragma once
        \\
        \\#include "WinTypes.h"
        \\
        \\/* 自动生成自 include/ApiTable.def、include/SyscallTable.def、charon.zon（含 -D 覆盖）及 build.zig 内置模块/符号清单，请勿手工编辑 */
        \\
        \\/* ==================== 核心模块哈希与混淆名称 ==================== */
        \\
        \\#define CHARON_MAX_MOD_WLEN 16
        \\#define CHARON_MOD_MASK(modId, idx) ((WCHAR)(0x5A3CU ^ (USHORT)((USHORT)(modId) * 0x1D5U) ^ (USHORT)((USHORT)(idx) * 0x097U)))
        \\
        \\
    ) catch @panic("OOM");

    const mods = [_]struct { macro: []const u8, id: u16, name: []const u8 }{
        .{ .macro = "NTDLL", .id = 0, .name = "ntdll.dll" },
        .{ .macro = "KERNEL32", .id = 1, .name = "kernel32.dll" },
        .{ .macro = "ADVAPI32", .id = 2, .name = "advapi32.dll" },
    };

    for (mods) |m| {
        out.appendSlice(b.allocator, b.fmt(
            "#define CHARON_MOD_HASH_{s} 0x{X:0>16}ULL\n#define CHARON_MOD_WLEN_{s} {d}\n#define CHARON_MOD_WENC_{s} {s}\n\n",
            .{
                m.macro,
                hashWideIgnCase(algo, seed, m.name),
                m.macro,
                m.name.len,
                m.macro,
                formatEncodedWide(b, m.id, m.name),
            },
        )) catch @panic("OOM");
    }

    out.appendSlice(b.allocator, b.fmt(
        \\/* ==================== 节区与额外系统符号哈希 ==================== */
        \\
        \\#define CHARON_HASH_SEC_TEXT      0x{X:0>16}ULL
        \\#define CHARON_HASH_ZwCompactKeys 0x{X:0>16}ULL
        \\
        \\/* ==================== 动态 API 与系统调用导出哈希 ==================== */
        \\
        \\
    ,
        .{ hashAnsi(algo, seed, ".text"), hashAnsi(algo, seed, "ZwCompactKeys") },
    )) catch @panic("OOM");

    for (all_names.items) |name| {
        out.appendSlice(b.allocator, b.fmt("#define CHARON_HASH_{s} 0x{X:0>16}ULL\n", .{ name, hashAnsi(algo, seed, name) })) catch @panic("OOM");
    }

    return out.items;
}
