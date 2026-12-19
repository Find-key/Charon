const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{
        .default_target = .{
            .cpu_arch = .x86_64,
            .os_tag = .windows,
        },
    });
    const optimize = b.standardOptimizeOption(.{});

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

    // 解析 include/ApiTable.def 与 include/SyscallTable.def 并生成编译期配置与哈希头文件（隔离在构建缓存中）
    b.dependOnFileContents(b.path("include/ApiTable.def"));
    b.dependOnFileContents(b.path("include/SyscallTable.def"));

    const exe = createCharonExe(b, "Charon", target, optimize, config_path, build_cfg);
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

    // 按需将生成头文件同步到 include/generated/（供 IDE / clangd 跳转，默认构建不污染源码目录）
    const gen_headers_step = b.step("gen-headers", "Sync generated headers into include/generated/ for IDE tooling");
    const sync_wf = b.addWriteFiles();
    const sync_cfg = sync_wf.add("BuildConfig.h", formatBuildConfigHeader(b, config_path, build_cfg));
    const sync_hashes = sync_wf.add("ApiHashes.h", generateApiHashesHeader(b, build_cfg.hash_algo, build_cfg.hash_seed));
    const sync_update = b.addUpdateSourceFiles();
    sync_update.addCopyFileToSource(sync_cfg, "include/generated/BuildConfig.h");
    sync_update.addCopyFileToSource(sync_hashes, "include/generated/ApiHashes.h");
    gen_headers_step.dependOn(&sync_update.step);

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
        .flags = charon_c_flags,
    });
    const unit_exe = b.addExecutable(.{
        .name = "CharonTestStats",
        .root_module = unit_module,
    });
    unit_exe.subsystem = .console;
    const unit_run = b.addRunArtifact(unit_exe);
    const unit_step = b.step("test-stats", "Run test stats & summary unit checks");
    unit_step.dependOn(&unit_run.step);

    // 独立核心逻辑纯 C 单元测试目标（合成 PE/UNWIND_INFO/Gadget，无外部进程与系统调用）
    const core_cfg = EffectiveBuildConfig{
        .invoke_mode = .api,
        .api_resolve = .hash,
        .module_resolve = .hash,
        .section_resolve = .hash,
        .syscall_resolve = .hash,
        .obfuscate_module_names = true,
        .hash_algo = .fnv1a,
        .hash_seed = defaultHashSeed(.fnv1a),
    };
    const core_gen = b.addWriteFiles();
    _ = core_gen.add("generated/BuildConfig.h", formatBuildConfigHeader(b, "unit-core", core_cfg));
    _ = core_gen.add("generated/ApiHashes.h", generateApiHashesHeader(b, core_cfg.hash_algo, core_cfg.hash_seed));

    const core_module = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    core_module.addIncludePath(core_gen.getDirectory());
    core_module.addIncludePath(b.path("include"));
    core_module.addCMacro("UNICODE", "1");
    core_module.addCMacro("_UNICODE", "1");
    core_module.addCSourceFiles(.{
        .files = &.{
            "src/core/Globals.c",
            "src/core/NativeUtils.c",
            "src/core/PEBWalk.c",
            "src/memory/Memory.c",
            "src/evasion/StackSpoof.c",
            "src/syscalls/Syscalls.c",
            "tests/TestCoreUnit.c",
        },
        .flags = charon_c_flags,
    });
    const core_exe = b.addExecutable(.{
        .name = "CharonTestCore",
        .root_module = core_module,
    });
    core_exe.subsystem = .console;
    const core_run = b.addRunArtifact(core_exe);
    const core_step = b.step("test-core", "Run pure-C core module unit checks");
    core_step.dependOn(&core_run.step);

    // 聚合纯 C 单元测试
    const test_step = b.step("test", "Run all pure-C unit tests (test-stats + test-core)");
    test_step.dependOn(&unit_run.step);
    test_step.dependOn(&core_run.step);

    // 配置矩阵编译验证（使用隔离头文件目录，互不覆盖）
    const matrix_step = b.step("check-matrix", "Compile Charon across config matrix (stealth/debug x syscall/api x ReleaseFast)");
    const matrix_cases = [_]struct { name: []const u8, opt: std.builtin.OptimizeMode, cfg: EffectiveBuildConfig }{
        .{
            .name = "Charon_stealth_syscall",
            .opt = .Debug,
            .cfg = .{
                .invoke_mode = .syscall,
                .api_resolve = .hash,
                .module_resolve = .hash,
                .section_resolve = .hash,
                .syscall_resolve = .hash,
                .obfuscate_module_names = true,
                .hash_algo = .fnv1a,
                .hash_seed = defaultHashSeed(.fnv1a),
            },
        },
        .{
            .name = "Charon_debug_syscall",
            .opt = .Debug,
            .cfg = .{
                .invoke_mode = .syscall,
                .api_resolve = .name,
                .module_resolve = .name,
                .section_resolve = .name,
                .syscall_resolve = .name,
                .obfuscate_module_names = false,
                .hash_algo = .fnv1a,
                .hash_seed = defaultHashSeed(.fnv1a),
            },
        },
        .{
            .name = "Charon_stealth_api",
            .opt = .Debug,
            .cfg = .{
                .invoke_mode = .api,
                .api_resolve = .hash,
                .module_resolve = .hash,
                .section_resolve = .hash,
                .syscall_resolve = .hash,
                .obfuscate_module_names = true,
                .hash_algo = .fnv1a,
                .hash_seed = defaultHashSeed(.fnv1a),
            },
        },
        .{
            .name = "Charon_splitmix_release",
            .opt = .ReleaseFast,
            .cfg = .{
                .invoke_mode = .syscall,
                .api_resolve = .hash,
                .module_resolve = .hash,
                .section_resolve = .hash,
                .syscall_resolve = .hash,
                .obfuscate_module_names = true,
                .hash_algo = .splitmix64,
                .hash_seed = defaultHashSeed(.splitmix64) ^ 0x1337CAFEBABE0001,
            },
        },
    };
    for (matrix_cases) |mc| {
        const m_exe = createCharonExe(b, mc.name, target, mc.opt, mc.name, mc.cfg);
        matrix_step.dependOn(&m_exe.step);
    }
}

const charon_c_flags: []const []const u8 = &.{
    "-Wall",
    "-Wextra",
    "-Wno-unused-parameter",
};

fn createCharonExe(
    b: *std.Build,
    name: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    config_label: []const u8,
    cfg: EffectiveBuildConfig,
) *std.Build.Step.Compile {
    const gen_wf = b.addWriteFiles();
    _ = gen_wf.add("generated/BuildConfig.h", formatBuildConfigHeader(b, config_label, cfg));
    _ = gen_wf.add("generated/ApiHashes.h", generateApiHashesHeader(b, cfg.hash_algo, cfg.hash_seed));

    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .stack_protector = false,
        .sanitize_c = .off,
    });
    mod.addIncludePath(gen_wf.getDirectory());
    mod.addIncludePath(b.path("include"));
    mod.addCMacro("UNICODE", "1");
    mod.addCMacro("_UNICODE", "1");
    mod.addCSourceFiles(.{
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
        .flags = charon_c_flags,
    });
    mod.addAssemblyFile(b.path("src/evasion/StackSpoof.S"));
    mod.addAssemblyFile(b.path("src/syscalls/SyscallsAsm.S"));

    const exe = b.addExecutable(.{
        .name = name,
        .root_module = mod,
    });
    exe.subsystem = .console;
    return exe;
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
    // 1. 剥离注释、反斜杠续行、字符串字面量，并仅允许顶层 #ifndef <MACRO> / #error / #endif 守卫
    var clean: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    var line_start = true;
    var in_macro_guard = false;
    while (i < content.len) {
        if (content[i] == '\\' and i + 1 < content.len) {
            if (content[i + 1] == '\n') {
                i += 2;
                continue;
            }
            if (content[i + 1] == '\r' and i + 2 < content.len and content[i + 2] == '\n') {
                i += 3;
                continue;
            }
        }
        if (line_start) {
            var k = i;
            while (k < content.len and (content[k] == ' ' or content[k] == '\t')) : (k += 1) {}
            if (k < content.len and content[k] == '#') {
                var dir_start = k + 1;
                while (dir_start < content.len and (content[dir_start] == ' ' or content[dir_start] == '\t')) : (dir_start += 1) {}
                var dir_end = dir_start;
                while (dir_end < content.len and isIdentChar(content[dir_end])) : (dir_end += 1) {}
                const directive = content[dir_start..dir_end];
                var arg_start = dir_end;
                while (arg_start < content.len and (content[arg_start] == ' ' or content[arg_start] == '\t')) : (arg_start += 1) {}
                var arg_end = arg_start;
                while (arg_end < content.len and isIdentChar(content[arg_end])) : (arg_end += 1) {}
                const first_arg = content[arg_start..arg_end];

                if (std.mem.eql(u8, directive, "ifndef") and !in_macro_guard and std.mem.eql(u8, first_arg, macro_name)) {
                    in_macro_guard = true;
                } else if (std.mem.eql(u8, directive, "endif") and in_macro_guard) {
                    in_macro_guard = false;
                } else if (std.mem.eql(u8, directive, "error") and in_macro_guard) {
                    // 顶层缺少宏定义守卫的 #error 行，安全跳过
                } else if (std.mem.eql(u8, directive, "if") or
                    std.mem.eql(u8, directive, "ifdef") or
                    std.mem.eql(u8, directive, "ifndef") or
                    std.mem.eql(u8, directive, "elif") or
                    std.mem.eql(u8, directive, "else") or
                    std.mem.eql(u8, directive, "endif"))
                {
                    std.debug.panic("unsupported conditional directive '#{s}' in .def file for macro '{s}'", .{ directive, macro_name });
                }
                while (i < content.len and content[i] != '\n') : (i += 1) {}
                clean.append(allocator, '\n') catch @panic("OOM");
                if (i < content.len) i += 1;
                line_start = true;
                continue;
            }
        }
        if (content[i] == '"' or content[i] == '\'') {
            const quote = content[i];
            i += 1;
            while (i < content.len and content[i] != quote) : (i += 1) {
                if (content[i] == '\\' and i + 1 < content.len) {
                    i += 1;
                }
            }
            if (i < content.len) i += 1;
            clean.append(allocator, ' ') catch @panic("OOM");
            line_start = false;
            continue;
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

    const mods = [_]struct { macro: []const u8, id: u16, name: []const u8 }{
        .{ .macro = "NTDLL", .id = 0, .name = "ntdll.dll" },
        .{ .macro = "KERNEL32", .id = 1, .name = "kernel32.dll" },
        .{ .macro = "ADVAPI32", .id = 2, .name = "advapi32.dll" },
    };

    var max_mod_wlen: usize = 16;
    for (mods) |m| {
        if (m.name.len > max_mod_wlen) {
            max_mod_wlen = m.name.len;
        }
    }

    var out: std.ArrayList(u8) = .empty;
    out.appendSlice(b.allocator, b.fmt(
        \\#pragma once
        \\
        \\#include "WinTypes.h"
        \\
        \\/* 自动生成自 include/ApiTable.def、include/SyscallTable.def、charon.zon（含 -D 覆盖）及 build.zig 内置模块/符号清单，请勿手工编辑 */
        \\
        \\/* ==================== 核心模块哈希与混淆名称 ==================== */
        \\
        \\#define CHARON_MAX_MOD_WLEN {d}
        \\#define CHARON_MOD_MASK(modId, idx) ((WCHAR)(0x5A3CU ^ (USHORT)((USHORT)(modId) * 0x1D5U) ^ (USHORT)((USHORT)(idx) * 0x097U)))
        \\
        \\
    , .{max_mod_wlen})) catch @panic("OOM");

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
