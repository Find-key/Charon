# Charon

> **Platform**: Windows x86_64 · **Toolchain**: Zig (`x86_64-windows-gnu`) · **Language**: C + x64 Assembly

Charon 是一个面向 **Windows x86_64** 平台的模块化底层加载与系统机制研究框架。项目采用纯 C 与 GNU 汇编（`.S`）实现，由 **Zig 构建系统**驱动编译期代码生成与策略配置，旨在为终端安全研究、NT 原语调用路径分析及内存/调用栈行为验证提供可复现、可裁剪的实验基座。

> **免责声明**：本项目仅用于安全机制研究、防御技术验证与教学实验，请勿用于任何未授权的系统测试或违规用途。

---

## 架构设计

### 1. 零 `<windows.h>` ABI 隔离
- 不直接引入标准 `<windows.h>`，由 [include/WinTypes.h](include/WinTypes.h) 自主定义 x64 LLP64 基础类型、PE/PEB/TEB/`CONTEXT`/`UNWIND_INFO` 结构体及访问/内存常量。
- 避免 MinGW 头文件宏污染与隐式 IAT（Import Address Table）导入，保持核心模块对 CRT 与系统导入表的最小依赖。

### 2. X-Macro 单一数据源驱动
- **动态 API 表（[include/ApiTable.def](include/ApiTable.def)）**：统一声明模块归属、返回值、调用约定与参数列表，在 [include/WinApi.h](include/WinApi.h) 中自动展开 `pfn*` 函数指针类型与 `WIN_API` 全局表结构，并在 [src/core/ApiResolve.c](src/core/ApiResolve.c) 中同步展开哈希或明文解析表。
- **系统调用表（[include/SyscallTable.def](include/SyscallTable.def)）**：统一维护受管 NT 原语，自动展开 `SYSCALL_ID` 枚举、`SysNt*` 原型、描述符表及 [src/syscalls/SyscallsAsm.S](src/syscalls/SyscallsAsm.S) 汇编存根。

### 3. 编译期策略与哈希代码生成
- 通过 [charon.zon](charon.zon) 管理构建预设（`.stealth` / `.debug`）、NT 调用路由（`.syscall` / `.api`）、哈希算法与细粒度模块覆盖（`.overrides`）。
- 每次构建由 [build.zig](build.zig) 解析 `.zon` 与 `.def` 文件，自动生成：
  - `include/generated/BuildConfig.h`：编译期开关、调用模式与哈希策略宏。
  - `include/generated/ApiHashes.h`：导出符号哈希、节区哈希及 XOR 混淆后的模块宽字符串。
  - `compile_flags.txt`：与本机 Zig 工具链路径同步的 `clangd` 编译标志。
- 支持 5 种 64 位哈希算法（`fnv1a`、`splitmix64`、`djb2`、`sdbm`、`ror13`）及自定义 64 位盐值（`seed`），构建脚本与运行时（[src/core/NativeUtils.c](src/core/NativeUtils.c)）共享完全一致的算法实现。

### 4. 核心子系统与初始化链路

```text
main() [src/main.c]
  └── Init()
        ├── ApiInit()           # PLIInit() 读取 gs:[0x60] PEB -> 按需加载模块 -> 解析 WIN_API
        ├── SysInit()           # [仅 invoke=syscall] 定位 syscall; ret 跳板并绑定全表 SSN
        └── InitSpoofConfig()   # 解析 ntdll/kernel32 .pdata 与 UNWIND_INFO 构建合成帧池
  └── Test() [src/Test.c]       # 分域自测与结果汇总
```

| 模块 | 路径 | 职责说明 |
| :--- | :--- | :--- |
| **Core** | `src/core/` | PEB 遍历、节区与导出表（EAT/序号/API Set 转发）解析、动态 API 绑定、无 CRT 字符串与哈希原语 |
| **Syscalls** | `src/syscalls/` | `CHARON_NT(Name)` 双模式分发、三级 SSN 解析链（`MatchSSN` 直接匹配 -> `CalculateSSN` 邻近存根推算 -> `SortSSN` `Zw*` 导出 RVA 排序推算）、共享 `syscall; ret` 尾调用汇编存根 |
| **Memory** | `src/memory/` | 虚拟内存分配/保护/释放/拷贝封装，以及基于 SSE2 加速的 1–8 字节 Gadget 模式搜索（`FindGadget`） |
| **Evasion** | `src/evasion/` | 基于 `SLEEP_OBF_METHOD` 解耦支持 **Ekko**（TimerQueue + `RtlCaptureContext`）与 **Foliage**（挂起线程 + APC 链 + Moonwalk 合成栈帧）两种加密休眠策略；基于 `.pdata` 合法帧的 4 层合成栈帧跳板（`ShadowCall`） |
| **Inject** | `src/inject/` | 提供远程线程（`RemoteThreadInject`）、线程枚举 APC（`ApcInject`）与挂起进程 EarlyBird APC（`EarlyBirdApcInject`）三种受控实验接口 |

---

## 目录结构

```text
Charon/
├── build.zig                    # Zig 构建脚本、编译期头文件生成与 clangd 配置同步
├── build.zig.zon                # Zig 包清单
├── charon.zon                   # 编译期策略配置文件
├── include/
│   ├── ApiTable.def             # 动态 API 单一数据源（X-Macro）
│   ├── SyscallTable.def         # 间接系统调用单一数据源（X-Macro）
│   ├── WinTypes.h               # 独立 x64 类型与 NT/PE 结构体定义
│   ├── WinApi.h                 # 动态 API 类型与结构体展开
│   ├── Common.h                 # 公共宏与基础头文件聚合
│   ├── Globals.h                # 全局上下文与模块指针声明
│   ├── generated/               # 构建期自动生成目录（已加入 .gitignore）
│   └── *.h                      # 各子模块接口头文件
└── src/
    ├── main.c                   # 程序入口与初始化编排
    ├── Test.c                   # 分域自测套件
    ├── core/                    # PEBWalk / ApiResolve / NativeUtils / Globals
    ├── syscalls/                # Syscalls.c / SyscallsAsm.S
    ├── memory/                  # Memory.c
    ├── evasion/                 # SleepObf.c / StackSpoof.c / StackSpoof.S
    └── inject/                  # Inject.c
```

---

## 构建与配置

### 环境要求
- **OS**: Windows x86_64
- **Compiler / Build**: [Zig](https://ziglang.org/)（用于编译 `x86_64-windows-gnu` 目标及执行 `build.zig`）

### 常用命令

```powershell
# 默认 Debug 构建（自动更新 include/generated/ 与 compile_flags.txt）
zig build

# ReleaseFast 优化构建
zig build -Doptimize=ReleaseFast

# 构建并运行常规自测（默认读取 charon.zon，跳过跨进程注入测试）
zig build run
```

### 编译期选项覆盖

除直接编辑 [charon.zon](charon.zon) 外，可通过 Zig `-D` 参数在命令行临时覆盖策略：

| 参数 | 可选值 | 说明 |
| :--- | :--- | :--- |
| `-Dconfig` | `<path>` | 指定 `.zon` 配置文件路径（默认 `charon.zon`） |
| `-Dpreset` | `stealth` \| `debug` | 切换全量哈希+混淆预设或明文调试预设 |
| `-Dinvoke` | `syscall` \| `api` | 切换 `CHARON_NT` 路由至间接系统调用或 `WIN_API` |
| `-Dhash` | `fnv1a` \| `splitmix64` \| `djb2` \| `sdbm` \| `ror13` | 覆盖 64 位哈希算法 |
| `-Dseed` | 十进制或 `0x` 十六进制 `u64` | 覆盖哈希盐值（`0` 为算法默认基准种子） |

示例：

```powershell
zig build run -Dpreset=debug
zig build run -Dinvoke=api
zig build run -Dhash=splitmix64 -Dseed=0x1337CAFEBABE0001
```

---

## 自测与验证

执行 `zig build run` 将运行 [src/Test.c](src/Test.c) 中的分域自测，依次验证：
1. **ApiResolve**：核心模块基址（`ntdll`、`kernel32`、`advapi32`）、主映像 `.text` 节区及 `WIN_API` 全表解析。
2. **PEBWalk**：编译期/运行期哈希一致性、常规导出、跨模块/API Set 导出转发及负向边界防御。
3. **Memory & Gadget**：虚拟内存封装生命周期及 `InitSpoofConfig` 合法帧池初始化。
4. **Syscalls**：`SyscallAddress` 定位、全表 SSN 绑定一致性与 `CHARON_NT` 实际调用校验。
5. **SleepObf & ShadowCall**：`ShadowCall` 跳板下 `SLEEP_OBF_EKKO` 与 `SLEEP_OBF_FOLIAGE` 连续休眠周期及非法策略边界验证。
6. **Inject**：负向参数边界校验；跨进程与 EarlyBird 实验用例默认标记 `[SKIP]`，可在受控实验环境中通过环境变量显式开启：

```powershell
# 远程线程注入（或配合 CHARON_INJECT_MODE=apc 切换为 ApcInject）
$env:CHARON_INJECT_PID = "<目标实验进程PID>"
$env:CHARON_INJECT_MODE = "apc"
zig build run
Remove-Item Env:CHARON_INJECT_PID, Env:CHARON_INJECT_MODE

# EarlyBird APC 实验
$env:CHARON_EARLYBIRD_PATH = "C:\Windows\System32\notepad.exe"
zig build run
Remove-Item Env:CHARON_EARLYBIRD_PATH
```

---

## 扩展指南

- **新增动态 API**：若需新结构体先补充至 [include/WinTypes.h](include/WinTypes.h)，再于 [include/ApiTable.def](include/ApiTable.def) 对应模块下添加 `API_ENTRY(...)`；若涉及新 DLL，同步更新 [include/WinApi.h](include/WinApi.h)（`API_MODULE_ID`）、[include/Globals.h](include/Globals.h) 与 [src/core/ApiResolve.c](src/core/ApiResolve.c)（`g_ModuleInfos`）。
- **新增间接系统调用**：在 [include/SyscallTable.def](include/SyscallTable.def) 添加 `SYSCALL_ENTRY(...)`，调用侧统一通过 `CHARON_NT(Name)(...)` 访问；如需兼容 `-Dinvoke=api` 回退模式，同步在 `ApiTable.def` 登记对应 `MOD_NTDLL` 条目。
- **新增源码模块**：在 `include/` 添加接口头文件，在 `src/<子目录>/` 实现后将其注册到 [build.zig](build.zig) 的 `addCSourceFiles` 或 `addAssemblyFile` 中。
