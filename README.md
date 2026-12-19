# Charon

> **Platform**: Windows x86_64 · **Toolchain**: Zig (`x86_64-windows-gnu`) · **Language**: C + x64 Assembly

Charon 是一个面向 **Windows x86_64** 平台的终端安全机制研究与实验项目。项目采用 C 与 GNU 汇编（`.S`）实现，由 **Zig 构建系统**驱动编译期代码生成与策略配置，将动态 API 解析、间接系统调用、睡眠混淆、调用栈伪造与经典注入原语整理在一个可编译、可配置的工程里，方便学习 Windows 用户态底层机制并复现相关实验。

> **免责声明**：本项目仅用于安全机制研究、防御技术验证与教学实验，请勿用于任何未授权的系统测试或违规用途。

---

## 架构设计

### 1. 零 `<windows.h>` ABI 隔离与依赖说明
- 不直接引入标准 `<windows.h>`，由 [include/WinTypes.h](include/WinTypes.h) 自主定义 x64 LLP64 基础类型、最小 PE32+/PEB/LDR/`CONTEXT`/`UNWIND_INFO` 结构体及访问/内存常量（关键偏移与对齐通过 `_Static_assert` 校验），避免 MinGW 头文件宏污染与头文件级隐式导入声明。
- **自行实现的基础函数**（不调用 C 标准库函数）：`MemCopy`（[src/memory/Memory.c](src/memory/Memory.c)，基于 `__movsb`）、`CmpStrs*` / `Hash*`（[src/core/NativeUtils.c](src/core/NativeUtils.c)）及统一的 PE/PEB/EAT 遍历解析（[src/core/PEBWalk.c](src/core/PEBWalk.c)）。
- **源码引入与最终链接依赖对照**（按 [build.zig](build.zig) 构建目标区分）：

| 构建目标 | 源码包含的标准/编译器头文件 | 最终链接库配置（`build.zig`） | 说明 |
| :--- | :--- | :--- | :--- |
| **`Charon`** | [include/WinTypes.h](include/WinTypes.h)：`<intrin.h>`、`<stdbool.h>`、`<stddef.h>`、`<stdint.h>`；[src/Test.c](src/Test.c)：`<stdio.h>`；[src/TestStats.c](src/TestStats.c)：`<stdarg.h>`、`<stdio.h>` | `.link_libc = true` | 所有运行源码与自测入口编译进同一可执行文件，目标整体链接 libc |
| **`CharonTestStats`** | [include/WinTypes.h](include/WinTypes.h)、[src/TestStats.c](src/TestStats.c)、[tests/TestStatsUnit.c](tests/TestStatsUnit.c)（`<stdio.h>`、`<string.h>`） | `.link_libc = true` | 校验三态统计与汇总逻辑的纯 C 单元测试目标，不链接注入、休眠或系统调用模块 |
| **`CharonTestCore`** | [include/WinTypes.h](include/WinTypes.h)、`Globals`/`NativeUtils`/`PEBWalk`/`Memory`/`StackSpoof`/`Syscalls`、[tests/TestCoreUnit.c](tests/TestCoreUnit.c) | `.link_libc = true` | 在合成 PE/UNWIND_INFO/Gadget 缓冲上校验核心解析、匹配与展开边界，无外部进程与真实系统调用 |

### 2. X-Macro 单一数据源驱动
- **动态 API 表（[include/ApiTable.def](include/ApiTable.def)）**：统一声明模块归属、返回值、调用约定与参数列表，在 [include/WinApi.h](include/WinApi.h) 中自动展开 `pfn*` 函数指针类型与 `WIN_API` 全局表结构，并在 [src/core/ApiResolve.c](src/core/ApiResolve.c) 中同步展开哈希或明文解析表。
- **系统调用表（[include/SyscallTable.def](include/SyscallTable.def)）**：统一维护受管 NT 原语，自动展开 `SYSCALL_ID` 枚举、`SysNt*` 原型、描述符表及 [src/syscalls/SyscallsAsm.S](src/syscalls/SyscallsAsm.S) 汇编存根。

### 3. 编译期策略与哈希代码生成
- 通过 [charon.zon](charon.zon) 管理构建预设（`.stealth` / `.debug`）、NT 调用路由（`.syscall` / `.api`）、哈希算法与细粒度模块覆盖（`.overrides`）。
- 每次构建由 [build.zig](build.zig) 解析 `.zon` 与 `.def` 文件，在隔离的构建缓存目录中生成以下头文件（避免不同 `-D` 配置或并发构建互相覆盖；需要同步给 `clangd` / IDE 浏览时可执行 `zig build gen-headers`）：
  - `generated/BuildConfig.h`：编译期开关、调用模式与哈希策略宏。
  - `generated/ApiHashes.h`：导出符号哈希、节区哈希、动态 `CHARON_MAX_MOD_WLEN` 及 XOR 混淆后的模块宽字符串。
- 同时写入 `compile_flags.txt`，记录与本机 Zig 工具链路径同步的 `clangd` 编译标志。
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
| **Core** | `src/core/` | PEB 遍历、节区与导出表（EAT/序号/API Set 转发）解析、动态 API 绑定、自实现字符串与哈希原语 |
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
│   ├── generated/               # 构建期自动生成目录（已加入 .gitignore，禁止手工修改）
│   ├── TestStats.h              # 测试三态结果、统计与汇总接口
│   └── *.h                      # 各子模块接口头文件
├── src/
│   ├── main.c                   # 程序入口与初始化编排
│   ├── Test.c                   # 默认本进程无害自测套件（不含演示载荷与跨进程操作）
│   ├── TestStats.c              # 测试三态统计与汇总实现
│   ├── core/                    # PEBWalk / ApiResolve / NativeUtils / Globals
│   ├── syscalls/                # Syscalls.c / SyscallsAsm.S
│   ├── memory/                  # Memory.c
│   ├── evasion/                 # SleepObf.c / StackSpoof.c / StackSpoof.S
│   └── inject/                  # Inject.c
└── tests/
    ├── TestStatsUnit.c          # 三态记录与汇总输出单元测试（zig build test-stats）
    └── TestCoreUnit.c           # FindGadget / NativeUtils / PE / UNWIND_INFO / SortSSN 单元测试（zig build test-core）
```

### 生成文件与手写文件清单

| 文件 / 目录 | 类型 | 来源定义 | 是否允许手工修改 | Git 管理 |
| :--- | :--- | :--- | :--- | :--- |
| `generated/BuildConfig.h`（缓存；`zig build gen-headers` 可同步至 `include/generated/`） | 构建生成 | [charon.zon](charon.zon) + `-Dconfig` / `-Dpreset` / `-Dinvoke` / `-Dhash` / `-Dseed`（由 [build.zig](build.zig) 写入） | 否（请修改 `.zon` 或 `-D` 参数） | 已忽略 |
| `generated/ApiHashes.h`（缓存；`zig build gen-headers` 可同步至 `include/generated/`） | 构建生成 | [include/ApiTable.def](include/ApiTable.def)、[include/SyscallTable.def](include/SyscallTable.def)、[charon.zon](charon.zon)（含 `-D` 覆盖）及 [build.zig](build.zig) 内置模块/符号清单 | 否（请修改源清单或 `build.zig`） | 已忽略 |
| `compile_flags.txt` | 构建生成 | [build.zig](build.zig) + 本机 Zig 工具链路径 | 否（供 `clangd` 使用，每次构建重写） | 已忽略 |
| `.clangd`、`.zed/` | 个人编辑器配置 | 开发者本地环境 | 按个人需要维护 | 已忽略（不随项目提交） |
| `include/ApiTable.def`、`include/SyscallTable.def`、`charon.zon`、`include/*.h`、`src/**`、`tests/**` | 手写源码 | 开发者维护 | 是 | 纳入版本控制 |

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

# 构建并运行默认本进程自测（不含硬编码演示载荷与跨进程操作）
zig build run

# 运行全部纯 C 单元测试（test-stats + test-core）
zig build test

# 在隔离缓存中编译验证常见配置矩阵（stealth/debug x syscall/api x splitmix64/ReleaseFast）
zig build check-matrix

# 按需将生成头文件同步到 include/generated/（方便 IDE / clangd 跳转）
zig build gen-headers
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

执行 `zig build run` 将运行 [src/Test.c](src/Test.c) 中的默认本进程自测，默认产物**不包含**硬编码演示载荷，也不读取任何环境变量触发跨进程操作：
1. **ApiResolve**（必跑）：核心模块基址（`ntdll`、`kernel32`、`advapi32`）、主映像 `.text` 节区及 `WIN_API` 全表解析。
2. **PEBWalk**（必跑）：编译期/运行期哈希一致性、常规导出、跨模块/API Set 导出转发及负向边界防御。
3. **Memory & StackSpoof**（必跑；其中 12 参栈转发用例在 `GadFrameSize < 0x68` 时记为 `[SKIP]`）：虚拟内存封装生命周期、`InitSpoofConfig` 合法帧池初始化、多参调用与 `RtlCaptureStackBackTrace` 回溯比对。
4. **Syscalls**（必跑；`-Dinvoke=api` 时跳过间接系统调用表与跳板用例）：`SyscallAddress` 定位、全表 SSN 绑定一致性、Hook 特征拒绝与本进程 `CHARON_NT` 实际调用校验。
5. **SleepObf**（边界必跑；Ekko/Foliage 实跑周期跳过 `[SKIP]`）：校验 `time < 100` 与非法策略返回 `false`；涉及改写自身 `.text` 权限与私有栈的实跑周期在默认自测中暂跳过。
6. **Inject 边界**（必跑）：仅验证 `RemoteThreadInject`、`ApcInject`、`EarlyBirdApcInject` 的负向参数边界。

**退出码与汇总语义**（由 [src/TestStats.c](src/TestStats.c) 统一判定）：
- `0`：`PASSED`（全部通过，无跳过）或 `PARTIAL`（已执行项全部通过，同时显式列明跳过数量）。
- `1`：`FAILED`（存在失败项，汇总末尾打印失败总数与失败用例名称）。
- `2`：`NO_CHECKS_RUN`（未执行任何有效检查，如全部跳过或 0 项执行）。

执行 `zig build test` 可同时运行 [tests/TestStatsUnit.c](tests/TestStatsUnit.c)（三态替身与汇总矩阵）和 [tests/TestCoreUnit.c](tests/TestCoreUnit.c)（`FindGadget`、`NativeUtils`、合成 PE32+、`UNWIND_INFO`、`SortSSN`）。

---

## 适用范围与待完善项

本项目适合用来阅读、调试和验证 Windows 用户态底层原语的实现细节，目前覆盖范围如下：

- **DLL 加载方式**：通过 `ntdll!LdrLoadDll` 按需加载系统模块，不包含 PE 手动映射或反射式加载（如重定位、IAT 修复、TLS 回调、`RtlAddFunctionTable`）。
- **实验边界**：聚焦单项原语实现与本进程自测，不包含针对特定安全产品的检测对照实验。

后续仍可继续完善的方向：
- **构建产物**：当前 `Charon` 将运行模块与自测编入同一可执行文件并链接 libc，后续可按需拆分独立的无 libc 核心库目标。
- **睡眠混淆验证与约束**：`SleepObf` 现已补齐返回状态、同步上下文捕获与失败清理，但 Ekko 仍依赖主映像 `.text` 休眠期无并发执行与计时器回调栈布局，Foliage 的私有栈位于线程 TEB 栈界之外；默认自测暂不执行其 `.text` 加密周期。
- **字节扫描与多版本验证**：[src/evasion/StackSpoof.c](src/evasion/StackSpoof.c) 中的 `call`/`jmp [rbx]`/`add rsp; ret` 扫描仍是启发式字节匹配（非完整 x64 指令解码）；异常展开路径与跨 Windows 版本稳定性仍待更多实测。
- **APC 投递策略**：[src/inject/Inject.c](src/inject/Inject.c) 中的 `ApcInject` 会向目标进程所有可打开线程投递 APC，若多个线程进入 alertable 等待可能导致负载被执行多次。

---

## 扩展指南

- **新增动态 API**：若需新结构体先补充至 [include/WinTypes.h](include/WinTypes.h)，再于 [include/ApiTable.def](include/ApiTable.def) 对应模块下添加 `API_ENTRY(...)`；若涉及新 DLL，同步更新 [include/WinApi.h](include/WinApi.h)（`API_MODULE_ID`）、[include/Globals.h](include/Globals.h)、[src/core/ApiResolve.c](src/core/ApiResolve.c)（`g_ModuleInfos`）与 [build.zig](build.zig)（`generateApiHashesHeader` 中的 `mods` 列表）。
- **新增间接系统调用**：在 [include/SyscallTable.def](include/SyscallTable.def) 添加 `SYSCALL_ENTRY(...)`，调用侧统一通过 `CHARON_NT(Name)(...)` 访问；如需兼容 `-Dinvoke=api` 回退模式，同步在 `ApiTable.def` 登记对应 `MOD_NTDLL` 条目。
- **新增源码模块**：在 `include/` 添加接口头文件，在 `src/<子目录>/` 实现后将其注册到 [build.zig](build.zig) 的 `addCSourceFiles` 或 `addAssemblyFile` 中。
