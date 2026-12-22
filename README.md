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
| **`Charon`** | [include/WinTypes.h](include/WinTypes.h)：`<intrin.h>`、`<stdbool.h>`、`<stddef.h>`、`<stdint.h>`；[src/main.c](src/main.c) | `.link_libc = true` | 运行入口，仅包含核心模块，不包含自测与样例目标代码 |
| **`CharonSelfTest`** | 核心模块源码 + [tests/SelfTest.h](tests/SelfTest.h)（`<stdio.h>`）、`tests/SelfTestMain.c`、`tests/Test*.c`、[tests/InjectProbe.c](tests/InjectProbe.c) | `.link_libc = true` | 自测入口：支持 `--list` / `--suite <name>`，并承载内部 `--sample-target` 样例目标模式；测试观测代码只链接进该目标 |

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
  └── return 0                  # 仅完成运行时初始化

SelfTestMain() [tests/SelfTestMain.c]
  ├── SelfTestInit()            # 同 main() 的 ApiInit -> 条件 SysInit -> InitSpoofConfig
  ├── --sample-target -> RunInjectSampleTarget() [tests/InjectProbe.c]
  └── --list / --suite <name> -> TestApiResolve / TestPebWalk / TestMemory / TestEvasion / TestSyscalls / TestInject
```

| 模块 | 路径 | 职责说明 |
| :--- | :--- | :--- |
| **Core** | `src/core/` | PEB 遍历、节区与导出表（EAT/序号/API Set 转发）解析、动态 API 绑定、自实现字符串与哈希原语 |
| **Syscalls** | `src/syscalls/` | `CHARON_NT(Name)` 双模式分发、三级 SSN 解析链（`MatchSSN` 直接匹配 -> `CalculateSSN` 邻近存根推算 -> `SortSSN` `Zw*` 导出 RVA 排序推算）、共享 `syscall; ret` 尾调用汇编存根 |
| **Memory** | `src/memory/` | 虚拟内存分配/保护/释放/拷贝封装，以及基于 SSE2 加速的 1–8 字节 Gadget 模式搜索（`FindGadget`） |
| **Evasion** | `src/evasion/` | 基于 `SLEEP_OBF_METHOD` 解耦支持 **Ekko**（TimerQueue + `RtlCaptureContext`）与 **Foliage**（挂起线程 + APC 链 + Moonwalk 合成栈帧）两种加密休眠策略；基于 `.pdata` 合法帧的 4 层合成栈帧跳板（`ShadowCall`） |
| **Inject** | `src/inject/` | [Inject.c](src/inject/Inject.c) 提供远程线程（`RemoteThreadInject`）、线程枚举 APC（`ApcInject`）、挂起进程 EarlyBird APC（`EarlyBirdApcInject`）与线程池 TP_DIRECT 伪造回调（`PoolPartyTpDirectInject`，变体 7）；[InjectUtil.c](src/inject/InjectUtil.c) 保存模块私有辅助函数。线程池观测与探针只在 `CharonSelfTest` 的 [tests/InjectProbe.c](tests/InjectProbe.c) 中 |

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
│   ├── Inject.h                 # 注入公共接口（ShellCode 与四个注入函数）
│   └── *.h                      # 其余子模块公共接口头文件
├── src/
│   ├── main.c                   # 程序入口与运行时初始化编排
│   ├── core/                    # PEBWalk / ApiResolve / NativeUtils / Globals
│   ├── syscalls/                # Syscalls.c / SyscallsAsm.S
│   ├── memory/                  # Memory.c
│   ├── evasion/                 # SleepObf.c / StackSpoof.c / StackSpoof.S
│   └── inject/
│       ├── Inject.c             # 四个注入接口（远程线程、APC、EarlyBird APC、PoolParty 变体 7）
│       └── InjectUtil.h/.c      # 模块私有：远程负载暂存/释放、句柄快照、清零
└── tests/
    ├── SelfTest.h               # TEST_STATS 三态记录与断言宏
    ├── SelfTestMain.c           # 自测入口、套件分发、汇总与 --sample-target 分发
    ├── TestCore.c               # api / peb 套件
    ├── TestMemory.c             # memory 套件
    ├── TestEvasion.c            # evasion 套件
    ├── TestSyscalls.c           # syscalls 套件
    ├── TestInject.c             # inject 套件：参数边界 + 四种原语实跑
    ├── InjectProbe.h/.c         # 仅测试目标链接：线程池观测、TP_DIRECT 自检、样例目标入口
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

# 运行主程序（仅完成初始化）
zig build run

# 构建并运行全部自测（CharonSelfTest.exe）
zig build test

# 查看套件列表 / 仅运行某个套件（参数经 -- 透传）
zig build test -- --list
zig build test -- --suite inject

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

执行 `zig build test` 会构建并运行 [tests/SelfTestMain.c](tests/SelfTestMain.c) 对应的 `CharonSelfTest.exe`；`zig build run` 只运行 [src/main.c](src/main.c) 的 `Init()` 后退出。自测由六个套件组成（`api`、`peb`、`memory`、`evasion`、`syscalls`、`inject`），可单独运行某个套件。当前 Debug 全量自测结果为 `Passed=68, Failed=0, Skipped=2`；其中注入套件单独运行为 `Passed=19, Failed=0, Skipped=0`。自测覆盖：
1. **api**（`TestApiResolve`）：核心模块基址（`ntdll`、`kernel32`、`advapi32`）、主映像 `.text` 节区及 `WIN_API` 全表解析。
2. **peb**（`TestPebWalk`）：编译期/运行期哈希一致性、常规导出、跨模块/API Set 导出转发及负向边界防御。
3. **memory**（`TestMemory`）：虚拟内存封装生命周期与 Gadget 搜索等 `Memory.c` 用例。
4. **evasion**（`TestEvasion`）：`ShadowCall` + `SleepObf` 的边界与 `[SKIP]` 保护周期校验（Ekko/Foliage 实跑周期在默认自测中跳过），以及 `InitSpoofConfig` 合法帧池、多参转发与 `RtlCaptureStackBackTrace` 回溯比对。
5. **syscalls**（`TestSyscalls`；`-Dinvoke=api` 时跳过间接系统调用表与跳板用例）：`SyscallAddress` 定位、全表 SSN 绑定一致性、Hook 特征拒绝与本进程 `CHARON_NT` 实际调用校验。
6. **Inject**（必跑）：先验证 `RemoteThreadInject`、`ApcInject`、`EarlyBirdApcInject` 与 `PoolPartyTpDirectInject` 的负向参数边界（前两者含 NULL 句柄 / 空负载用例，后者拒绝 NULL 句柄、NULL 负载描述与空负载），以及同进程线程池对象分类、WorkerFactory 信息与 `TP_DIRECT` 回调落点；随后分别为四个接口**各创建一个全新的内置样例目标进程**并投递退出码负载（`ntdll!NtTerminateProcess`，固定退出码 `0x43484152`），等待目标退出并比对退出码，只有负载确实在目标中执行才算通过。`RemoteThreadInject` 与 `ApcInject` 接收调用方已打开的 `HANDLE hProcess`（句柄归调用方所有并负责关闭，所需权限见 [include/Inject.h](include/Inject.h)）；`ApcInject` 通过 `NtGetNextThread` 从该句柄枚举线程。`PoolPartyTpDirectInject(HANDLE hProcess, ShellCode* sc)` 读取目标句柄表，用 `NtDuplicateObject` 复制目标 `IoCompletion` 到当前进程，在目标中写入 RX 负载与 `TP_DIRECT`（`Callback` 指向负载），再经 `NtSetIoCompletion` 入队，由目标现有线程池 Worker 沿正常分发路径调用回调，不新建远程线程、不投递 APC；自测在目标异步初始化线程池期间以 20ms 间隔轮询（最多 500 次，目标提前退出即停止）。
   - **样例目标与代码分层**：注入用例在 `TestInject` 中以四段显式代码平铺，每段共用 `TestSpawnSampleTarget`（或其 EarlyBird 挂起创建入口）现场启动一个新的 `CharonSelfTest.exe --sample-target` 进程（`CREATE_NO_WINDOW`，不读取环境变量、不接触用户自有进程），不另建样例目标二进制。`--sample-target` 由 [tests/SelfTestMain.c](tests/SelfTestMain.c) 识别并调用 [tests/InjectProbe.c](tests/InjectProbe.c) 的 `RunInjectSampleTarget()`：先 `EnsureSelfThreadPoolInitialized()` 初始化默认线程池并保留空闲 Worker，再创建自动复位事件并在可警报的 `NtWaitForSingleObject` 上循环等待（`STATUS_USER_APC` 继续等待，`STATUS_TIMEOUT` 以退出码 0 自行退出，最长 60 秒）。测试专用的线程池枚举、对象分类、`TP_DIRECT` 探针与样例入口全部位于 [tests/InjectProbe.c](tests/InjectProbe.c)（只在 `CharonSelfTest` 中链接）；生产注入接口位于 [Inject.c](src/inject/Inject.c)，模块私有工具位于 [InjectUtil.c](src/inject/InjectUtil.c)。注入发生时宿主 EDR 可观察到进程创建、跨进程内存写入与线程池完成包投递等行为，可作为检测验证的受控样本。

**退出码与汇总语义**（由 [tests/SelfTestMain.c](tests/SelfTestMain.c) 的 `PrintSummary` 判定）：自测结束打印 `Summary: Passed=%lu, Failed=%lu, Skipped=%lu`，退出码 `0` 表示无失败且至少执行了一项检查（允许存在按设计跳过的用例），`1` 表示存在失败或未知套件，`2` 表示未执行任何有效检查（全部跳过或 0 项执行）。

---

## 适用范围与待完善项

本项目适合用来阅读、调试和验证 Windows 用户态底层原语的实现细节，目前覆盖范围如下：

- **DLL 加载方式**：通过 `ntdll!LdrLoadDll` 按需加载系统模块，不包含 PE 手动映射或反射式加载（如重定位、IAT 修复、TLS 回调、`RtlAddFunctionTable`）。
- **实验边界**：聚焦单项原语实现与受控自测；跨进程注入验证仅针对自测现场创建的内置样例目标（不读取外部 PID、不注入用户自有进程），尚未内置针对特定安全产品的自动化检测评分。

后续仍可继续完善的方向：
- **构建产物**：主程序 `Charon.exe` 只含核心模块与入口；自测、线程池观测与 `--sample-target` 样例目标模式位于 `CharonSelfTest.exe`，两者都由同一份核心源码构建并链接 libc。测试观测代码不再进入生产注入模块。
- **睡眠混淆验证与约束**：`SleepObf` 现已补齐返回状态、同步上下文捕获与失败清理，但 Ekko 仍依赖主映像 `.text` 休眠期无并发执行与计时器回调栈布局，Foliage 的私有栈位于线程 TEB 栈界之外；默认自测暂不执行其 `.text` 加密周期。
- **字节扫描与多版本验证**：[src/evasion/StackSpoof.c](src/evasion/StackSpoof.c) 中的 `call`/`jmp [rbx]`/`add rsp; ret` 扫描仍是启发式字节匹配（非完整 x64 指令解码）；异常展开路径与跨 Windows 版本稳定性仍待更多实测。
- **APC 投递策略**：[src/inject/Inject.c](src/inject/Inject.c) 中的 `ApcInject` 通过 `NtGetNextThread` 从调用方传入的进程句柄枚举线程，并向枚举到的所有线程投递 APC；若多个线程进入 alertable 等待，负载可能被执行多次。
- **PoolParty 覆盖范围**：目前仅实现变体 7（`TP_DIRECT`）的跨进程版本 `PoolPartyTpDirectInject`（实现位于 [src/inject/Inject.c](src/inject/Inject.c)），目标是已经初始化默认线程池并存在空闲 Worker 的受控样例进程（`CharonSelfTest.exe --sample-target`）。接口返回成功仅代表完成包已排入 `IoCompletion`，成功时写入目标的 RX 负载与 `TP_DIRECT` 保留至目标结束（失败时自动释放本次远程内存，并关闭复制的 `IoCompletion` 句柄副本）；其余 PoolParty 变体（覆盖 `Wait` 回调、WorkerFactory 启动、TimerQueue、`IRTimer` 等路径）尚未实现。

---

## 扩展指南

- **新增动态 API**：若需新结构体先补充至 [include/WinTypes.h](include/WinTypes.h)，再于 [include/ApiTable.def](include/ApiTable.def) 对应模块下添加 `API_ENTRY(...)`；若涉及新 DLL，同步更新 [include/WinApi.h](include/WinApi.h)（`API_MODULE_ID`）、[include/Globals.h](include/Globals.h)、[src/core/ApiResolve.c](src/core/ApiResolve.c)（`g_ModuleInfos`）与 [build.zig](build.zig)（`generateApiHashesHeader` 中的 `mods` 列表）。
- **新增间接系统调用**：在 [include/SyscallTable.def](include/SyscallTable.def) 添加 `SYSCALL_ENTRY(...)`，调用侧统一通过 `CHARON_NT(Name)(...)` 访问；如需兼容 `-Dinvoke=api` 回退模式，同步在 `ApiTable.def` 登记对应 `MOD_NTDLL` 条目。
- **新增源码模块**：在 `include/` 添加接口头文件，在 `src/<子目录>/` 实现后将其注册到 [build.zig](build.zig) 的 `addCSourceFiles` 或 `addAssemblyFile` 中。
