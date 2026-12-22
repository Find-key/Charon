# 零 `<windows.h>` ABI 隔离与 X-Macro

本篇说明 Charon 如何在**不引入 `<windows.h>`** 的前提下，独立构建类型层并利用 X-Macro 维护单一数据源。

## 对应源码

| 文件 | 职责 |
| :--- | :--- |
| [WinTypes.h](../../../include/WinTypes.h) | x64 LLP64 基础类型、PE32+/PEB/LDR/`CONTEXT`/`UNWIND_INFO`/线程池结构体与 `_Static_assert` 布局锁死 |
| [ApiTable.def](../../../include/ApiTable.def) | 动态 API 单一数据源（X-Macro） |
| [WinApi.h](../../../include/WinApi.h) | 展开 `pfn*` 函数指针类型、`WIN_API` 结构体与 `API_MODULE_ID` |
| [PEBWalk.h](../../../include/PEBWalk.h) / [PEBWalk.c](../../../src/core/PEBWalk.c) | `PLIInit`、模块查找、节区定位、EAT 与转发解析 |
| [ApiResolve.c](../../../src/core/ApiResolve.c) | `ApiInit()` 模块按需加载与批量填表 |
| [NativeUtils.h](../../../include/NativeUtils.h) / [NativeUtils.c](../../../src/core/NativeUtils.c) | 无 CRT 字符串比较与 5 种 64 位哈希实现 |
| [build.zig](../../../build.zig) / [charon.zon](../../../charon.zon) | 编译期策略配置、哈希头文件与混淆宽串生成 |

## 为什么要做零 `<windows.h>` + X-Macro

- **零 `<windows.h>`**：避免 MinGW 头文件宏污染和隐式导入声明；而且部分未文档化 NT API/结构体（如 `NtQueryInformationWorkerFactory`、`TP_DIRECT`）本来也不在标准头文件里。`WinTypes.h` 仅依赖 `<intrin.h>`、`<stdbool.h>`、`<stddef.h>`、`<stdint.h>`，用 `_Static_assert` 在编译期锁死关键偏移（例如 `sizeof(CONTEXT) == 1232`、`PEB.Ldr == 0x18`、`TP_DIRECT.Callback == 0x38`）。
- **X-Macro 单一数据源**：新增一个动态 API 只需在 `ApiTable.def` 写一条 `API_ENTRY(mod, ret, cc, name, args)`，`WinApi.h`（类型与结构体）、`ApiResolve.c`（解析描述符表）和 `build.zig`（编译期哈希宏）会自动同步展开，避免多处手写导致签名或哈希漂移。
