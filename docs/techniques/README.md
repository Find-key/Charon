# Charon 技术原理文档索引

本目录按技术子域分文件夹整理 Charon 的 Windows x86_64 用户态底层技术，重点讲清**为什么需要这项技术、底层是怎么一步步跑起来的、在仓库里如何落地、有哪些边界与局限，以及防守/检测视角会看到什么信号**。

> **免责声明**：本套文档仅用于安全机制研究、防御技术验证与教学实验，请勿用于任何未授权的系统测试或违规用途。

---

## 目录导航

| 文件夹 | 文档 | 内容概要 |
| :--- | :--- | :--- |
| **`core/`** | [ABI 与 X-Macro](core/abi-and-xmacro.md) · [动态 API 解析](core/dynamic-api-resolve.md) · [为什么做 Hash 与混淆](core/api-hashing-and-obf.md) | 零 `<windows.h>` ABI 隔离、X-Macro、PEB/LDR/EAT 遍历与导出转发、5 种 64 位哈希算法、盐值与模块宽串 XOR 混淆 |
| **`syscalls/`** | [间接系统调用](syscalls/indirect-syscalls.md) · [三级 SSN 解析](syscalls/ssn-resolution.md) | 直接 vs 间接系统调用、共享 `syscall; ret` 尾调用跳板、`CHARON_NT` 双模式、`MatchSSN -> CalculateSSN -> SortSSN` |
| **`memory/`** | [内存封装与 Gadget 搜索](memory/memory-and-gadget.md) | NT 虚拟内存原语、无 CRT `MemCopy`（`__movsb`）、`FindGadget` 四条 SSE2 加速路径 |
| **`sleep-obfuscation/`** | [5 阶段链与对比](sleep-obfuscation/sleep-cipher-chain.md) · [Ekko](sleep-obfuscation/ekko.md) · [Foliage](sleep-obfuscation/foliage.md) | 公共 5 阶段加解密上下文链、动态密钥轮换、Ekko（TimerQueue）与 Foliage（挂起线程 + APC + 合成栈） |
| **`stack-spoofing/`** | [Moonwalk 调用栈伪造](stack-spoofing/moonwalk.md) | `.pdata` / `UNWIND_INFO` 静态解析、`Frame1Pool` 随机化、`ShadowCall` 4 层合成栈与 `jmp qword ptr [rbx]` |
| **`injection/`** | [公共布置与对比](injection/staging-and-compare.md) · [RemoteThread](injection/remote-thread.md) · [APC / EarlyBird](injection/apc-and-earlybird.md) · [PoolParty TP_DIRECT](injection/poolparty-tp-direct.md) | `InjectUtil` 分阶段布置、经典三种注入原语、Windows 线程池架构与 PoolParty 变体 7（`TP_DIRECT`） |

---

## 模块依赖与启动链路

```text
main() [src/main.c]
  └── Init()
        ├── ApiInit()          # core: PEB 遍历 -> 按需 LdrLoadDll -> 填充 WIN_API
        ├── SysInit()          # syscalls: [invoke=syscall] 定位 syscall; ret 并绑定全表 SSN
        └── InitSpoofConfig()  # stack-spoofing: 解析 ntdll/kernel32 .pdata 构建帧池
```

- **`core/`** 是全部模块的底座，提供 `API`、`pNtdll` / `pKernel32` / `pAdvapi32`、`Text` 与无 CRT 字符串/哈希函数。
- **`syscalls/`** 依赖 `core/` 与 `memory/`（`FindGadget` 回退定位 `syscall; ret`）。
- **`sleep-obfuscation/`** 依赖 `syscalls/`、`memory/` 和 `stack-spoofing/`（`SleepRetGadget`）。
- **`injection/`** 依赖 `core/`、`syscalls/` 和 `memory/`。

---

## 防御与遥测视角速查

| 技术域 | 核心行为 | 典型检测 / 遥测信号 |
| :--- | :--- | :--- |
| **动态 API / Hash** | 极简静态 IAT，运行时读 `gs:[0x60]` 解析导出 | 不能仅靠静态导入表判断；需依赖运行时行为与内核遥测 |
| **间接系统调用** | 借用 `ntdll` 合法 `syscall; ret` 执行 | 内核 ETW/回调仍完整可见；上层用户栈可能出现非预期帧 |
| **睡眠混淆** | 周期性将自身 `.text` 在 `RX <-> RW` 间切换并 RC4 加解密 | 映像节私有可写修改（CoW 脏页）、`VirtualProtect` + `SystemFunction032` + `NtContinue` 序列、异常线程栈界 |
| **调用栈伪造** | `jmp [rbx]` 返回跳板 + `.pdata` 对齐合成栈 | 校验返回地址前是否真有 `call` 指令、内核栈对比、硬件控制流跟踪（LBR/IPT） |
| **进程注入 / 线程池** | 远程 `RW->RX` 布置、远程线程/APC 或跨进程复制 `IoCompletion` 投递 `TP_DIRECT` | 高权限 `NtOpenProcess`、跨进程内存写与改权、`NtDuplicateObject` + `NtSetIoCompletion` 组合、Worker 回调落在私有 `RX` 页 |
