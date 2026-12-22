# NT 虚拟内存封装与 SSE2 Gadget 搜索

**对应源码**：[Memory.h](../../../include/Memory.h)、[Memory.c](../../../src/memory/Memory.c)

---

## 1. 虚拟内存与无 CRT 基础封装

`Memory.c` 将当前进程内存操作统一路由到 `CHARON_NT(...)`，不直接调用 Win32 `VirtualAlloc`/`VirtualProtect`/`VirtualFree` 或 CRT `memcpy`：

| 函数 | 底层实现 | 说明 |
| :--- | :--- | :--- |
| `MemAlloc(size)` | `CHARON_NT(NtAllocateVirtualMemory)` | 在 `NtCurrentProcess()` 申请 `MEM_COMMIT \| MEM_RESERVE` + `PAGE_READWRITE` |
| `MemChg(addr, size, perm)` | `CHARON_NT(NtProtectVirtualMemory)` | 修改页保护属性（内核按页粒度向下对齐并扩大范围） |
| `MemCopy(dst, src, size)` | `__movsb`（`rep movsb`） | 无 CRT 字节拷贝 |
| `MemFree(&addr)` | `CHARON_NT(NtFreeVirtualMemory)` | `MEM_RELEASE` 释放，成功后置 `*addr = NULL` 防悬垂指针 |

---

## 2. SSE2 加速模式搜索（`FindGadget`）

用于在 PE 节区（如数 MB 大小的 `ntdll` `.text`）内快速定位 `1..8` 字节小端模式（例如 `0F 05 C3` = `syscall; ret`、`FF 23` = `jmp qword ptr [rbx]`）。

预处理：
1. 校验 `sec`、`sec->addr`、`sec->size`、`gi`，要求 `1 <= gi->len <= 8` 且 `gi->len <= sec->size`。
2. 构造 `mask` 清除 `gi->gadget` 高位垃圾字节，按小端拆入 `pat_bytes[0..m-1]`。

按模式形态分发到 **4 条 SSE2 路径**：

| 路径 | 条件 | 核心思路 |
| :--- | :--- | :--- |
| `find_m1` | `m == 1` | `_mm_set1_epi8` 广播 + 16 字节 `_mm_cmpeq_epi8` / `_mm_movemask_epi8` + `_BitScanForward` |
| `find_m2` | `m == 2` | 并行加载 `hay[i]` 与错位 `hay[i+1]`（条件 `i+17<=n`），两个掩码相与 `m0 & m1` 自动覆盖跨 16B 边界 |
| `find_uniform` | `m ∈ [3,8]` 全同字节 | 步长取 **`17 - m`** 防漏跨边界匹配；计算 `run &= (eq >> s)` 验证连续 `m` 位 |
| `find_anchor` | `m ∈ [3,8]` 通用模式 | 统计模式内最稀有字节作 `anchor`，SSE2 扫锚点后映射起点 `start = off - apos`；剩余 `>= 8B` 时用 `_mm_loadl_epi64` + `mask64` 做 **O(1)** 验证，尾部 `< 8B` 退回逐字节比较 |

## 局限

- `FindGadget` 只匹配原始字节序列，不解码 x64 指令边界（在系统代码节作为 `syscall; ret` 跳板时，CPU 直接从目标地址译码即可正常执行）。
- `pick_anchor` 只统计模式内部频率，未加权 `.text` 中高频字节（如 `0x00`/`0xCC`/`0x90`）。
